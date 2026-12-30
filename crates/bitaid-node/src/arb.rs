//! Arbitration (Specification §10): the deterministic parts every party recomputes for itself —
//! panel sizes, the seat draw from a block hash, the two-thirds supermajority, the asymmetric
//! penalty and the tier commitment.
use crate::case::{Alerted, Rostered};
use crate::chain::Rpc;
use crate::wire::{self, Ballot, Envelope, Msg};
use bitaid_core::hashes::tagged;
use bitaid_core::outputs::{self, bond_leaf, seizure_leaf};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::tree::ScriptTree;
use bitaid_core::txbuild;
use bitcoin::secp256k1::{Message, Secp256k1, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;

/// Panel size of a tier: 3 at first instance, 7, 15, 31, then doubling (§10.5).
/// Review stages are numbered above every arbitration tier: stage s is tier REVIEW_BASE + s (§10.3).
/// Tier REVIEW_BASE itself is the 3-seat preliminary opening (PR #64).
pub const REVIEW_BASE: u32 = 100;

/// A review stage's start (§10.3): the later of its last seating and the last required payment.
pub fn review_stage_start(roster: &[u32], paid: &[u32]) -> u32 {
    roster.iter().chain(paid.iter()).copied().max().unwrap_or(0)
}

/// A review stage's reveal window [open, close): open at start + commit window, or at the stage start
/// once every seat has a valid commitment (early opening); close at start + commit + reveal windows.
/// The early opening is not tied to the last commitment's height: anchoring lags delivery unevenly
/// (a live run anchored a reveal one block before the commitments it followed), so the chain cannot
/// order a reveal against commitments a block or two apart.
pub fn review_reveal_window(
    start: u32,
    commit: u32,
    reveal: u32,
    seats: &[String],
    commit_h: &HashMap<String, u32>,
    valid: &HashMap<String, String>,
) -> (u32, u32) {
    let close = start.saturating_add(commit).saturating_add(reveal);
    let all = !seats.is_empty() && seats.iter().all(|w| valid.contains_key(w));
    let _ = commit_h;
    let open = if all {
        start
    } else {
        start.saturating_add(commit)
    };
    (open, close)
}

/// Whether round `r`, with `missing` of its scheduled votes absent, decides (§10.3): every completion
/// of the missing seats, each filled with the original verdict or any ballot revealed so far, gives
/// the same state, the same overturned findings, the same expulsion and the same preliminary clearance.
/// Round 1 also names the one answer on each question that the later rounds vote on, so a round 1 that
/// goes on decides only if the missing votes could not name another.
pub fn round_decided(
    fv: &Ballot,
    sched: ReviewSchedule,
    rounds: &[Option<StageVotes>; 4],
    r: usize,
    missing: usize,
    flagged: bool,
    pool: usize,
) -> bool {
    let mut rs = rounds.clone();
    for x in rs.iter_mut().skip(r + 1) {
        *x = None;
    }
    // the completions: the original verdict, every ballot revealed so far, and a fresh dissent on
    // each question (a missing vote may disagree in a way nobody revealed yet)
    let mut fills: Vec<Ballot> = vec![fv.clone()];
    let mut pay_dissent = fv.clone();
    pay_dissent.outcome_achieved = !fv.outcome_achieved;
    let mut fault_dissent = fv.clone();
    fault_dissent.faults.push(wire::Fault { seat: u8::MAX, severity: wire::Severity::Misconduct, harmed: None });
    for b in rs.iter().flatten().flat_map(|x| x.reveals.iter().map(|y| &y.1)).chain([&pay_dissent, &fault_dissent]) {
        if !fills.contains(b) {
            fills.push(b.clone());
        }
    }
    let outcomes: std::collections::HashSet<_> = fills
        .iter()
        .map(|b| {
            let mut c = rs.clone();
            if let Some(cv) = c[r].as_mut() {
                for i in 0..missing {
                    cv.reveals.push((format!("\u{0}missing{i}"), b.clone()));
                }
            }
            let o = evaluate_staged_review(fv, sched, c[0].as_ref(), [&c[1], &c[2], &c[3]], flagged, pool);
            (format!("{:?}", o.state), o.fault_overturn.as_ref().map(fault_key), o.pay_overturn.as_ref().map(pay_key), o.fault_strong, o.prelim_clear)
        })
        .collect();
    if outcomes.len() != 1 {
        return false;
    }
    let opening: Vec<&Ballot> = rounds[..2].iter().flatten().flat_map(|x| x.reveals.iter().map(|y| &y.1)).collect();
    let ends = outcomes.iter().any(|o| o.0.starts_with("Cleared"));
    r != 1 || ends || [fault_key as fn(&Ballot) -> Vec<u8>, pay_key].iter().all(|key| advances(&key(fv), opening.iter().map(|b| key(b)), missing))
}

/// Whether the answer that round 1 names on one question, the one most voted for that is not the
/// `original` (the first in key order on a tie), stays the same whatever `missing` more votes say. They may
/// give an answer nobody gave yet, so a question that nobody disputes stays open while a vote is missing.
fn advances(original: &Vec<u8>, votes: impl Iterator<Item = Vec<u8>>, missing: usize) -> bool {
    let mut count: std::collections::BTreeMap<Vec<u8>, usize> = Default::default();
    votes.filter(|k| k != original).for_each(|k| *count.entry(k).or_default() += 1);
    let Some((best, n)) = count.iter().max_by(|a, b| a.1.cmp(b.1).then(b.0.cmp(a.0))) else { return missing == 0 };
    missing == 0 || *n > missing && count.iter().all(|(k, c)| k == best || *n > c + missing || *n == c + missing && best < k)
}

/// A commitment counts when anchored at or after the stage start and strictly before start + window.
pub fn commit_in_window(start: u32, window: u32, anchored: u32) -> bool {
    anchored >= start && anchored < start.saturating_add(window)
}
/// 3-seat preliminary review opening before Stage 1's remaining seats are drawn.
pub const REVIEW_PRELIM: usize = 3;
/// Panels of the staged review: 30 in production, 5 at prototype scale.
pub const REVIEW_PANEL: usize = 5;
pub const REVIEW_STAGES: u32 = 3;
/// Years a seizure prepays for keeping its case's evidence, beyond the standard five (§12 item 4).
pub const RETENTION_YEARS: u64 = 20;
/// The most a case's archivists are prepaid together. §12 caps each at its own bond; the prototype's
/// archivists post none, so this stands in for it: a quote can never empty a seizure.
pub const RETENTION_MAX_SATS: u64 = 200_000;

/// What keeping `bytes` for the prepaid years costs at a quoted price.
pub fn storage_cost(sats_per_gib_year: u64, bytes: u64) -> u64 {
    let c = (sats_per_gib_year as u128 * bytes as u128).saturating_mul(RETENTION_YEARS as u128).div_ceil(1 << 30);
    c.min(RETENTION_MAX_SATS as u128) as u64
}

pub fn is_review(tier: u32) -> bool {
    tier >= REVIEW_BASE
}

/// A verdict review's tiers: round `r` (0 the preliminary panel, 1–3 the review rounds) is tier
/// REVIEW_BASE + r; its supplementary panels, drawn in place of seats whose votes went missing, are
/// REVIEW_BASE + 10·j + r for j = 1, 2, …
///
/// A flag can open a new review of a case once the preliminary panel of the one before cleared it unanimously
/// (§10.3). Each review numbers its tiers REVIEW_ATTEMPT above the last one's, so that a seat, a vote or a
/// declaration counts only in the review it names.
pub const REVIEW_ATTEMPT: u32 = 100_000;

pub fn review_round(tier: u32) -> u32 {
    tier.saturating_sub(REVIEW_BASE) % 10
}

/// 0 for a round's own panel, j for its j-th supplementary panel.
pub fn review_supplement(tier: u32) -> u32 {
    tier.saturating_sub(REVIEW_BASE) % REVIEW_ATTEMPT / 10
}

/// Which review of its case this tier belongs to: 0 for the first.
pub fn review_attempt(tier: u32) -> u32 {
    tier.saturating_sub(REVIEW_BASE) / REVIEW_ATTEMPT
}

/// The tier of round `r`'s `j`-th supplementary panel (j = 0: the round's own panel).
pub fn review_tier(r: u32, j: u32) -> u32 {
    REVIEW_BASE + 10 * j + r
}

pub mod noshow;
/// How many times its own fee a seat that accepted and left its vote missing owes its replacement.
pub const NO_SHOW_MULTIPLE: u64 = 3;
/// All an arbitrator's open seats and unpaid bills together stay within one part in this many of its
/// entry bond.
pub const NO_SHOW_BOND_SHARE: u64 = 10;
/// What each served seat of a flagged review earns, in case fees (§10.3, draft pricing).
pub const FLAGGED_SEAT_FEES: u64 = 3;
/// How old, in blocks, the count a flag's budget was sized on may be when the flag confirms.
pub const FLAG_QUOTE_BLOCKS: u32 = 144;

/// The seats a flag pays for when `eligible` independent arbitrators could sit (FaithStandard): the
/// largest review that network can hold, and never fewer than the smallest full review, which a
/// network still below the floor will need once it reaches it.
pub fn flag_seats(eligible: usize) -> usize {
    ReviewSchedule::scaled(REVIEW_FULL, eligible.max(REVIEW_MIN_ELIGIBLE)).total_seats()
}

/// The whole budget a flag commits before the first draw: three fees for each of those seats.
pub fn flag_budget(base_fee: u64, eligible: usize) -> u64 {
    base_fee.saturating_mul(FLAGGED_SEAT_FEES).saturating_mul(flag_seats(eligible) as u64)
}

/// A review budget on chain, held by the pool and the case's archivists until replay settles it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ReviewBudget {
    pub flagger: String,
    pub op: OutPoint,
    pub sats: u64,
    /// the block that confirmed it
    pub height: u32,
    /// independent arbitrators eligible at the block its size was quoted on
    pub eligible: usize,
}

/// Blocks a no-show has to pay its bill, counted from the later of the confirmed miss and the
/// replacement's seating; unpaid from the next block on, the entry bond answers for it.
pub const NO_SHOW_DUE_BLOCKS: u32 = 144;

/// A no-show's bill (§10.3): owed by `debtor`, whose accepted seat left its vote missing, to
/// `payee`, the replacement whose valid vote took its place.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoShowBill {
    pub debtor: String,
    pub payee: String,
    pub tier: u32,
    pub amount: u64,
    pub due: u32,
    pub paid: bool,
}

pub fn panel_size(tier: u32) -> usize {
    if is_review(tier) {
        return match review_round(tier) {
            0 => REVIEW_PRELIM,
            1 => REVIEW_PANEL.saturating_sub(REVIEW_PRELIM).max(1),
            _ => REVIEW_PANEL,
        };
    }
    match tier {
        0 | 1 => 3,
        2 => 7,
        3 => 15,
        4 => 31,
        n => 31 * 2usize.pow(n - 4) + (2usize.pow(n - 4) - 1),
    }
}

/// Fee per seat at a tier: the base plus 25% per tier above the first (§10.5).
pub fn seat_fee(base: u64, tier: u32) -> u64 {
    // review panels are not paid per seat: arbitrators review to keep their coherence current, and
    // reviewers share the 3× premium only when a fraud is confirmed (§10.3, §12)
    if is_review(tier) {
        return 0;
    }
    base * (100 + 25 * (tier.saturating_sub(1) as u64)) / 100
}

/// Blocks after settlement closure reserved for the cooperative-close window before the systematic
/// integer draw block is mined (§11.11). Configurable via `BITAID_COOP_CLOSE_BLOCKS` (default `1`).
pub fn coop_close_blocks() -> u32 {
    std::env::var("BITAID_COOP_CLOSE_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|&n| n > 0)
        .unwrap_or(1)
}

/// Seed `(block_hash, case_id)` for the systematic fallback draw: the first block mined after the
/// cooperative-close window opens, determined purely from the chain so every pool member and
/// verifier computes the identical integer assignment.
pub fn fallback_draw_seed(
    hist: &[Envelope],
    a: &Alerted,
    r: &Rostered,
    rpc: &Rpc,
    rp: Option<&Replay>,
) -> Option<(String, String)> {
    let close_h = rp
        .and_then(|re| {
            re.tiers
                .values()
                .filter_map(|t| t.commit_txid.as_ref().and_then(|txid| rpc.tx_height(txid)))
                .max()
        })
        .or_else(|| {
            let mine: Vec<&Envelope> = hist
                .iter()
                .filter(|e| e.msg.case_id() == Some(a.case_hex.as_str()))
                .collect();
            attending_vote(&mine, a, r, rpc)
                .and_then(|v| v.close)
                .map(|h| h + a.template.dispute_blocks)
        })
        .or_else(|| {
            hist.iter()
                .filter(|e| e.msg.case_id() == Some(a.case_hex.as_str()) && e.sender == a.caller)
                .find_map(|e| matches!(e.msg, Msg::Cancel { .. }).then_some(e.height))
                .map(|h| h + a.template.dispute_blocks)
        })
        .or_else(|| rpc.tx_height(&r.incident_txid.to_string()))?;
    let seed_h = close_h + coop_close_blocks();
    rpc.block_hash(seed_h).map(|bh| (bh, a.case_hex.clone()))
}

/// Seats drawn from the offers by randomness from a block mined after offers closed (§10.2):
/// each offer is ranked by tagged_hash(block hash ‖ case ‖ tier ‖ offerer); the lowest `n` win.
/// Speed of offering buys nothing, and anyone holding the offers and the block can check the draw.
pub fn draw(block_hash: &str, case: &str, tier: u32, offers: &[String], n: usize) -> Vec<String> {
    let mut ranked: Vec<([u8; 32], String)> = offers
        .iter()
        .map(|o| {
            let mut b = hex::decode(block_hash).unwrap_or_default();
            b.extend_from_slice(case.as_bytes());
            b.extend_from_slice(&tier.to_le_bytes());
            b.extend_from_slice(o.as_bytes());
            (tagged("Bitaid/seat-draw", &b), o.clone())
        })
        .collect();
    ranked.sort();
    ranked.dedup_by(|a, b| a.1 == b.1);
    ranked.into_iter().take(n).map(|x| x.1).collect()
}

/// A verdict's identity for counting: two arbitrators agree when they give the same answers — each
/// seat's class, the outcome and misuse — whatever order they list the acts in and whichever second of
/// the footage they cite (review finding D-7).
/// Whether a seat offer names a live output under the bond script its own keys and the case's oracle
/// key give: a standing test, by the chain, for a message from a key not yet seen in a case.
pub fn offer_backed(rpc: &Rpc, oracle: &XOnlyPublicKey, m: &Msg) -> bool {
    let Some(b) = Bond::from_offer(m) else { return false };
    rpc.utxo(&b.op).is_some_and(|o| o.script_pubkey == b.tree(oracle).script_pubkey())
}

/// A ballot's fault findings in one form, whatever order or repetition they were written in: one per
/// seat, the gravest, and of those the lowest harmed seat. Everything that reads findings reads these.
pub fn canon_faults(v: &Ballot) -> Vec<wire::Fault> {
    let mut f = v.faults.clone();
    // by seat, then gravest first, then harmed (None before Some, low before high)
    f.sort_by(|x, y| (x.seat, std::cmp::Reverse(x.severity), x.harmed).cmp(&(y.seat, std::cmp::Reverse(y.severity), y.harmed)));
    f.dedup_by(|x, y| x.seat == y.seat);
    f
}

/// Canonical Q4 fault seats (`v.q4_faults`), sorted and deduplicated.
pub fn canon_q4(v: &Ballot) -> Vec<u8> {
    let mut q = v.q4_faults.clone();
    q.sort();
    q.dedup();
    q
}

/// Canonical act classifications (`v.acts` without footage pointers), sorted and deduplicated.
pub fn canon_acts(v: &Ballot) -> Vec<wire::Act> {
    let mut acts = v.acts.clone();
    for a in &mut acts {
        a.footage = None;
    }
    acts.sort_by(|x, y| (x.seat, format!("{:?}", x.class)).cmp(&(y.seat, format!("{:?}", y.class))));
    acts.dedup_by(|x, y| x.seat == y.seat && x.class == y.class);
    acts
}

pub fn canon_package_ballots(v: &Ballot) -> Vec<bitaid_core::packages::PackageBallot> {
    let mut pb = v.package_ballots.clone();
    pb.sort_by_key(|b| b.code);
    for app in pb.iter_mut().filter_map(|b| b.apprehension.as_mut()) {
        app.aggressors.iter_mut().for_each(|a| a.canonicalize());
        app.aggressors.sort_by_cached_key(|a| format!("{a:?}"));
    }
    pb
}

/// Canonical SP1 package ballots for vote equality keys: clears derived `monitoring_intervals`
/// whenever `monitoring_clips` is non-empty so raw ballots and resolved ballots share the same key.
pub fn canon_package_ballots_tally(v: &Ballot) -> Vec<bitaid_core::packages::PackageBallot> {
    let mut pb = canon_package_ballots(v);
    for app in pb.iter_mut().filter_map(|b| b.apprehension.as_mut()) {
        for ag in &mut app.aggressors {
            if !ag.monitoring_clips.is_empty() {
                ag.monitoring_intervals.clear();
            }
        }
        app.aggressors.sort_by_cached_key(|a| format!("{a:?}"));
    }
    pb
}

/// Builds the case's signed clip catalog from `Msg::Evidence` messages in `mine`.
/// Applies stream identity (`sender:camera[:stream_id]`) and max clip duration. A sender's first anchored
/// listing of a file is the one that counts: it cannot give it other times later, or make a pause of its own
/// an automatic change of file. Every sender's is in it, so the order in which a node received them decides
/// nothing. Of two senders' listings of one file the first anchored counts whose sender really gave the file, and only an arbitrator
/// who opens it can tell: its ballot names one of them (`clip_listings`), never both. (The chain alone cannot
/// choose. A clip is named by its hash, which the other seats read as soon as it is sent, so one that listed
/// it first, with no file behind it, would take the clip from whoever filmed it.)
pub fn clip_catalog(
    mine: &[&Envelope],
    a: &Alerted,
    r: &Rostered,
) -> std::collections::BTreeSet<bitaid_core::packages::SignedClip> {
    clip_catalog_for(&a.case_hex, &r.seats, mine)
}

/// Same as [`clip_catalog`], also rejecting clips whose stated end time is impossibly past the
/// block time anchoring their `Msg::Evidence` envelope (`CLIP_ANCHOR_SKEW_SECS`, §11.4.1).
pub fn clip_catalog_with_rpc(
    mine: &[&Envelope],
    a: &Alerted,
    r: &Rostered,
    rpc: &Rpc,
) -> std::collections::BTreeSet<bitaid_core::packages::SignedClip> {
    let bt = |h: u32| rpc.block_time_at(h);
    clip_catalog_checked(&a.case_hex, &r.seats, mine, Some(&bt), None)
}

fn clip_catalog_for(
    case_hex: &str,
    seats: &[String],
    mine: &[&Envelope],
) -> std::collections::BTreeSet<bitaid_core::packages::SignedClip> {
    clip_catalog_checked(case_hex, seats, mine, None, None)
}

/// Builds a checked signed clip catalog with optional chain anchor-time and container-duration checks.
pub fn clip_catalog_checked(
    case_hex: &str,
    seats: &[String],
    mine: &[&Envelope],
    anchor_time: Option<&dyn Fn(u32) -> Option<u64>>,
    verified_durations: Option<&HashMap<String, u64>>,
) -> std::collections::BTreeSet<bitaid_core::packages::SignedClip> {
    use bitaid_core::packages::{
        check_clip_anchor_end, check_clip_duration, ClipSource, SignedClip, MAX_MONITORING_WAIT_SECS,
    };
    let mut delegations: HashMap<String, (usize, String)> = HashMap::new();
    let mut device_owner: HashMap<String, usize> = HashMap::new();
    let mut conflicted_devices: std::collections::HashSet<String> = std::collections::HashSet::new();
    for e in mine {
        if let Msg::UnitMember {
            case_id,
            seat_key,
            member_device_key,
            ..
        } = &e.msg
        {
            if *case_id != case_hex || e.sender != *seat_key {
                continue;
            }
            let Some(seat_idx) = seats.iter().position(|s| s == seat_key) else {
                continue;
            };
            if let Some(&prev) = device_owner.get(member_device_key) {
                if prev != seat_idx {
                    conflicted_devices.insert(member_device_key.clone());
                }
            } else {
                device_owner.insert(member_device_key.clone(), seat_idx);
            }
            let mut buf = Vec::new();
            if ciborium::into_writer(&e.msg, &mut buf).is_ok() {
                let nh = hex::encode(tagged("Bitaid/unit-member", &buf));
                delegations
                    .entry(nh)
                    .or_insert_with(|| (seat_idx, member_device_key.clone()));
            }
        }
    }

    let mut out: std::collections::BTreeMap<(&str, &str), (u32, SignedClip)> = Default::default();
    for e in mine {
        if let Msg::Evidence {
            case_id,
            source_declaration,
            unit_member_note_hash,
            clips,
            ..
        } = &e.msg
        {
            if *case_id != case_hex || clips.is_empty() {
                continue;
            }
            let decl = source_declaration.as_deref();
            let source = if decl.is_some_and(|d| d.starts_with("declared_system:")) {
                ClipSource::DeclaredSystem
            } else if let Some(seat_idx) = seats.iter().position(|s| s == &e.sender) {
                if decl.is_none_or(|d| d.starts_with("responder_merkle:")) {
                    ClipSource::Seat(seat_idx)
                } else {
                    ClipSource::UndeclaredSystem
                }
            } else if let Some(nh) = unit_member_note_hash.as_ref() {
                match delegations.get(nh) {
                    Some((seat_idx, dev))
                        if dev == &e.sender && !conflicted_devices.contains(dev) =>
                    {
                        ClipSource::Seat(*seat_idx)
                    }
                    _ => ClipSource::UndeclaredSystem,
                }
            } else {
                ClipSource::UndeclaredSystem
            };

            let block_time = anchor_time.and_then(|f| f(e.height));
            for c in clips {
                if c.clip_id.is_empty() || c.end_secs < c.start_secs {
                    continue;
                }
                if c.end_secs - c.start_secs > MAX_MONITORING_WAIT_SECS {
                    continue;
                }
                if let Some(bt) = block_time {
                    if check_clip_anchor_end(c.end_secs, bt).is_err() {
                        continue;
                    }
                }
                if let Some(durs) = verified_durations {
                    if let Some(&vs) = durs.get(&c.clip_id) {
                        if check_clip_duration(c.start_secs, c.end_secs, vs).is_err() {
                            continue;
                        }
                    }
                }
                let stream = if !c.stream_id.is_empty() {
                    format!("{}:{}:{}", e.sender, c.camera, c.stream_id)
                } else if !c.camera.is_empty() {
                    format!("{}:{}", e.sender, c.camera)
                } else {
                    String::new()
                };
                let clip = SignedClip {
                    clip_id: c.clip_id.clone(),
                    source,
                    stream,
                    auto_rollover: c.auto_rollover,
                    start_secs: c.start_secs,
                    end_secs: c.end_secs,
                };
                // (two in one block: the lower one, whatever the order of arrival)
                let first = out.entry((&e.sender, &c.clip_id)).or_insert_with(|| (e.height, clip.clone()));
                if (e.height, &clip) < (first.0, &first.1) {
                    *first = (e.height, clip);
                }
            }
        }
    }
    out.into_values().map(|x| x.1).collect()
}

/// Who listed the clip `clip_id` of the case, and the block that anchors each listing, the first one first: the order in
/// which an arbitrator looks for the listing whose sender gave the file.
pub fn clip_listings(case_hex: &str, mine: &[&Envelope], clip_id: &str) -> Vec<(u32, String)> {
    let mut v: Vec<(u32, String)> = mine
        .iter()
        .filter(|e| matches!(&e.msg, Msg::Evidence { case_id, clips, .. } if case_id == case_hex && clips.iter().any(|c| c.clip_id == clip_id)))
        .map(|e| (e.height, e.sender.clone()))
        .collect();
    v.sort();
    v.dedup();
    v
}

/// Resolves clip-referenced monitoring waits on every SP1 package ballot in `b`.
pub fn resolve_ballot_monitoring(
    b: &Ballot,
    catalog: &std::collections::BTreeSet<bitaid_core::packages::SignedClip>,
) -> Result<Ballot, String> {
    let mut out = b.clone();
    for pb in &mut out.package_ballots {
        pb.resolve_monitoring_clips(catalog)?;
    }
    Ok(out)
}

/// Resolves clip-referenced monitoring waits on `b`, clearing `monitoring_intervals` on any
/// clip-referenced `Transfer` outcome if resolution fails so settlement never trusts spoofed times.
pub fn resolve_ballot_or_clear(
    b: &Ballot,
    catalog: &std::collections::BTreeSet<bitaid_core::packages::SignedClip>,
) -> Ballot {
    match resolve_ballot_monitoring(b, catalog) {
        Ok(resolved) => resolved,
        Err(_) => {
            let mut out = b.clone();
            for app in out
                .package_ballots
                .iter_mut()
                .filter_map(|pb| pb.apprehension.as_mut())
            {
                for ag in &mut app.aggressors {
                    if ag.tier == bitaid_core::packages::ApprehensionTier::Transfer
                        && !ag.monitoring_clips.is_empty()
                    {
                        ag.monitoring_intervals.clear();
                    }
                }
            }
            out
        }
    }
}

pub fn canon_disputed_items(v: &Ballot) -> Vec<bitaid_core::registry::DisputedItemFinding> {
    let mut di = v.disputed_items.clone();
    di.sort();
    di
}

/// Fault-only tally key for staged review (§10.3, PR #63 / #68): canonical faults and caller misuse.
pub fn fault_key(v: &Ballot) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::into_writer(&(canon_faults(v), v.misuse), &mut b).unwrap();
    b
}

/// Pay-only tally key for staged review (§10.3, PR #63 / #68): canonical act classifications,
/// outcome_achieved, non-disciplinary C2.1 Q4 fault seats, SP1 package ballots, and disputed items.
pub fn pay_key(v: &Ballot) -> Vec<u8> {
    let mut b = Vec::new();
    ciborium::into_writer(
        &(
            canon_acts(v),
            v.outcome_achieved,
            canon_q4(v),
            canon_package_ballots_tally(v),
            canon_disputed_items(v),
        ),
        &mut b,
    )
    .unwrap();
    b
}

/// Combines `orig` with optional fault-tally and/or pay-tally overrides into the final effective Ballot.
pub fn merge_review_ballot(orig: &Ballot, fault_ov: Option<&Ballot>, pay_ov: Option<&Ballot>) -> Ballot {
    let f = fault_ov.unwrap_or(orig);
    let p = pay_ov.unwrap_or(orig);
    Ballot {
        acts: canon_acts(p),
        outcome_achieved: p.outcome_achieved,
        misuse: f.misuse,
        faults: canon_faults(f),
        q4_faults: canon_q4(p),
        package_ballots: canon_package_ballots(p),
        disputed_items: canon_disputed_items(p),
    }
}

pub fn verdict_key(v: &Ballot) -> Vec<u8> {
    let mut c = v.clone();
    c.acts = canon_acts(v);
    c.faults = canon_faults(v);
    c.q4_faults = canon_q4(v);
    c.package_ballots = canon_package_ballots_tally(v);
    c.disputed_items = canon_disputed_items(v);
    let mut b = Vec::new();
    ciborium::into_writer(&c, &mut b).unwrap();
    b
}

/// The verdict that at least two thirds of the panel gave, if any (§10.5: every tier decides by ⅔).
pub fn supermajority(n: usize, votes: &[Ballot]) -> Option<Ballot> {
    supermajority_of(n, votes, 2, 3)
}

/// A verdict held by at least num/den of the `n` seats.
pub fn supermajority_of(n: usize, votes: &[Ballot], num: usize, den: usize) -> Option<Ballot> {
    let need = (num * n).div_ceil(den);
    for v in votes {
        let k = verdict_key(v);
        if votes.iter().filter(|x| verdict_key(x) == k).count() >= need {
            return Some(v.clone());
        }
    }
    None
}

/// The isolation penalty factor for a dissenter on a panel of `n` where a share `p` dissented (§10.4):
/// 2 + 2·(1/3 − p)/(1/3 − 1/n), p clamped to [1/n, 1/3], capped at 4; 2 on panels of 3.
pub fn penalty_factor(n: usize, dissenters: usize) -> f64 {
    if n <= 3 {
        return 2.0;
    }
    let nf = n as f64;
    let p = (dissenters as f64 / nf).clamp(1.0 / nf, 1.0 / 3.0);
    (2.0 + 2.0 * ((1.0 / 3.0 - p) / (1.0 / 3.0 - 1.0 / nf))).min(4.0)
}

/// The tier commitment (B.2): a hash of the case, the tier, the roster and every revealed answer,
/// carried in one OP_RETURN. The oracle attests a tier's verdict only once this is on chain.
pub fn tier_commitment(
    case: &str,
    tier: u32,
    seats: &[String],
    reveals: &[(String, Ballot)],
) -> [u8; 32] {
    tier_commitment_with(case, tier, seats, reveals, &[])
}

/// The tier commitment with the seats counted as committed on time (none: the earlier form).
pub fn tier_commitment_with(
    case: &str,
    tier: u32,
    seats: &[String],
    reveals: &[(String, Ballot)],
    committed: &[String],
) -> [u8; 32] {
    let mut b = case.as_bytes().to_vec();
    b.extend_from_slice(&tier.to_le_bytes());
    let mut s = seats.to_vec();
    s.sort();
    for x in s {
        b.extend_from_slice(x.as_bytes());
    }
    let mut r: Vec<(String, Vec<u8>)> = reveals
        .iter()
        .map(|(k, v)| (k.clone(), verdict_key(v)))
        .collect();
    r.sort();
    for (k, v) in r {
        b.extend_from_slice(k.as_bytes());
        b.extend_from_slice(&v);
    }
    if !committed.is_empty() {
        let mut c = committed.to_vec();
        c.sort();
        c.dedup();
        b.extend_from_slice(b"committed");
        for x in c {
            b.extend_from_slice(x.as_bytes());
        }
    }
    tagged("Bitaid/tier-commitment", &b)
}

// =================================================================== penalties and the seizure output

/// Penalty steps in tenths of the seat fee: half-fee steps from 2× to 4×, then the same ratios doubled
/// up to 4× × 32 (momentum, §10.4). A penalty is rounded down to a step, so each seat pre-signs one
/// forfeiture per step it could owe, not one per possible amount.
pub const STEP_SET: [u64; 25] = [
    20, 25, 30, 35, 40, 50, 60, 70, 80, 100, 120, 140, 160, 200, 240, 280, 320, 400, 480, 560, 640,
    800, 960, 1120, 1280,
];

/// The step (tenths) for a factor, rounded down; at least 2×.
pub fn step_of(factor: f64) -> u64 {
    let t = (factor * 10.0 + 1e-9) as u64;
    STEP_SET
        .iter()
        .rev()
        .find(|s| **s <= t)
        .copied()
        .unwrap_or(20)
}

/// The steps up to `max` (tenths), in order.
pub fn steps_upto(max: u64) -> Vec<u64> {
    STEP_SET.iter().filter(|s| **s <= max).copied().collect()
}

/// Momentum (§10.4): decay per vote served, the margin over the pool's normal error weight, and the cap
/// on doublings (2^5 = 32×). Provisional, as in the Specification.
pub const LAMBDA: f64 = 0.99;
pub const MARGIN: f64 = 1.5;
pub const MAX_DOUBLINGS: f64 = 5.0;

/// The penalty multiplier at momentum `d`: 2^D, capped at 32×.
pub fn multiplier(d: f64) -> f64 {
    2f64.powf(d.clamp(0.0, MAX_DOUBLINGS))
}

/// The largest step a seat taken at momentum `d` could owe: the 4× isolation penalty times 2^D.
/// A seat's case unit (§10.2): at least twice what the verdict can move and at least the largest
/// penalty the seat could owe; no floor of its own.
pub fn unit_value(case_value: u64, max: u64, fee: u64) -> u64 {
    (2 * case_value).max(max * fee / 10)
}

/// The review sampling rate in basis points at launch (§10.3): 2.5% up to 0.01 BTC, 5% up to 0.1 BTC,
/// 10% up to 1 BTC, 40% above, and at least 40% when the final panel was split. The first three are half
/// their reference values. They stay so for two years; following the cost of judging after that needs
/// a history no test network has, and is not implemented.
pub fn review_rate_bp(case_value: u64, split: bool) -> u64 {
    // the bands are in full-size sats: a run with divided amounts (BITAID_SAT_SCALE) keeps its rates
    let k = 1_000_000 / crate::sats(1_000_000).max(1);
    let r = match case_value * k {
        0..=1_000_000 => 250,
        1_000_001..=10_000_000 => 500,
        10_000_001..=100_000_000 => 1_000,
        _ => 4_000,
    };
    if split {
        r.max(4_000)
    } else {
        r
    }
}

/// Whether the draw seeded by `block_hash` selects `case` for review at `rate_bp`.
pub fn review_drawn(case: &str, block_hash: &str, rate_bp: u64) -> bool {
    let mut b = hex::decode(block_hash).unwrap_or_default();
    b.extend(hex::decode(case).unwrap_or_default());
    let h = tagged("Bitaid/review-draw", &b);
    u64::from_be_bytes(h[..8].try_into().unwrap()) % 10_000 < rate_bp
}

pub fn max_step(d: f64) -> u64 {
    step_of(4.0 * multiplier(d))
}

/// Relative timelock of the seizure output's fallback leaf: one year of blocks (§12, B.1).
pub const SEIZURE_LOCK: u32 = 52_560;

/// The case's seizure output: half its archivists and the oracle pool distribute it; after a
/// year the first archivist alone (the prototype stands one key in for the harmed parties' aggregate).
pub fn seizure_tree(
    archivists: &[String],
    oracle: &XOnlyPublicKey,
    parties: &XOnlyPublicKey,
    party_keys: &[XOnlyPublicKey],
) -> Option<(ScriptTree, KeyPolicy)> {
    let mut ks: Vec<XOnlyPublicKey> = archivists.iter().filter_map(|a| wire::xonly(a)).collect();
    ks.sort();
    ks.dedup();
    if ks.is_empty() {
        return None;
    }
    // half the case's archivists (FaithStandard): a few offline, or refusing on purpose, cannot stall
    // the distribution
    let pol = KeyPolicy::of(ks.len().div_ceil(2), ks);
    let secp = Secp256k1::verification_only();
    // after the lock, the pool with a majority of the parties; last, the parties together (their
    // aggregate key), never one archivist, and never the pool alone
    let mut pk: Vec<XOnlyPublicKey> = party_keys.to_vec();
    pk.sort();
    pk.dedup();
    if pk.is_empty() {
        pk.push(*parties);
    }
    let pp = KeyPolicy::of(pk.len() / 2 + 1, pk);
    Some((
        outputs::seizure(&secp, &pol, oracle, parties, &pp, SEIZURE_LOCK),
        pol,
    ))
}

/// Who holds a case's seizure output with the pool: in an alert with the unsigned-case exit the committee
/// its escrow names, and the archivists of the caller's roster in any other.
pub fn seizure_holders(a: &Alerted, r: &Rostered) -> Vec<String> {
    a.stall.as_ref().map_or_else(|| r.archivists.clone(), |s| s.committee.clone())
}

/// The seizure output of a case. In an alert with the unsigned-case exit (§3.6) the alert alone fixes it, so
/// a responder can sign its forfeitures with its accept, and one set of rules serves the case whether or not
/// the caller ever signs. No party but the caller is known by then, and it must not gain by waiting, so the
/// leaves that open after a year and after fifteen months ask three quarters of the pool (its preferred
/// key) where another case's ask its parties.
pub fn case_seizure(a: &Alerted, r: Option<&Rostered>) -> Option<(ScriptTree, KeyPolicy)> {
    let oracle = wire::xonly(&a.oracle_key)?;
    if let Some(s) = &a.stall {
        let most = wire::xonly(&a.preferred_key)?;
        return seizure_tree(&s.committee, &oracle, &most, &[most]);
    }
    let r = r?;
    seizure_tree(&r.archivists, &oracle, &crate::case::parties_key(a, r), &crate::case::party_keys(a, r))
}

/// The bond an accept names, worth `value`.
pub fn accept_bond(i: &crate::case::AcceptInfo, value: u64) -> Option<Bond> {
    Some(Bond::with_policy(
        i.bond.parse().ok()?,
        value,
        wire::bond_policy_from_fields(&i.bond_scoped, &i.bond_scoped_keys, i.bond_scoped_threshold)?,
        wire::xonly(&i.bond_cold)?,
        i.bond_fallback,
        ScriptBuf::from_hex(&i.payout_spk).ok()?,
    ))
}

/// What a responder signs with its accept in an alert with the unsigned-case exit: the four forfeitures any
/// attendee signs, to the output the alert fixes.
pub fn accept_forfeit_digests(a: &Alerted, bond: &Bond) -> Option<Vec<[u8; 32]>> {
    let (t, _) = case_seizure(a, None)?;
    Some(attendee_forfeit_digests_for_case(a, bond, &wire::xonly(&a.oracle_key)?, loser_fee(a), &t.script_pubkey()))
}

/// The bond an accept puts at stake, if the accept carries every forfeiture of it, validly signed, and the
/// bond is the output the accept describes. Without that it gives no seat (§3.6). `out` reads an output,
/// spent or not; None from it means the same answer may change once the chain is read.
pub fn accept_stake(a: &Alerted, i: &crate::case::AcceptInfo, out: impl Fn(&OutPoint) -> Option<(u64, ScriptBuf)>) -> Option<Bond> {
    let (value, spk) = out(&i.bond.parse().ok()?)?;
    let b = accept_bond(i, value)?;
    let ds = accept_forfeit_digests(a, &b)?;
    let whole = spk == b.tree(&wire::xonly(&a.oracle_key)?).script_pubkey()
        && i.forfeits.len() == ds.len()
        && ds.iter().zip(&i.forfeits).all(|(d, g)| b.verify_forfeit_sig(d, g));
    whole.then_some(b)
}

/// The bond seat `i` put at stake, with its forfeitures: those of the very accept its roster names. Another
/// that the same responder signed, with the same key and destination, is not what it was seated for.
fn staked_accept(hist: &[&Envelope], a: &Alerted, r: &Rostered, i: usize, rpc: &Rpc) -> Option<(Bond, Vec<String>)> {
    let x = crate::stall_live::listed_accept(hist.iter().copied(), a, r.seats.get(i)?, r.accepts.get(i)?)?;
    Some((accept_stake(a, &x, |op| rpc.output(op))?, x.forfeits))
}

/// Blocks after an entry bond's seizure confirms before its owner's cold key alone may take it back
/// out of the holding output: longer than a staged review can take, so a bond seized for a review that
/// then confirms is moved long before, while one seized without a confirmed review goes back (B.1).
pub const HOLD_RETURN: u32 = 12_960;

/// Where an entry bond's seizure goes first (B.1). Two leaves, no key path: the oracle pool together
/// with half (rounded up) of the archivist committee named when the arbitrator joined, who move it into the
/// seizure output of the case a confirmed review found against the arbitrator, each only after its
/// own replay; or the arbitrator's cold key alone, HOLD_RETURN blocks after the seizure confirmed. A
/// captured pool alone can push an entry bond in here, but not take it out.
pub fn holding_tree(
    oracle: &XOnlyPublicKey,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
) -> Option<(ScriptTree, KeyPolicy)> {
    holding_tree_with(oracle, None, holders, cold)
}

/// Leaf of the holding output's preferred door, when the pool has a preferred key.
pub const HOLDING_PREFERRED_LEAF: usize = 2;

/// The holding output with the two-door distribution (FaithStandard 2026-12-18): leaf 0, the
/// ordinary pool key with half (rounded up) of the archivist committee (the fallback door); leaf 1, the
/// owner's cold key after HOLD_RETURN (unchanged recovery); leaf 2, when `preferred` is given, the
/// pool's preferred key alone (⌈3N/4⌉), tried first by honest software. It grants no new authority
/// to start a seizure: it only spends what is already held, under the same review the log requires.
pub fn holding_tree_with(
    oracle: &XOnlyPublicKey,
    preferred: Option<&XOnlyPublicKey>,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
) -> Option<(ScriptTree, KeyPolicy)> {
    let _first = *holders.first()?;
    // half the archivist committee, rounded up (FaithStandard): a few offline or refusing cannot
    // stall the fallback door
    let pol = KeyPolicy::of(holders.len().div_ceil(2), holders.to_vec());
    let secp = Secp256k1::verification_only();
    let mut leaves = vec![
        bitaid_core::scripts::policy_and(&pol, oracle),
        bitaid_core::scripts::after_relative(HOLD_RETURN, cold),
    ];
    if let Some(p) = preferred {
        if p == oracle {
            return None; // the preferred key is a separate group key
        }
        leaves.push(bitaid_core::scripts::single_key(p));
    }
    Some((ScriptTree::new(&secp, bitaid_core::scripts::nums(), leaves), pol))
}

/// The archivist committee for entry bonds joining at a block: up to 9 announced archivists, drawn by
/// that block's hash (§10.8, B.1; the specification weights the draw by archival labor score, which
/// the prototype does not keep).
pub fn holding_committee(archivists: &[String], block_hash: &str) -> Vec<String> {
    let mut v: Vec<(Vec<u8>, String)> = archivists
        .iter()
        .map(|a| {
            let h = <bitcoin::hashes::sha256::Hash as bitcoin::hashes::Hash>::hash(
                format!("{block_hash}{a}").as_bytes(),
            );
            (bitcoin::hashes::Hash::to_byte_array(h).to_vec(), a.clone())
        })
        .collect();
    v.sort();
    v.dedup_by(|x, y| x.1 == y.1);
    v.into_iter().take(9).map(|x| x.1).collect()
}

/// The move of a seized entry bond from the holding output into a case's seizure output.
#[allow(clippy::too_many_arguments)]
pub fn holding_move(
    oracle: &XOnlyPublicKey,
    preferred: Option<&XOnlyPublicKey>,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
    seized: &Transaction,
    value: u64,
    seizure: &ScriptBuf,
    keep: Option<(u64, ScriptBuf)>,
) -> Option<(Transaction, [u8; 32])> {
    holding_move_from(oracle, preferred, holders, cold, OutPoint::new(seized.compute_txid(), 0), value, seizure, keep)
}

/// What a move pays the case's seizure output: the input its distribution spends. A remainder or a due
/// too small to relay changes it from what was asked for, so it is read from the move itself.
fn paid_into(mv: &Transaction, seizure: &ScriptBuf) -> u64 {
    mv.output.first().filter(|o| o.script_pubkey == *seizure).map_or(0, |o| o.value.to_sat())
}

/// The same from any output under the holding's script.
#[allow(clippy::too_many_arguments)]
fn holding_move_from(
    oracle: &XOnlyPublicKey,
    preferred: Option<&XOnlyPublicKey>,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
    from: OutPoint,
    value: u64,
    seizure: &ScriptBuf,
    keep: Option<(u64, ScriptBuf)>,
) -> Option<(Transaction, [u8; 32])> {
    let (t, _) = holding_tree_with(oracle, preferred, holders, cold)?;
    // what the case is owed to its seizure output; any remainder back under the bond's script
    let outs = match keep {
        // a remainder too small to relay goes with the seizure; a due too small to relay is not
        // taken (review finding: a sub-dust output made the move unrelayable, and the bond went
        // back to its owner when the hold ran out)
        Some((due, back)) if due < bitaid_core::payouts::DUST => vec![(value, back)],
        Some((due, back)) if due + bitaid_core::payouts::DUST <= value => vec![(due, seizure.clone()), (value - due, back)],
        _ => vec![(value, seizure.clone())],
    };
    let tx = txbuild::payout(from, &outs);
    let d = txbuild::scriptspend_digest(
        &tx,
        0,
        &[txbuild::txout(value, t.script_pubkey())],
        &t.scripts[0],
    );
    Some((tx, d))
}

/// Completes the move with the oracle's co-signature and a majority of the committee's signatures.
pub fn holding_witness(
    oracle: &XOnlyPublicKey,
    preferred: Option<&XOnlyPublicKey>,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
    tx: &mut Transaction,
    osig: &[u8; 64],
    arch: &HashMap<XOnlyPublicKey, Vec<u8>>,
) -> Option<()> {
    let (t, pol) = holding_tree_with(oracle, preferred, holders, cold)?;
    let mut items: Vec<Vec<u8>> = vec![osig.to_vec()];
    if pol.devices.len() == 1 {
        items.push(arch.get(&pol.devices[0])?.clone());
    } else {
        let mut given = 0;
        for d in pol.devices.iter().rev() {
            match arch.get(d).filter(|_| given < pol.threshold) {
                Some(s) => {
                    items.push(s.clone());
                    given += 1;
                }
                None => items.push(vec![]),
            }
        }
        if given < pol.threshold {
            return None;
        }
    }
    items.push(t.scripts[0].to_bytes());
    items.push(t.control(0).serialize());
    tx.input[0].witness = Witness::from_slice(&items);
    Some(())
}

/// Which door spent a two-door holding output (B.1 pool health): leaf 2 preferred, leaf 0 the
/// committee fallback; `None` for the cold recovery, a holding without the preferred door, or a
/// malformed witness. An annex (last item starting 0x50) is skipped.
pub fn holding_door_of(t: &ScriptTree, witness: &Witness) -> Option<bitaid_core::stall::Door> {
    if t.scripts.len() <= HOLDING_PREFERRED_LEAF {
        return None;
    }
    let mut n = witness.len();
    if n >= 3 && witness.last().is_some_and(|l| l.first() == Some(&0x50)) {
        n -= 1;
    }
    if n < 2 {
        return None;
    }
    let script = witness.nth(n - 2)?;
    if script == t.scripts[HOLDING_PREFERRED_LEAF].as_bytes() {
        Some(bitaid_core::stall::Door::Preferred)
    } else if script == t.scripts[0].as_bytes() {
        Some(bitaid_core::stall::Door::Fallback)
    } else {
        None
    }
}

/// The sighash of a holding move on the preferred door (leaf 2).
pub fn holding_preferred_digest(
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
    tx: &Transaction,
    value: u64,
) -> Option<[u8; 32]> {
    let (t, _) = holding_tree_with(oracle, Some(preferred), holders, cold)?;
    let prev = [txbuild::txout(value, t.script_pubkey())];
    Some(txbuild::scriptspend_digest(tx, 0, &prev, &t.scripts[HOLDING_PREFERRED_LEAF]))
}

/// Completes a holding move on the preferred door: the pool's preferred key alone (B.1 two doors).
pub fn holding_preferred_witness(
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    holders: &[XOnlyPublicKey],
    cold: &XOnlyPublicKey,
    tx: &mut Transaction,
    psig: &[u8; 64],
) -> Option<()> {
    let (t, _) = holding_tree_with(oracle, Some(preferred), holders, cold)?;
    tx.input[0].witness = bitcoin::Witness::from_slice(&[
        psig.to_vec(),
        t.scripts[HOLDING_PREFERRED_LEAF].to_bytes(),
        t.control(HOLDING_PREFERRED_LEAF).serialize(),
    ]);
    Some(())
}

/// A bond as its offer names it.
#[derive(Clone, Debug)]
pub struct Bond {
    pub op: OutPoint,
    pub value: u64,
    pub scoped: XOnlyPublicKey,
    pub scoped_keys: Vec<XOnlyPublicKey>,
    pub scoped_threshold: usize,
    pub cold: XOnlyPublicKey,
    pub fallback: u32,
    pub payout: ScriptBuf,
}

impl Bond {
    pub fn single(
        op: OutPoint,
        value: u64,
        scoped: XOnlyPublicKey,
        cold: XOnlyPublicKey,
        fallback: u32,
        payout: ScriptBuf,
    ) -> Self {
        Self {
            op,
            value,
            scoped,
            scoped_keys: vec![scoped],
            scoped_threshold: 1,
            cold,
            fallback,
            payout,
        }
    }

    pub fn with_policy(
        op: OutPoint,
        value: u64,
        policy: KeyPolicy,
        cold: XOnlyPublicKey,
        fallback: u32,
        payout: ScriptBuf,
    ) -> Self {
        let primary = policy.devices[0];
        Self {
            op,
            value,
            scoped: primary,
            scoped_keys: policy.devices,
            scoped_threshold: policy.threshold,
            cold,
            fallback,
            payout,
        }
    }

    pub fn policy(&self) -> KeyPolicy {
        if self.scoped_keys.is_empty() {
            KeyPolicy::single(self.scoped)
        } else {
            KeyPolicy::of(
                self.scoped_threshold.clamp(1, self.scoped_keys.len()),
                self.scoped_keys.clone(),
            )
        }
    }

    /// Encodes one forfeiture digest's scoped signatures (single 128-hex sig for 1-of-1;
    /// comma-joined slot list aligned to `scoped_keys` for multi-device policies).
    pub fn encode_policy_sigs(slots: &[Option<[u8; 64]>]) -> String {
        if slots.len() == 1 {
            return slots[0].map(hex::encode).unwrap_or_default();
        }
        slots
            .iter()
            .map(|s| s.map(hex::encode).unwrap_or_default())
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Verifies a forfeiture signature string against `self.policy()` and `digest`.
    pub fn verify_forfeit_sig(&self, digest: &[u8; 32], sig_str: &str) -> bool {
        let pol = self.policy();
        let s = sig_str.trim();
        if pol.devices.len() == 1 {
            return !s.contains(',') && schnorr_ok(&pol.devices[0], digest, s);
        }
        let parts: Vec<&str> = s.split(',').collect();
        if parts.len() != pol.devices.len() {
            return false;
        }
        let mut count = 0usize;
        for (dev, p) in pol.devices.iter().zip(parts.iter()) {
            let p = p.trim();
            if p.is_empty() {
                continue;
            }
            if !schnorr_ok(dev, digest, p) {
                return false;
            }
            count += 1;
        }
        count == pol.threshold
    }

    pub fn from_offer(m: &Msg) -> Option<Bond> {
        let Msg::SeatOffer {
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            bond_value,
            payout_spk,
            ..
        } = m
        else {
            return None;
        };
        let pol = wire::bond_policy_from_fields(
            bond_scoped,
            bond_scoped_keys,
            *bond_scoped_threshold,
        )?;
        Some(Bond::with_policy(
            OutPoint::from_str(bond).ok()?,
            *bond_value,
            pol,
            wire::xonly(bond_cold)?,
            *bond_fallback,
            ScriptBuf::from_hex(payout_spk).ok()?,
        ))
    }
    pub fn tree(&self, oracle: &XOnlyPublicKey) -> ScriptTree {
        outputs::bond_with(
            &Secp256k1::verification_only(),
            &self.policy(),
            &self.cold,
            oracle,
            self.fallback,
        )
    }
    /// The forfeiture of `amount` into the seizure output, the rest re-bonded under the same script,
    /// and the digest the scoped key and the oracle sign (FORFEIT leaf).
    pub fn penalty_tx(
        &self,
        oracle: &XOnlyPublicKey,
        amount: u64,
        seizure: &ScriptBuf,
    ) -> (Transaction, [u8; 32]) {
        let t = self.tree(oracle);
        // a remainder too small to relay is not re-bonded: it goes to the seizure output too
        let outs = if amount + bitaid_core::payouts::DUST > self.value {
            vec![(self.value, seizure.clone())]
        } else {
            vec![
                (amount, seizure.clone()),
                (self.value - amount, t.script_pubkey()),
            ]
        };
        let tx = txbuild::payout(self.op, &outs);
        let d = txbuild::scriptspend_digest(
            &tx,
            0,
            &[txbuild::txout(self.value, t.script_pubkey())],
            &t.scripts[bond_leaf::FORFEIT],
        );
        (tx, d)
    }
    /// A spend of this output by its FORFEIT leaf (the scoped key and the oracle pool) to `outs`,
    /// and the digest both sign.
    pub fn spend_to(&self, oracle: &XOnlyPublicKey, outs: &[(u64, ScriptBuf)]) -> (Transaction, [u8; 32]) {
        let t = self.tree(oracle);
        let tx = txbuild::payout(self.op, outs);
        let d = self.spend_digest(oracle, &tx);
        let _ = &t;
        (tx, d)
    }
    /// The digest the scoped key and the oracle sign for `tx` spending this output by its FORFEIT leaf.
    pub fn spend_digest(&self, oracle: &XOnlyPublicKey, tx: &Transaction) -> [u8; 32] {
        let t = self.tree(oracle);
        txbuild::scriptspend_digest(
            tx,
            0,
            &[txbuild::txout(self.value, t.script_pubkey())],
            &t.scripts[bond_leaf::FORFEIT],
        )
    }
    /// The same keys holding another output (a seat's stake).
    pub fn stake(&self, op: OutPoint, value: u64) -> Bond {
        Bond {
            op,
            value,
            ..self.clone()
        }
    }
    /// The pre-signed forfeitures' digests at a seat fee: one per step up to `max`, the whole unit,
    /// then the seat forfeiture refunding the fee.
    pub fn forfeit_digests(
        &self,
        oracle: &XOnlyPublicKey,
        fee: u64,
        seizure: &ScriptBuf,
        refund: &ScriptBuf,
        max: u64,
    ) -> Vec<[u8; 32]> {
        let mut v: Vec<[u8; 32]> = steps_upto(max)
            .iter()
            .map(|st| self.penalty_tx(oracle, st * fee / 10, seizure).1)
            .collect();
        // the whole unit, co-signed only on a finding confirmed by the staged review (§10.2, B.1)
        v.push(self.penalty_tx(oracle, self.value, seizure).1);
        v.push(self.penalty_tx(oracle, fee, refund).1);
        v
    }
    /// The entry bond's seizure, pre-signed when the arbitrator joins (§10.8, B.1): the whole bond
    /// into the holding output.
    pub fn entry_seizure(
        &self,
        oracle: &XOnlyPublicKey,
        preferred: Option<&XOnlyPublicKey>,
        holders: &[XOnlyPublicKey],
    ) -> Option<(Transaction, [u8; 32])> {
        let (t, _) = holding_tree_with(oracle, preferred, holders, &self.cold)?;
        Some(self.penalty_tx(oracle, self.value, &t.script_pubkey()))
    }
    /// A unit's release (§10.2): the whole output back under the bond's script, signed by the cold
    /// key and co-signed by the oracle once the case is closed and the review draw passed it over.
    pub fn release_tx(&self, oracle: &XOnlyPublicKey) -> (Transaction, [u8; 32]) {
        let t = self.tree(oracle);
        let tx = txbuild::payout(self.op, &[(self.value, t.script_pubkey())]);
        let d = txbuild::scriptspend_digest(
            &tx,
            0,
            &[txbuild::txout(self.value, t.script_pubkey())],
            &t.scripts[bond_leaf::WITHDRAW],
        );
        (tx, d)
    }
    /// Completes a release with the cold key's signature and the oracle's co-signature.
    pub fn release_witness(
        &self,
        oracle: &XOnlyPublicKey,
        tx: &mut Transaction,
        cold_sig: &[u8],
        osig: &[u8; 64],
    ) {
        let t = self.tree(oracle);
        tx.input[0].witness = Witness::from_slice(&[
            osig.to_vec(),
            cold_sig.to_vec(),
            t.scripts[bond_leaf::WITHDRAW].to_bytes(),
            t.control(bond_leaf::WITHDRAW).serialize(),
        ]);
    }
    /// Completes a forfeiture with the worker's pre-signature(s) (`witness_from_pre` or single
    /// 64B slice) and the oracle's co-signature.
    pub fn witness(
        &self,
        oracle: &XOnlyPublicKey,
        tx: &mut Transaction,
        pre: &[u8],
        osig: &[u8; 64],
    ) {
        let t = self.tree(oracle);
        tx.input[0].witness = Witness::from_slice(&[
            osig.to_vec(),
            pre.to_vec(),
            t.scripts[bond_leaf::FORFEIT].to_bytes(),
            t.control(bond_leaf::FORFEIT).serialize(),
        ]);
    }

    /// Completes a forfeiture witness from an encoded `Forfeits.sigs` / `Penalty.pre` string,
    /// supporting both 1-of-1 (`two_keys`) and multi-device `CHECKSIGADD` (`policy_and`).
    pub fn witness_from_pre(
        &self,
        oracle: &XOnlyPublicKey,
        tx: &mut Transaction,
        pre_str: &str,
        osig: &[u8; 64],
    ) -> bool {
        let pol = self.policy();
        let t = self.tree(oracle);
        let s = pre_str.trim();
        if pol.devices.len() == 1 {
            let Ok(pre_bytes) = hex::decode(s) else {
                return false;
            };
            if pre_bytes.len() != 64 {
                return false;
            }
            tx.input[0].witness = Witness::from_slice(&[
                osig.to_vec(),
                pre_bytes,
                t.scripts[bond_leaf::FORFEIT].to_bytes(),
                t.control(bond_leaf::FORFEIT).serialize(),
            ]);
            return true;
        }
        let parts: Vec<&str> = s.split(',').collect();
        if parts.len() != pol.devices.len() {
            return false;
        }
        let mut items = Vec::with_capacity(parts.len() + 3);
        items.push(osig.to_vec());
        let mut sigs_count = 0usize;
        // policy_and pops devices in forward order (d0 CHECKSIG, d1 CHECKSIGADD, ...), so the
        // witness stack lists device slots in reverse order above osig.
        for p in parts.iter().rev() {
            let p = p.trim();
            if p.is_empty() {
                items.push(vec![]);
            } else {
                let Ok(b) = hex::decode(p) else {
                    return false;
                };
                if b.len() != 64 {
                    return false;
                }
                sigs_count += 1;
                items.push(b);
            }
        }
        if sigs_count != pol.threshold {
            return false;
        }
        items.push(t.scripts[bond_leaf::FORFEIT].to_bytes());
        items.push(t.control(bond_leaf::FORFEIT).serialize());
        tx.input[0].witness = Witness::from_slice(&items);
        true
    }
}

pub fn schnorr_ok(key: &XOnlyPublicKey, digest: &[u8; 32], sig_hex: &str) -> bool {
    let Ok(b) = hex::decode(sig_hex) else {
        return false;
    };
    let Ok(sig) = bitcoin::secp256k1::schnorr::Signature::from_slice(&b) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(*digest), key)
        .is_ok()
}

/// One tier as every party can rebuild it from the log.
#[derive(Clone, Debug, Default)]
pub struct Tier {
    /// a stage of the staged review rather than an arbitration tier
    pub review: bool,
    pub escalator: String,
    pub offers: HashMap<String, Bond>,
    /// each offer's stated height
    pub offer_height: HashMap<String, u32>,
    pub seats: Vec<String>,
    pub fee_paid: bool,
    pub reveals: Vec<(String, Ballot)>,
    pub committed: bool,
    /// per seat, its stake and the verified pre-signed forfeitures of it
    pub forfeits: HashMap<String, (Bond, Vec<String>)>,
    /// per seat, the height it was seated at (the Seated or Reseated block)
    pub seat_height: HashMap<String, u32>,
    /// a review stage's one clock (§10.3): the later of its final valid roster and the last required
    /// confirmed payment; None while either is missing (the stage is pending and no commitment counts)
    pub stage_start: Option<u32>,
    /// per seat, its momentum when seated (§10.4), from every tier committed on chain before that height
    pub momentum: HashMap<String, f64>,
    /// seats that committed a vote (a commitment without a reveal is charged as incoherent)
    pub committers: Vec<String>,
    /// the transaction carrying the tier commitment
    pub commit_txid: Option<String>,
    /// every commitment of this tier on the chain whose reveals this node holds and that match it
    pub verified: Vec<String>,
    /// Forfeits messages, verified once momentum is known: (sender, stake, value, sigs)
    pub raw_forfeits: Vec<(String, String, u64, Vec<String>)>,
    /// opened by a dissenting arbitrator of the tier below, who bought the re-roll itself (§10.4)
    pub challenger: bool,
    /// where a forfeited seat's fee goes back to (the payer's refund script, from the Seated message)
    pub refund: Option<ScriptBuf>,
    /// seats that missed their commit deadline and were replaced
    pub forfeited: Vec<String>,
    /// seats that put up no stake by their stake deadline and were replaced, never paid (§10.4)
    pub unstaked: Vec<String>,
    /// review stages: seats that accepted (or took the seat by replacement), so owe a finding (§10.3)
    pub accepted: Vec<String>,
    /// review stages: seats taken from a leaver that pays for it, with the leaver and the agreed fee
    pub paid_in: HashMap<String, (String, u64)>,
    /// the offers the draw was made from, as the Seated message lists them (replacements are drawn
    /// from what is left of these, not from offers that arrived later)
    pub listed: Vec<String>,
    /// an arbitration tier that lapsed, and the block at which it did: its draw never anchored by
    /// the draw block plus the stake deadline, or a seat put up no stake by its deadline with no offer
    /// left to replace it. A lapsed tier decides nothing, like a hung one, and the next tier may open
    /// within the escalation window counted from this block (§10.5)
    pub lapsed_at: Option<u32>,
    /// whether that lapse lets the next tier open: only one the seats caused (a seat unstaked with no
    /// offer left). A draw never published or a panel never paid is the carrier's own doing, and
    /// carrying it on would let a carrier that dislikes its draw buy a fresh one (review of issue #1)
    pub lapse_carries: bool,
    /// seats that were drawn and put up no stake by their deadline: never drawn again for this case's
    /// later tiers (review of issue #1)
    pub nonstakers: Vec<String>,
    /// dual-live re-locked forfeiture candidates per seat: `[(bond, oracle_key, moved_sigs), ...]`
    pub forfeit_alts: HashMap<String, Vec<(Bond, XOnlyPublicKey, Vec<String>)>>,
}

/// Checks a seat's pre-signed forfeitures: the stake is the seat's case unit, an output of at least
/// `unit_value` under the seat-holder's bond script, and each signature is its scoped key's over that step's forfeiture, the
/// last over its seat forfeiture (the fee back to the payer's refund script).
#[allow(clippy::too_many_arguments)]
pub fn verify_forfeits(
    bond: &Bond,
    stake: &str,
    value: u64,
    sigs: &[String],
    oracle: &XOnlyPublicKey,
    fee: u64,
    seizure: &ScriptBuf,
    refund: &ScriptBuf,
    max: u64,
    case_value: u64,
    rpc: &Rpc,
) -> Option<Bond> {
    let st = bond.stake(OutPoint::from_str(stake).ok()?, value);
    let ds = st.forfeit_digests(oracle, fee, seizure, refund, max);
    (value >= unit_value(case_value, max, fee)
        && sigs.len() == ds.len()
        && ds
            .iter()
            .zip(sigs)
            .all(|(d, g)| bond.verify_forfeit_sig(d, g))
        // the named output itself: under the bond script and holding exactly the declared value, or the
        // pre-signed forfeitures (whose signatures commit to that amount) would be void on chain
        && rpc.output_paying(&st.op.txid.to_string(), st.op.vout, &bond.tree(oracle).script_pubkey())
            == Some(value))
        .then_some(st)
}

/// Whether a seat's Forfeits are well formed, whatever the momentum they were made for: its case
/// unit on chain under its bond's script, at least twice the case value, and every signature good
/// for some largest step. A seat that sent these put up a stake; whether the stake is large enough
/// for its momentum is checked before it is paid (`verify_forfeits`).
#[allow(clippy::too_many_arguments)]
pub fn stake_put_up(
    bond: &Bond,
    stake: &str,
    value: u64,
    sigs: &[String],
    oracle: &XOnlyPublicKey,
    fee: u64,
    seizure: &ScriptBuf,
    refund: &ScriptBuf,
    case_value: u64,
    rpc: &Rpc,
) -> bool {
    value >= 2 * case_value
        && STEP_SET.iter().any(|m| {
            steps_upto(*m).len() + 2 == sigs.len()
                && verify_forfeits(bond, stake, value, sigs, oracle, fee, seizure, refund, *m, 0, rpc).is_some()
        })
}

impl Tier {
    /// The tier's two-thirds verdict once committed on chain; a seat that never revealed counts as no
    /// vote toward the two thirds (the reveal deadline, §10.4).
    pub fn verdict(&self) -> Option<Ballot> {
        if !self.committed {
            return None;
        }
        let v: Vec<Ballot> = self.reveals.iter().map(|x| x.1.clone()).collect();
        // every arbitration panel decides at two thirds; a review stage's own two thirds is only
        // reported: the review counts votes across its stages (`Replay::review_state`, §10.3)
        supermajority(self.seats.len(), &v)
    }
}

/// Schedule parameters for the gated staged review (§10.3, PR #64 Amendment 3).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ReviewSchedule {
    pub prelim: usize,
    pub stage1_full: usize,
    pub stage2: usize,
    pub stage3: usize,
    /// One full-size round at this scale (30 in production): the expulsion floor is 80% of it.
    pub full_round: usize,
}

impl ReviewSchedule {
    pub const PROD: Self = Self {
        prelim: 3,
        stage1_full: 30,
        stage2: 30,
        stage3: 30,
        full_round: 30,
    };
    pub const PROTO: Self = Self {
        prelim: 3,
        stage1_full: 5,
        stage2: 5,
        stage3: 5,
        full_round: 5,
    };
    pub fn total_seats(self) -> usize {
        self.stage1_full + self.stage2 + self.stage3
    }

    /// The schedule for a network of `eligible` independent arbitrators (FaithStandard, §10.3): 80% of
    /// them at most, capped at the full schedule, the rest left for replacements. The preliminary
    /// stays at 3; the remainder splits over the stages in the full schedule's proportions. Below
    /// REVIEW_MIN_ELIGIBLE only the preliminary runs (later stages size 0). Counted once, at the
    /// review's draw block, so every node agrees and the sizes hold for the whole review.
    pub fn scaled(full: Self, eligible: usize) -> Self {
        let budget = (eligible * 4 / 5).min(full.total_seats());
        if eligible < REVIEW_MIN_ELIGIBLE || budget <= full.prelim {
            return Self { prelim: full.prelim, stage1_full: full.prelim, stage2: 0, stage3: 0, full_round: full.full_round };
        }
        let shares = [full.stage1_full - full.prelim, full.stage2, full.stage3];
        let whole: usize = shares.iter().sum();
        let rest = budget - full.prelim;
        let mut got: Vec<usize> = shares.iter().map(|f| rest * f / whole).collect();
        // what flooring left over goes to the earliest stages, never above their full size
        let mut left = rest - got.iter().sum::<usize>();
        for (i, g) in got.iter_mut().enumerate() {
            let room = shares[i] - *g;
            let add = room.min(left);
            *g += add;
            left -= add;
        }
        Self { prelim: full.prelim, stage1_full: full.prelim + got[0], stage2: got[1], stage3: got[2], full_round: full.full_round }
    }

    /// Matching fault votes expulsion needs (§10.3): max(80% of one full-size round, 80% of this
    /// review's seats); 24 at production scale, 72 of a full 90.
    pub fn expel_min(self) -> usize {
        (4 * self.full_round).div_ceil(5).max((4 * self.total_seats()).div_ceil(5))
    }

    /// Seats in one review tier under this schedule.
    pub fn size(self, tier: u32) -> usize {
        match review_round(tier) {
            0 => self.prelim,
            1 => self.stage1_full.saturating_sub(self.prelim),
            2 => self.stage2,
            _ => self.stage3,
        }
    }
}

/// The full review schedule at this scale (PROD in production).
pub const REVIEW_FULL: ReviewSchedule = ReviewSchedule::PROTO;
/// Below this many independent arbitrators only the 3-seat preliminary runs.
pub const REVIEW_MIN_ELIGIBLE: usize = 12;


/// Revealed votes and payment/completion state for one review group (preliminary or stage).
#[derive(Clone, Debug, Default)]
pub struct StageVotes {
    pub fee_paid: bool,
    pub committed: bool,
    pub reveals: Vec<(String, Ballot)>,
}

/// Final outcome on one review question (`fault` or `pay`), used for two-thirds symmetric
/// review momentum (§10.4, PR #64 Amendment 2 + PR #65 Amendment 4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct QuestionResult {
    pub winner_key: Vec<u8>,
    pub winner_votes: usize,
    pub total_cast: usize,
}

impl QuestionResult {
    /// True iff the winning side held at least two thirds of the votes cast on this question.
    pub fn has_two_thirds(&self) -> bool {
        self.total_cast > 0 && 3 * self.winner_votes >= 2 * self.total_cast
    }
}

/// Full deterministic evaluation of a two-key gated staged review with optional 3-seat opening.
#[derive(Clone, Debug, PartialEq)]
pub struct StagedReviewOutcome {
    pub state: ReviewState,
    pub fault_overturn: Option<Ballot>,
    pub pay_overturn: Option<Ballot>,
    /// True only when `fault_key` itself reaches 80% (72/90 in production) — never on pay-only overturn.
    pub fault_strong: bool,
    /// Closed via unanimous 3/3 valid upholds on both questions (never grants future immunity against fresh flags).
    pub prelim_clear: bool,
    /// Waiting because too few independent arbitrators are eligible for its next panel: pending, with
    /// no finding either way, and drawn again once enough are.
    pub insufficient_reviewers: bool,
    pub paid_seats: usize,
    pub fault_result: Option<QuestionResult>,
    pub pay_result: Option<QuestionResult>,
}

fn best_alternative_for(
    fv: &Ballot,
    stage1_reveals: &[(String, Ballot)],
    key_fn: fn(&Ballot) -> Vec<u8>,
) -> Option<(Vec<u8>, Ballot)> {
    let orig_k = key_fn(fv);
    let mut counts: std::collections::BTreeMap<Vec<u8>, (usize, Ballot)> = Default::default();
    for (_, b) in stage1_reveals {
        let k = key_fn(b);
        if k != orig_k {
            counts.entry(k).or_insert((0, b.clone())).0 += 1;
        }
    }
    let best = counts.values().map(|x| x.0).max()?;
    counts
        .into_iter()
        .find(|(_, (c, _))| *c == best)
        .map(|(k, (_, b))| (k, b))
}

/// Evaluates a two-key gated staged review across optional 3-seat opening (`prelim`) and stages `1..=3`
/// (`PR #63` two-key tally, `PR #64` 3-reviewer opening & unpaid sampled duty, `PR #65` 2/3 momentum).
pub fn evaluate_staged_review(
    fv: &Ballot,
    sched: ReviewSchedule,
    prelim: Option<&StageVotes>,
    stages: [&Option<StageVotes>; 3],
    flagged: bool,
    review_pool: usize,
) -> StagedReviewOutcome {
    let fk0 = fault_key(fv);
    let pk0 = pay_key(fv);
    let mut paid_seats = 0usize;

    // a pool too small to seat the next stage only delays the review, random or flagged
    // (FaithStandard): it stays pending, marked as short of reviewers, and is drawn again once enough
    // are eligible; it never clears the verdict (`Replay::review_short` says what it holds meanwhile)
    if sched.prelim > 0 && prelim.is_none() {
        let short = review_pool < sched.prelim;
        return StagedReviewOutcome {
            state: ReviewState::Pending(0),
            fault_overturn: None,
            pay_overturn: None,
            fault_strong: false,
            prelim_clear: false,
            insufficient_reviewers: short,
            paid_seats,
            fault_result: None,
            pay_result: None,
        };
    }

    if let Some(pre) = prelim {
        if flagged && pre.fee_paid {
            paid_seats += sched.prelim;
        }
        if !pre.committed || (flagged && !pre.fee_paid) {
            return StagedReviewOutcome {
                state: ReviewState::Pending(0),
                fault_overturn: None,
                pay_overturn: None,
                fault_strong: false,
                prelim_clear: false,
                insufficient_reviewers: false,
                paid_seats,
                fault_result: None,
                pay_result: None,
            };
        }
        let all_revealed = pre.reveals.len() == sched.prelim;
        let all_uphold = pre
            .reveals
            .iter()
            .all(|(_, b)| fault_key(b) == fk0 && pay_key(b) == pk0);
        if all_revealed && all_uphold {
            return StagedReviewOutcome {
                state: ReviewState::Cleared(0),
                fault_overturn: None,
                pay_overturn: None,
                fault_strong: false,
                prelim_clear: true,
                insufficient_reviewers: false,
                paid_seats,
                fault_result: Some(QuestionResult {
                    winner_key: fk0,
                    winner_votes: sched.prelim,
                    total_cast: sched.prelim,
                }),
                pay_result: Some(QuestionResult {
                    winner_key: pk0,
                    winner_votes: sched.prelim,
                    total_cast: sched.prelim,
                }),
            };
        }
    }

    let mut all_reveals: Vec<(String, Ballot)> = Vec::new();
    let stage_sizes = [
        sched.stage1_full - if prelim.is_some() { sched.prelim } else { 0 },
        sched.stage2,
        sched.stage3,
    ];

    let mut stage1_all: Vec<(String, Ballot)> = prelim.map(|p| p.reveals.clone()).unwrap_or_default();
    let mut best_fault: Option<(Vec<u8>, Ballot)> = None;
    let mut best_pay: Option<(Vec<u8>, Ballot)> = None;

    for st in 1usize..=3 {
        let Some(t) = stages[st - 1] else {
            // a pool too small for the stage, or a network small enough that the schedule has no
            // such stage
            // the pool left (earlier reviewers already excluded) against this round's own seats;
            // cumulative sizes are only for the voting thresholds (Astra's review)
            let short = review_pool < stage_sizes[st - 1] || stage_sizes[st - 1] == 0;
            return StagedReviewOutcome {
                state: ReviewState::Pending(st as u32),
                fault_overturn: None,
                pay_overturn: None,
                fault_strong: false,
                prelim_clear: false,
                insufficient_reviewers: short,
                paid_seats,
                fault_result: None,
                pay_result: None,
            };
        };
        if flagged && t.fee_paid {
            paid_seats += stage_sizes[st - 1];
        }
        if !t.committed || (flagged && !t.fee_paid) {
            return StagedReviewOutcome {
                state: ReviewState::Pending(st as u32),
                fault_overturn: None,
                pay_overturn: None,
                fault_strong: false,
                prelim_clear: false,
                insufficient_reviewers: false,
                paid_seats,
                fault_result: None,
                pay_result: None,
            };
        }
        if st == 1 {
            stage1_all.extend(t.reveals.iter().cloned());
            all_reveals.extend(stage1_all.iter().cloned());
            best_fault = best_alternative_for(fv, &stage1_all, fault_key);
            best_pay = best_alternative_for(fv, &stage1_all, pay_key);
        } else {
            all_reveals.extend(t.reveals.iter().cloned());
        }

        let fc = best_fault
            .as_ref()
            .map(|(k, _)| all_reveals.iter().filter(|(_, b)| fault_key(b) == *k).count())
            .unwrap_or(0);
        let pc = best_pay
            .as_ref()
            .map(|(k, _)| all_reveals.iter().filter(|(_, b)| pay_key(b) == *k).count())
            .unwrap_or(0);

        let pass = |c: usize| -> bool {
            match st {
                1 => 2 * c >= sched.stage1_full,
                // half the cumulative scheduled seats (rounds differ in size once scaled)
                2 => 2 * c >= sched.stage1_full + sched.stage2,
                _ => 3 * c >= 2 * sched.total_seats(),
            }
        };
        let f_pass = pass(fc);
        let p_pass = pass(pc);

        let finalize_question = |orig_k: &Vec<u8>,
                                 best: &Option<(Vec<u8>, Ballot)>,
                                 alt_cnt: usize,
                                 key_fn: fn(&Ballot) -> Vec<u8>,
                                 won: bool|
         -> QuestionResult {
            let cast = all_reveals.len();
            if won {
                if let Some((ak, _)) = best {
                    return QuestionResult {
                        winner_key: ak.clone(),
                        winner_votes: alt_cnt,
                        total_cast: cast,
                    };
                }
            }
            let keep_cnt = all_reveals.iter().filter(|(_, b)| &key_fn(b) == orig_k).count();
            QuestionResult {
                winner_key: orig_k.clone(),
                winner_votes: keep_cnt,
                total_cast: cast,
            }
        };

        if !f_pass && !p_pass {
            return StagedReviewOutcome {
                state: ReviewState::Cleared(st as u32),
                fault_overturn: None,
                pay_overturn: None,
                fault_strong: false,
                prelim_clear: false,
                insufficient_reviewers: false,
                paid_seats,
                fault_result: Some(finalize_question(&fk0, &best_fault, fc, fault_key, false)),
                pay_result: Some(finalize_question(&pk0, &best_pay, pc, pay_key, false)),
            };
        }

        if st == 3 {
            let fault_overturn = f_pass.then(|| best_fault.as_ref().unwrap().1.clone());
            let pay_overturn = p_pass.then(|| best_pay.as_ref().unwrap().1.clone());
            let merged = merge_review_ballot(fv, fault_overturn.as_ref(), pay_overturn.as_ref());
            // expulsion: 80% of the seats and never fewer than 80% of one full-size round, so a
            // small network's review can overturn and move bonds but never expel
            let fault_strong = f_pass && fc >= sched.expel_min();
            return StagedReviewOutcome {
                state: ReviewState::Confirmed(merged),
                fault_overturn,
                pay_overturn,
                fault_strong,
                prelim_clear: false,
                insufficient_reviewers: false,
                paid_seats,
                fault_result: Some(finalize_question(&fk0, &best_fault, fc, fault_key, f_pass)),
                pay_result: Some(finalize_question(&pk0, &best_pay, pc, pay_key, p_pass)),
            };
        }
    }

    StagedReviewOutcome {
        state: ReviewState::Cleared(3),
        fault_overturn: None,
        pay_overturn: None,
        fault_strong: false,
        prelim_clear: false,
        insufficient_reviewers: false,
        paid_seats,
        fault_result: None,
        pay_result: None,
    }
}

/// Where a case's staged review stands (§10.3).
#[derive(Clone, Debug, PartialEq, Default)]
pub enum ReviewState {
    /// the draw passed the case over, or its block is not yet mined
    #[default]
    NotDrawn,
    /// drawn; stage `s` is due or under way
    Pending(u32),
    /// the count stopped at this stage (its gate not met) or the pool could not seat the next: the
    /// verdict stands
    Cleared(u32),
    /// three panels together gave another verdict two thirds of their votes (the gated rule, §10.3)
    Confirmed(Ballot),
}

/// The outcome of a case's review draw.
#[derive(Clone, Debug)]
pub struct ReviewDraw {
    pub height: u32,
    pub split: bool,
    pub rate_bp: u64,
    pub drawn: bool,
}

/// A forfeiture the final ruling calls for.
#[derive(Clone, Debug)]
pub struct Penalty {
    pub arbitrator: String,
    pub tier: u32,
    pub step: u64,
    pub amount: u64,
    pub bond: Bond,
    pub pre: String,
    pub tx: Transaction,
    pub digest: [u8; 32],
}

/// A flagged review that ended with its preliminary panel's unanimous clearance, once another flag opened
/// the next one.
#[derive(Clone, Debug)]
pub struct PastReview {
    pub budget: ReviewBudget,
    pub reviews: BTreeMap<u32, Tier>,
    pub outcome: StagedReviewOutcome,
}

/// A case's arbitration replayed from the log: every check the pool makes, made again by whoever
/// replays it, so the pool, the archivists and the parties reach the same penalties and distribution.
#[derive(Clone, Debug)]
pub struct Replay {
    pub case: String,
    pub base_fee: u64,
    pub oracle: XOnlyPublicKey,
    pub archivists: Vec<String>,
    /// what each archivist is owed for keeping the evidence of a case overturned on review, at the price
    /// it quoted before anyone disputed the case (`StorageQuote`)
    pub storage: Vec<(String, u64)>,
    /// the independent hosts drawn for a case under review, who share what its seizure leaves over
    pub hosts: crate::hosts::Drawn,
    /// the case's seizure output, and who holds it with the pool
    pub seizure: Option<(ScriptTree, KeyPolicy)>,
    pub holders: Vec<String>,
    /// a case nobody signed for the caller (§3.6): no attending vote was ever opened, and its deposit pays
    /// back the panel fees of the claims that were upheld
    pub unsigned: bool,
    /// the parties: caller and seats, with the seats' payout scripts
    pub parties: Vec<(String, Option<ScriptBuf>)>,
    pub tiers: BTreeMap<u32, Tier>,
    /// stages of the staged review, by tier number (REVIEW_BASE + s)
    pub reviews: BTreeMap<u32, Tier>,
    /// the reviews of the case before this one, in order
    pub past: Vec<PastReview>,
    /// who convenes the staged review: the case's first archivist in the prototype
    pub convener: Option<String>,
    /// where the staged review stands, as of the replay
    pub review: ReviewState,
    /// full two-key staged review outcome when evaluated
    pub review_outcome: Option<StagedReviewOutcome>,
    /// each registered arbitrator's entry bond and its verified pre-signed seizure
    pub entries: HashMap<String, (Bond, String, Vec<XOnlyPublicKey>)>,
    /// the preferred key each `(arbitrator, bond_op)` entry seizure holding output was built with (B.1), if any
    pub entry_pref: HashMap<(String, OutPoint), Option<XOnlyPublicKey>>,
    /// per arbitrator, the other cases in which it voted for a verdict a staged review overturned
    pub prior_overturns: HashMap<String, usize>,
    /// the bonded arbitrator that flagged the case, if the draw passed it over (§10.3)
    pub flagger: Option<String>,
    /// the accepted flag's budget: the review's only funding, whole before its first draw
    pub budget: Option<ReviewBudget>,
    /// where each flagger of the case is paid: the payout of its registered bond
    pub flagger_spks: HashMap<String, ScriptBuf>,
    /// funded flags the case can't use (not the first valid one, or a random draw took it): each
    /// goes back whole to its flagger
    pub unused_flags: Vec<ReviewBudget>,
    /// each attendee's bond and its pre-signed forfeitures: [loser-pays fee, lapse (25%), whole bond, no-show]
    pub loser_pays: HashMap<String, (Bond, Vec<String>)>,
    /// caller's per-case refund script for §12 capped no-show restitution
    pub caller_spk: Option<ScriptBuf>,
    /// each responder's first Accept (height, claimed_eta_secs) for timely-release replay
    pub seat_accepts: HashMap<String, (u32, u32)>,
    /// each responder's first Release height for timely-release replay
    pub seat_releases: HashMap<String, u32>,
    /// height of the case's roster (fallback when Accept is absent from local history)
    pub roster_height: Option<u32>,
    /// the case's pots and template, to price a harmed responder's loss (§12)
    pub pots: [u64; 3],
    pub template: wire::Template,
    /// one tier-1 panel fee: what a losing attendee pays
    pub loser_fee: u64,
    /// the number of attending seats
    pub seats_n: usize,
    /// the attending vote reached 80% on its own: an escalation of a settled vote charges no loser
    pub attending_settled: bool,
    /// each attendee's revealed ballot, matching its first commitment
    pub ballots: HashMap<String, Ballot>,
    /// units already released under their bonds' scripts: (tier, arbitrator)
    pub released: Vec<(u32, String)>,
    /// entry bonds a confirmed review reaches but can no longer collect: a block spent them another way
    pub entry_gone: BTreeMap<String, OutPoint>,
    /// registered arbitrators who sat on none of the case's tiers: those a review could be drawn from
    pub review_pool: usize,
    /// The review's schedule, sized to the independent arbitrators registered at its draw block.
    pub review_sched: Option<ReviewSchedule>,
    /// A flagged review that waited for the network to reach the floor: the block its later rounds
    /// were sized at, and the earliest base for its next draw.
    pub review_resume_h: Option<u32>,
    /// The review's next panel cannot be drawn yet for want of eligible reviewers: it waits and is
    /// drawn again when enough are eligible (FaithStandard: delay, never brick).
    pub review_short: bool,
    /// The case's caller and responders: never on its review.
    pub case_parties: std::collections::HashSet<String>,
    /// arbitrators whose overdue bills here another case's confirmed review collects with its own claim
    pub other_claims: std::collections::HashSet<String>,
    /// what every reviewed case reserves against entry bonds, and the block it is read at
    pub book: noshow::Book,
    pub bill_height: u32,
    /// The verdict review's no-show bills (§10.3), with whether each is paid by its due block.
    pub noshow_bills: Vec<NoShowBill>,
    /// payments of those bills the case holds, each with where it goes
    pub noshow_deposits: Vec<noshow::Deposit>,
    /// entry bonds whose overdue bills were collected: that move, whose last output holds the rest
    pub bills_taken: HashMap<String, (Transaction, OutPoint, u64)>,
    /// each registered arbitrator's payout
    pub registry_spks: HashMap<String, ScriptBuf>,
    /// per-outpoint co-signing oracle key for re-locked bonds (handles oracle_key rotation)
    pub bond_oracles: HashMap<OutPoint, XOnlyPublicKey>,
    /// dual-live tier-0 forfeiture candidates across re-lock hops: `[ (bond, oracle, sigs), ... ]`
    pub loser_pays_alts: HashMap<String, Vec<(Bond, XOnlyPublicKey, Vec<String>)>>,
    /// dual-live entry-bond seizure candidates across re-lock hops
    pub entry_alts: HashMap<String, Vec<(Bond, XOnlyPublicKey, Option<XOnlyPublicKey>, String, Vec<XOnlyPublicKey>)>>,
    /// chain-anchored `(block_hash, case_id)` seed for systematic fallback integer rounding (§11.11)
    pub fallback_seed: Option<(String, String)>,
    /// archival nodes that may not sit on this case's panels (§3.6)
    pub barred: Vec<(String, u64)>,
    /// those of them that proved to keep the case, once the blocks for it are over
    /// An unsigned case without them yet has something to distribute that cannot be read yet (`waits`)
    pub keepers: Option<crate::keeping::Keepers>,
    /// Signed clip catalog built from `Msg::Evidence` records for clip-derived monitoring (§11.4.1).
    pub clip_catalog:
        std::collections::BTreeSet<bitaid_core::packages::SignedClip>,
}

impl Replay {
    /// Returns the oracle key governing `op` (updated across re-locks, else the case oracle).
    pub fn bond_oracle(&self, op: &OutPoint) -> XOnlyPublicKey {
        self.bond_oracles.get(op).copied().unwrap_or(self.oracle)
    }

    pub fn fallback_seed_ref(&self) -> Option<(&str, &str)> {
        self.fallback_seed
            .as_ref()
            .map(|(h, c)| (h.as_str(), c.as_str()))
    }

    /// Resolves any clip-referenced monitoring waits on `v` using this replay's signed clip catalog.
    /// On failure, clears `monitoring_intervals` on clip-referenced Transfer outcomes so settlement
    /// rejects them instead of trusting untyped or mismatched intervals.
    pub fn resolve_ballot(&self, v: &Ballot) -> Ballot {
        resolve_ballot_or_clear(v, &self.clip_catalog)
    }
}

impl Replay {
    /// The case replayed, each seat's momentum taken from every case in the log (§10.4) and its
    /// forfeitures verified against the steps that momentum calls for.
    pub fn build(hist: &[Envelope], a: &Alerted, r: &Rostered, rpc: &Rpc) -> Option<Replay> {
        let rc = crate::relock::RelockChain::from_history(hist, rpc, &a.oracle_key);
        let rp = Replay::build_core_with_relock(hist, a, r, rpc, Some(&rc))?;
        let mut rp = Self::with_entries(hist, a, r, rpc, &rc, rp);
        // A bill in A and misconduct in B must draw from a single holding spend in B.
        if !rp.debtor_names().is_empty() {
            for e in hist {
                let Msg::Alert { case_id, .. } = &e.msg else { continue };
                let reviewed = hist.iter().any(|x| x.msg.case_id() == Some(case_id.as_str())
                    && matches!(&x.msg, Msg::Seated { tier, .. } if is_review(*tier)));
                if *case_id == rp.case || !reviewed { continue; }
                let Some(other) = crate::relock::decode_alert(e, rpc) else { continue };
                if other.oracle_key != a.oracle_key { continue; }
                let Some(roster) = pinned_roster(hist, &other, rpc) else { continue };
                let Some(core) = Self::core_with_book(hist, &other, &roster, rpc, Some(&rc), rp.book.clone()) else { continue };
                if core.overturned_voters().is_empty() { continue; }
                let full = Self::with_entries(hist, &other, &roster, rpc, &rc, core);
                for (w, claim) in full.misconduct_claims(&other, &roster) {
                    if claim != Some(0) && full.entries.contains_key(&w) {
                        rp.other_claims.insert(w);
                    }
                }
            }
        }
        Some(rp)
    }

    fn with_entries(hist: &[Envelope], a: &Alerted, r: &Rostered, rpc: &Rpc,
        rc: &crate::relock::RelockChain, mut rp: Replay) -> Replay {
        let oracle = rp.oracle;
        // entry bonds and their seizures, pre-signed at joining under the registry case (B.1)
        let reg = registry_case();
        for e in hist
            .iter()
            .filter(|e| e.msg.case_id() == Some(reg.as_str()))
        {
            if let Msg::Forfeits {
                sigs,
                stake,
                holders,
                preferred,
                ..
            } = &e.msg
            {
                let holders: Vec<XOnlyPublicKey> =
                    holders.iter().filter_map(|h| wire::xonly(h)).collect();
                let Some(b) = hist.iter().find_map(|x| match &x.msg {
                    Msg::SeatOffer { case_id, .. } if *case_id == reg && x.sender == e.sender => {
                        Bond::from_offer(&x.msg)
                    }
                    _ => None,
                }) else {
                    continue;
                };
                let seed_oracle = rc
                    .hops_by_old
                    .get(&b.op)
                    .and_then(|h| h.old_desc.oracle_xonly().ok())
                    .unwrap_or(oracle);
                // only empty or the matching pool's committed preferred key: an arbitrator never
                // names a key of its own choosing for its holding output
                let seed_pref = if preferred.is_empty() {
                    None
                } else if seed_oracle == oracle {
                    if *preferred == a.preferred_key {
                        wire::xonly(preferred)
                    } else {
                        continue;
                    }
                } else {
                    match wire::xonly(preferred) {
                        Some(p) if p != seed_oracle => Some(p),
                        _ => continue,
                    }
                };
                let Some((_, d)) = b.entry_seizure(&seed_oracle, seed_pref.as_ref(), &holders) else {
                    continue;
                };
                if b.op.to_string() == *stake
                    && sigs.first().is_some_and(|g| b.verify_forfeit_sig(&d, g))
                {
                    if !rp.entries.contains_key(&e.sender) {
                        let raw_cands = rc.active_entry_candidates(
                            &b,
                            seed_oracle,
                            seed_pref,
                            &sigs[0],
                            &holders,
                            rpc,
                        );
                        let case_pref = wire::xonly(&a.preferred_key);
                        // Under the case's own pool, only that pool's preferred key. Under another
                        // pool, a named key counts only on a re-lock the chain confirmed out of a bond
                        // this pool guarded: its co-signers checked the key first. What the arbitrator
                        // alone recorded about an earlier pool proves nothing.
                        let cands: Vec<_> = raw_cands
                            .into_iter()
                            .filter(|(cb, co, cpref, _, _)| {
                                if *cpref == Some(*co) {
                                    return false;
                                }
                                if *co == oracle {
                                    return cpref.is_none() || *cpref == case_pref;
                                }
                                cpref.is_none() || rc.vouched_by(&cb.op, &oracle, case_pref.as_ref(), rpc)
                            })
                            .collect();
                        if cands.is_empty() {
                            continue;
                        }
                        for (cb, co, cpref, _, _) in &cands {
                            rp.bond_oracles.insert(cb.op, *co);
                            rp.entry_pref.insert((e.sender.clone(), cb.op), *cpref);
                        }
                        let (pb, _, _, psig, ph) = cands[0].clone();
                        rp.entries.insert(e.sender.clone(), (pb, psig, ph));
                        rp.entry_alts.insert(e.sender.clone(), cands);
                    }
                }
            }
        }
        let logs = ledger(hist, rpc, &crate::case::pool_id_full(&a.oracle_key, &a.attest_key, &a.preferred_key));
        for (w, cases) in overturned_votes(&logs) {
            let n = cases.iter().filter(|c| **c != rp.case).count();
            rp.prior_overturns.insert(w, n);
        }
        let seizure = rp.seizure_spk();
        let (oracle, base_fee) = (rp.oracle, rp.base_fee);
        let case_value: u64 = a.template.pots.iter().sum();
        let mut new_oracles = Vec::new();
        for (k, t) in rp.tiers.iter_mut() {
            let fee = seat_fee(base_fee, *k);
            let heights: Vec<(String, u32)> =
                t.seat_height.iter().map(|(s, h)| (s.clone(), *h)).collect();
            for (s, h) in heights {
                t.momentum.insert(s.clone(), momentum(&logs, &s, h));
            }
            let (Some(spk), Some(refund)) = (seizure.as_ref(), t.refund.clone()) else {
                continue;
            };
            for (s, stake, value, sigs) in t.raw_forfeits.clone() {
                let Some(b) = t.offers.get(&s) else { continue };
                if t.forfeits.contains_key(&s) {
                    continue;
                }
                let max = max_step(t.momentum.get(&s).copied().unwrap_or(0.0));
                if let Some(st) = verify_forfeits(
                    b, &stake, value, &sigs, &oracle, fee, spk, &refund, max, case_value, rpc,
                ) {
                    let cands = rc.active_forfeit_candidates(&st, oracle, &sigs, &rp.case, *k, rpc);
                    for (cb, co, _) in &cands {
                        new_oracles.push((cb.op, *co));
                    }
                    let (pb, _, psigs) = cands[0].clone();
                    t.forfeits.insert(s.clone(), (pb, psigs));
                    t.forfeit_alts.insert(s, cands);
                }
            }
        }
        for (op, co) in new_oracles {
            rp.bond_oracles.insert(op, co);
        }
        // units already released: a finding after their release falls on the entry bond (§10.8)
        for (k, w, b) in rp.units() {
            let bo = rp.bond_oracle(&b.op);
            if rpc
                .tx_height(&b.release_tx(&bo).0.compute_txid().to_string())
                .is_some()
            {
                rp.released.push((k, w));
            }
        }
        for (w, (b, _, holders)) in &rp.entries {
            let Some(pay) = rp.bill_move(w).filter(|p| !p.is_empty()) else { continue };
            let (bo, spk) = (rp.bond_oracle(&b.op), rp.seizure_spk().unwrap_or_default());
            let pref = rp.entry_preferred(a, w, &b.op, &bo);
            let mv = b.entry_seizure(&bo, pref.as_ref(), holders).and_then(|(tx, _)| {
                let (tree, _) = holding_tree_with(&bo, pref.as_ref(), holders, &b.cold)?;
                let (mv, _, _) = noshow::move_from_holding(&tree, &tx, b.value, 0, &spk, pay)?;
                let (left, sats) = noshow::left_in_holding(&tree, &mv)?;
                Some((mv, left, sats))
            });
            if let Some(t) = mv.filter(|x| rpc.tx_confirmed(&x.0.compute_txid()) == Ok(true)) {
                rp.bills_taken.insert(w.clone(), t);
            }
        }
        rp.mark_gone_entries(a, r, rpc);
        rp
    }

    /// The case replayed from the log without momentum: who opened each tier, the draw, fees, reveals,
    /// the commitment on chain.
    pub fn build_core(hist: &[Envelope], a: &Alerted, r: &Rostered, rpc: &Rpc) -> Option<Replay> {
        let rc = crate::relock::RelockChain::from_history(hist, rpc, &a.oracle_key);
        Self::build_core_with_relock(hist, a, r, rpc, Some(&rc))
    }

    /// Replays core case state; when `rc` is `None`, skips re-lock resolution (used by `relock.rs`
    /// to inspect closed cases without recursion).
    pub fn build_core_with_relock(
        hist: &[Envelope],
        a: &Alerted,
        r: &Rostered,
        rpc: &Rpc,
        rc: Option<&crate::relock::RelockChain>,
    ) -> Option<Replay> {
        let book = noshow::Book::scan(hist, rpc, a, r, rc);
        Self::core_with_book(hist, a, r, rpc, rc, book)
    }

    /// The case before anything of its log is read.
    pub(crate) fn blank(a: &Alerted, r: &Rostered, book: noshow::Book) -> Option<Replay> {
        let oracle = wire::xonly(&a.oracle_key)?;
        let case = a.case_hex.clone();
        let mut parties = vec![(a.caller.clone(), None)];
        for (i, s) in r.seats.iter().enumerate() {
            parties.push((s.clone(), r.payout_spks.get(i).cloned()));
        }
        Some(Replay {
            case: case.clone(),
            base_fee: a.template.arb_fee,
            oracle,
            archivists: r.archivists.clone(),
            storage: vec![],
            hosts: Default::default(),
            seizure: case_seizure(a, Some(r)),
            holders: seizure_holders(a, r),
            unsigned: is_unsigned(r),
            parties,
            tiers: BTreeMap::new(),
            reviews: BTreeMap::new(),
            convener: r.archivists.first().cloned(),
            review: ReviewState::NotDrawn,
            review_outcome: None,
            entries: HashMap::new(),
            entry_pref: HashMap::new(),
            prior_overturns: HashMap::new(),
            flagger: None,
            budget: None,
            past: vec![],
            unused_flags: vec![],
            flagger_spks: HashMap::new(),
            released: vec![],
            entry_gone: BTreeMap::new(),
            review_pool: usize::MAX,
            review_sched: None,
            review_resume_h: None,
            review_short: false,
            case_parties: Default::default(),
            book,
            other_claims: Default::default(),
            bill_height: 0,
            noshow_bills: vec![],
            noshow_deposits: vec![],
            bills_taken: HashMap::new(),
            registry_spks: HashMap::new(),
            loser_pays: HashMap::new(),
            caller_spk: caller_restitution_spk(a),
            seat_accepts: HashMap::new(),
            seat_releases: HashMap::new(),
            roster_height: None,
            ballots: HashMap::new(),
            loser_fee: loser_fee(a),
            pots: a.template.pots,
            template: a.template.clone(),
            seats_n: r.seats.len(),
            attending_settled: false,
            bond_oracles: HashMap::new(),
            loser_pays_alts: HashMap::new(),
            entry_alts: HashMap::new(),
            fallback_seed: None,
            barred: vec![],
            keepers: None,
            clip_catalog: Default::default(),
        })
    }

    fn core_with_book(hist: &[Envelope], a: &Alerted, r: &Rostered, rpc: &Rpc,
        rc: Option<&crate::relock::RelockChain>, book: noshow::Book) -> Option<Replay> {
        let mut rp = Self::blank(a, r, book)?;
        let (oracle, case) = (rp.oracle, rp.case.clone());
        rp.bill_height = rpc.height();
        rp.registry_spks = registry(hist).into_iter().map(|(w, b)| (w, b.payout)).collect();
        if rp.unsigned {
            rp.barred = crate::stall_live::barred(hist, a, r, rpc)?;
            rp.keepers = crate::stall_live::keepers(hist, a, r, rpc, &rp.barred);
        }
        let mine: Vec<&Envelope> = hist
            .iter()
            .filter(|e| e.msg.case_id() == Some(case.as_str()))
            .collect();
        rp.clip_catalog = clip_catalog_with_rpc(&mine, a, r, rpc);
        for e in &mine {
            match &e.msg {
                Msg::Accept { claimed_eta_secs, .. } => {
                    rp.seat_accepts
                        .entry(e.sender.clone())
                        .or_insert((e.height, *claimed_eta_secs));
                }
                Msg::Release { at_height, .. } => {
                    let h = (*at_height).max(e.height);
                    rp.seat_releases.entry(e.sender.clone()).or_insert(h);
                }
                Msg::Roster { set_version, .. }
                    if *set_version == r.set_version && e.sender == a.caller =>
                {
                    rp.roster_height.get_or_insert(e.height);
                }
                _ => {}
            }
        }
        // the attending vote and each attendee's loser-pays forfeiture (§9)
        let vote = attending_vote(&mine, a, r, rpc);
        if let Some(v) = &vote {
            rp.ballots = v.ballots.clone();
        }
        let bv: Vec<Ballot> = rp.ballots.values().cloned().collect();
        rp.attending_settled = !bv.is_empty()
            && matches!(
                crate::settle::decide(r.seats.len(), a.template.pots, &a.template, &bv),
                crate::settle::Decision::Settled(_)
            );
        // each attendee's forfeitures: with the exit its accept carries them (§3.6), and otherwise it signs
        // them for the roster. Only a complete set counts, every signature valid: the bond and the case fix
        // the digests, so any complete set is as good as any other
        let mut stakes: Vec<(String, Bond, Vec<String>)> = vec![];
        if a.stall.is_some() {
            stakes.extend((0..r.seats.len()).filter_map(|i| staked_accept(&mine, a, r, i, rpc).map(|(b, g)| (r.seats[i].clone(), b, g))));
        } else if let Some(spk) = rp.seizure_spk() {
            for e in &mine {
                let Msg::Forfeits { tier: 0, sigs, .. } = &e.msg else { continue };
                if stakes.iter().any(|x| x.0 == e.sender) {
                    continue;
                }
                let Some(b) = accepted_bond(&mine, &e.sender, rpc) else { continue };
                let ds = attendee_forfeit_digests_for_case(a, &b, &oracle, loser_fee(a), &spk);
                if sigs.len() == ds.len() && ds.iter().zip(sigs).all(|(d, sg)| b.verify_forfeit_sig(d, sg)) {
                    stakes.push((e.sender.clone(), b, sigs.clone()));
                }
            }
        }
        for (w, b, sigs) in stakes {
            let Some(relock) = rc else {
                rp.loser_pays.insert(w, (b, sigs));
                continue;
            };
            let cands = relock.active_forfeit_candidates(&b, oracle, &sigs, &case, 0, rpc);
            for (cb, co, _) in &cands {
                rp.bond_oracles.insert(cb.op, *co);
            }
            let (pb, _, psigs) = cands[0].clone();
            rp.loser_pays.insert(w.clone(), (pb, psigs));
            rp.loser_pays_alts.insert(w, cands);
        }
        // tier by tier, since who may open a tier depends on the tier below it
        let max = mine
            .iter()
            .filter_map(|e| match &e.msg {
                Msg::Escalate { tier, .. } if !is_review(*tier) => Some(*tier),
                _ => None,
            })
            .max()
            .unwrap_or(0);
        for k in 1..=max {
            let prev = rp.tiers.get(&(k - 1)).cloned();
            // who opens tier k: a party, or a dissenter of tier k-1 buying the re-roll itself (§10.4)
            let mut opener: Option<(String, bool)> = None;
            // a tier above the first is opened only within the escalation window of the tier below:
            // by an escalation anchored no later than `dispute_blocks` after the block of that tier's
            // first commitment. One anchored later opens nothing: the verdict below is final, the
            // pots are paid on it, and no later panel changes what anyone owes
            let close = if k >= 2 {
                match rp.appeal_closes(rpc, a, k) {
                    Some(h) => h,
                    None => break,
                }
            } else {
                u32::MAX
            };
            // every party or dissenter who appealed within the window may carry the tier: the first
            // to appeal fixes its draw block, and the first draw anchored counts, from whichever of
            // them published it (review finding: the winner below opened the appeal for the price of
            // one record and never drew it, and the loser's own appeal was ignored)
            let mut carriers: Vec<(String, bool)> = vec![];
            let mut first_h: Option<u32> = None;
            let mut esc: Vec<&&Envelope> = mine
                .iter()
                .filter(|e| matches!(&e.msg, Msg::Escalate { tier, .. } if *tier == k) && e.height <= close)
                .collect();
            esc.sort_by(|x, y| (x.height, &x.sender).cmp(&(y.height, &y.sender)));
            for e in esc {
                let s = &e.sender;
                let challenger = if rp.parties.iter().any(|p| &p.0 == s) {
                    false
                } else {
                    let dissent = prev.as_ref().and_then(|pt| {
                        let pv = pt.verdict()?;
                        Some(pt.reveals.iter().any(|(x, v)| x == s && verdict_key(v) != verdict_key(&pv)))
                    });
                    if dissent != Some(true) {
                        continue;
                    }
                    true
                };
                if carriers.iter().any(|c| &c.0 == s) {
                    continue;
                }
                if opener.is_none() {
                    opener = Some((s.clone(), challenger));
                    first_h = Some(e.height);
                }
                carriers.push((s.clone(), challenger));
            }
            // tier 1 is opened on the chain, not in the log: by the party whose posting for the case
            // came first in the chain's order, at the height the market took the case up (§10.6)
            let mut anchor = None;
            if k == 1 {
                let parties: Vec<&str> = rp.parties.iter().map(|p| p.0.as_str()).collect();
                // the attending vote is disputed only within its escalation window: by a posting
                // confirmed no later than `dispute_blocks` after the vote closed. A later one opens
                // nothing: the pots are paid on the vote
                let close = vote.as_ref().and_then(|v| v.close).map(|f| f + a.template.dispute_blocks);
                match tier1_opening(rpc, &oracle, &case, &parties) {
                    Some((who, h))
                        if close.is_none_or(|w| tier1_posted(rpc, &oracle, &case, &parties).is_some_and(|p| p <= w)) =>
                    {
                        opener = Some((who, false));
                        anchor = Some(h);
                    }
                    _ => opener = None,
                }
            }
            let Some((escalator, challenger)) = opener else {
                break;
            };
            if k == 1 {
                // every party whose own posting for the case counts within the window may carry tier 1
                // too, publishing the draw if the opener withholds it, from its own posting's escrow
                // (Specification issue #39: an opener that disliked the panel drawn could otherwise
                // withhold it and leave the other side unheard)
                let parties: Vec<&str> = rp.parties.iter().map(|p| p.0.as_str()).collect();
                let close = vote.as_ref().and_then(|v| v.close).map(|f| f + a.template.dispute_blocks);
                carriers = vec![(escalator.clone(), challenger)];
                for w in tier1_posters(rpc, &oracle, &case, &parties, close) {
                    if w != escalator {
                        carriers.push((w, false));
                    }
                }
            }
            let t = read_tier(
                hist,
                &mine,
                &case,
                k,
                &escalator,
                challenger,
                &carriers,
                rp.base_fee,
                rpc,
                None,
                None,
                a.template.commit_blocks,
                a.template.reveal_blocks,
                panel_size(k),
                &[],
                &oracle,
                anchor.or(first_h),
                a.template.dispute_blocks,
                rp.seizure_spk().as_ref(),
                a.template.pots.iter().sum(),
                &rp.nonstakers(),
                None,
            );
            rp.tiers.insert(k, t);
        }
        rp.fallback_seed = fallback_draw_seed(hist, a, r, rpc, Some(&rp));
        // the staged review (§10.3): convened only on a case the draw selected, each stage only after
        // the one before found a different verdict at 80%
        let reg_all = registry(hist);
        rp.read_storage(a, &mine, rpc);
        // one eligibility rule throughout (Astra's review): the case's own parties never count
        let parties: std::collections::HashSet<String> =
            std::iter::once(a.caller.clone()).chain(r.seats.iter().cloned()).collect();
        rp.case_parties = parties.clone();
        let mut flags = rp.funded_flags(a, rpc);
        if let Some(d) = rp.review_draw(a, rpc).filter(|d| !d.drawn) {
            rp.next_review(&mut flags, d.height, hist, rpc, &reg_all);
        }
        rp.read_hosts(a, r, hist, &mine, rpc);
        // the case's reviews, one after another: the next one opens only on a flag paid after the one
        // before ended with a unanimous preliminary clearance
        loop {
            rp.run_review(a, r, hist, &mine, rpc, &reg_all);
            let Some(end) = rp.cleared_at(a) else { break };
            if !rp.next_review(&mut flags, end + 1, hist, rpc, &reg_all) {
                break;
            }
        }
        // while a flagged review stands at its preliminary panel, a later flag may still open the next one:
        // it waits, unless it was quoted before that panel could have finished. The chain alone says when
        // that is. What this node has received of the review does not: a node that lacks a part of it would
        // return the very payment that opened the next review elsewhere (Neon)
        let first_end = rp.budget.as_ref()
            .filter(|_| matches!(rp.review, ReviewState::Pending(0) | ReviewState::NotDrawn))
            .map(|b| b.height + crate::draw_blocks() + a.template.commit_blocks + a.template.reveal_blocks);
        for f in flags.into_iter().filter(|f| first_end.is_none_or(|end| f.quoted <= end)) {
            if let Some(b) = reg_all.get(&f.flagger) {
                rp.flagger_spks.insert(f.flagger.clone(), b.payout.clone());
            }
            rp.unused_flags.push(rp.unjudged(&f));
        }
        let mut book = std::mem::take(&mut rp.book);
        let (bills, deposits) = book.record(&rp, a, rpc);
        rp.noshow_bills = bills;
        rp.noshow_deposits = deposits;
        rp.book = book;
        Some(rp)
    }

    /// One review of the case, replayed from its first panel to where it stands.
    fn run_review(&mut self, a: &Alerted, r: &Rostered, hist: &[Envelope], mine: &[&Envelope], rpc: &Rpc, reg_all: &HashMap<String, Bond>) {
        let rp = self;
        let (case, oracle, parties) = (rp.case.clone(), rp.oracle, rp.case_parties.clone());
        // the schedule: independent arbitrators eligible at the review's draw block (the case's
        // panels and forfeits, its parties and the flagger excluded), fixed then
        if let Some(d) = rp.review_draw(a, rpc) {
            let mut involved = rp.review_excluded();
            involved.extend(parties.iter().cloned());
            // a random review is sized at its draw block; a flagged one at the block its budget was
            // quoted on, so what the flagger paid always covers it
            let (from, eligible) = match &rp.budget {
                Some(b) => (b.height, b.eligible),
                None => (d.height, rp.eligible_reviewers(hist, rpc, d.height, &involved).len()),
            };
            rp.review_sched = Some(ReviewSchedule::scaled(REVIEW_FULL, eligible));
            // a review, random or flagged, in a network below the floor keeps its preliminary panel and votes,
            // and resumes once the network grows (FaithStandard: delay, never brick): its later rounds
            // are sized once, at the first buried block from which REVIEW_MIN_ELIGIBLE independent
            // arbitrators are eligible (the preliminary three counted, never reseated)
            if (d.drawn || rp.flagger.is_some()) && eligible < REVIEW_MIN_ELIGIBLE {
                let buried = rpc.height().saturating_sub(crate::draw_depth());
                for h in rp.book.checkpoints(hist, rpc, from, buried) {
                    let e = rp.eligible_reviewers(hist, rpc, h, &involved).len();
                    if e >= REVIEW_MIN_ELIGIBLE {
                        let e = if rp.budget.is_some() { REVIEW_MIN_ELIGIBLE } else { e };
                        rp.review_sched = Some(ReviewSchedule::scaled(REVIEW_FULL, e));
                        rp.review_resume_h = Some(h);
                        break;
                    }
                }
            }
        }
        for st in 0..=REVIEW_STAGES {
            let k = rp.review_tier(st, 0);
            // the pool left for this stage, at its own (buried) draw block: a recorded history never
            // changes as arbitrators later join or leave (Astra's review); not yet buried, not short
            rp.review_pool = match rp.stage_draw_height(a, rpc, hist, st) {
                Some(h) if h + crate::draw_depth() <= rpc.height() => rp.eligible_left(hist, rpc, h),
                Some(_) => usize::MAX,
                // its fixed block came up short and no recovery block exists yet
                None => match rp.stage_due(a, rpc, st) {
                    Some(h) if h + crate::draw_depth() <= rpc.height() => rp.eligible_left(hist, rpc, h),
                    _ => usize::MAX,
                },
            };
            if rp.review_state(a, rpc) != ReviewState::Pending(st) {
                break;
            }
            let need = rp.review_size(k);
            if need == 0 || rp.review_pool < need {
                rp.review_short = true;
                break;
            }
            // the stage's draw block is fixed by the chain, not by whoever convenes it (review): the
            // first valid seating by any of the case's archivists or any registered arbitrator counts,
            // so an opening never seated holds nothing back and no convener chooses a block
            // a valid seating of review tier `k` drawn at `due` with `size` seats (§10.3)
            let seat_tier = |rp: &Replay, k: u32, due: u32, size: usize, payer: Option<&str>, base_fee: u64, excluded_now: &std::collections::HashSet<String>| -> Option<Tier> {
            let mut convs: Vec<&String> = vec![];
            for e in mine {
                if matches!(&e.msg, Msg::Seated { tier, .. } if *tier == k)
                    && (r.archivists.contains(&e.sender) || reg_all.contains_key(&e.sender))
                    && !convs.contains(&&e.sender)
                {
                    convs.push(&e.sender);
                }
            }
            let reg = registry(hist);
            // each panel independent: drawn, and its seats replaced, only from arbitrators who sat on
            // neither the case nor an earlier stage of its review
            let mut excluded = excluded_now.clone();
            excluded.extend(parties.iter().cloned());
            let excluded_v: Vec<String> = excluded.iter().cloned().collect();
            let mut found = None;
            for conv in convs {
            let mut t = read_tier(
                hist,
                &mine,
                &case,
                k,
                conv,
                false,
                &[(conv.to_string(), false)],
                base_fee,
                rpc,
                Some(&reg),
                payer,
                a.template.commit_blocks,
                a.template.reveal_blocks,
                size,
                &r.archivists,
                &oracle,
                None,
                a.template.dispute_blocks,
                None,
                0,
                &excluded_v,
                Some(rp),
            );
            t.review = true;
            if t.listed.iter().any(|x| excluded.contains(x)) {
                continue;
            }
            // exactly the scheduled number of distinct seats (a draw from too few offers returns fewer)
            let distinct: std::collections::HashSet<&String> = t.seats.iter().collect();
            if t.seats.is_empty() || distinct.len() != t.seats.len() || t.seats.len() != size {
                continue;
            }
            let h = t.seat_height.values().copied().min().unwrap_or(0);
            let off = inactive(hist, h);
            if t.listed.iter().any(|x| off.contains(x)) {
                continue;
            }
            // the block is fixed by the opening (draw_blocks() after it), and the list is the whole
            // eligible pool: everyone registered at least two blocks before the draw who sat on neither
            // the case nor an earlier stage and is not suspended; one may be left out only if its bond
            // is not a live entry bond
            if t.seats.is_empty() {
                continue;
            }
            {
                let at = registry_at(hist, h.saturating_sub(2));
                let listed: std::collections::HashSet<&String> = t.listed.iter().collect();
                // (an entry bond is one the chain registers, unspent at the draw: read the same by
                // every node, then and later); the same rule as the count and the pool
                // exactly the eligible arbitrators, once each: none missing, no extra (a spent bond,
                // a suspended or excluded name), no duplicate
                let eligible = rp.eligible_reviewers(hist, rpc, h, &excluded);
                let complete = eligible.keys().all(|w| listed.contains(w));
                let inside = listed.len() == t.listed.len() && listed.len() == eligible.len() && t.listed.iter().all(|w| at.contains_key(w));
                if h != due || !complete || !inside {
                    continue;
                }
            }
            found = Some(t);
            break;
            }
            found
            };
            let Some(due) = rp.stage_draw_height(a, rpc, hist, st) else { break };
            let excl = rp.review_excluded();
            let Some(t) = seat_tier(&rp, k, due, rp.review_size(k), None, rp.base_fee, &excl) else { break };
            rp.reviews.insert(k, t);
            // the round's supplementary panels, each in place of the seats whose votes went missing
            // while those votes could still change its result (unpaid by the flagger: the no-shows
            // owe their replacements)
            while let Some((sk, m)) = rp.supplement_due(a, rpc) {
                if review_round(sk) != st {
                    break;
                }
                let Some(sdue) = rp.supplement_draw_height(a, rpc, hist, sk, m) else {
                    rp.review_short = rp.supplement_due_height(a, sk).is_some();
                    break;
                };
                let excl = rp.review_excluded();
                let Some(t) = seat_tier(&rp, sk, sdue, m, None, rp.base_fee, &excl) else { break };
                rp.reviews.insert(sk, t);
            }
        }
        rp.review_outcome = rp.review_outcome(a, rpc);
        rp.review = rp
            .review_outcome
            .as_ref()
            .map(|o| o.state.clone())
            .unwrap_or(ReviewState::NotDrawn);
    }

    /// The last block an escalation to tier `k` (from the second on) may be anchored in: `dispute_blocks`
    /// after the first commitment of the tier below. A tier below that lapsed decides nothing: like a hung
    /// one, a party may carry the case on within the window counted from its lapse. None while neither
    /// has happened.
    pub fn appeal_closes(&self, rpc: &Rpc, a: &Alerted, k: u32) -> Option<u32> {
        let prev = self.tiers.get(&k.checked_sub(1)?)?;
        let end = prev
            .commit_txid
            .as_ref()
            .and_then(|x| rpc.tx_height(x))
            .or(prev.lapsed_at.filter(|_| prev.lapse_carries))?;
        Some(end + a.template.dispute_blocks)
    }

    /// The tier of round `r`'s `j`-th supplementary panel in the review now running.
    pub fn review_tier(&self, r: u32, j: u32) -> u32 {
        review_tier(r, j) + self.past.len() as u32 * REVIEW_ATTEMPT
    }

    /// The last voting block of a flagged review that its preliminary panel cleared unanimously. From the next
    /// one on a flag can open a new review (§10.3). None in any other case: a review that went on to its
    /// rounds and left the verdict standing was the last that a private flag could buy.
    fn cleared_at(&self, a: &Alerted) -> Option<u32> {
        self.budget.as_ref()?;
        self.review_outcome.as_ref().filter(|o| o.prelim_clear)?;
        let last = (0..).map_while(|j| self.reviews.get(&self.review_tier(0, j))).last()?;
        Some(last.stage_start? + a.template.commit_blocks + a.template.reveal_blocks)
    }

    /// The seat forfeiture of `seat` on `tier`: its stake pays the fee back to the payer's refund script,
    /// the rest re-bonded (§10.4). Returns the transaction, its digest, the seat's pre-signature and stake.
    pub fn seat_forfeit(
        &self,
        tier: u32,
        seat: &str,
    ) -> Option<(Transaction, [u8; 32], String, Bond)> {
        let t = self.tiers.get(&tier)?;
        let (stake, sigs) = t.forfeits.get(seat)?;
        let (tx, d) = stake.penalty_tx(
            &self.oracle,
            seat_fee(self.base_fee, tier),
            t.refund.as_ref()?,
        );
        Some((tx, d, sigs.last()?.clone(), stake.clone()))
    }

    pub fn seizure_spk(&self) -> Option<ScriptBuf> {
        self.seizure.as_ref().map(|t| t.0.script_pubkey())
    }

    /// The review draw of a closed case (§10.3): the block whose hash seeds it, and whether it selected
    /// the case. None while the case has no committed verdict or the block is not yet mined.
    /// The block a review stage is drawn from, fixed by the chain: stage 1 draw_blocks() after the
    /// review draw (or after the flag, for a flagged case the draw passed over); each later stage
    /// draw_blocks() after the one before had its full commit and reveal windows.
    /// A block that came up short of eligible arbitrators gives way to a later one (`redrawn`).
    pub fn stage_draw_height(&self, a: &Alerted, rpc: &Rpc, hist: &[Envelope], st: u32) -> Option<u32> {
        let due = self.stage_due(a, rpc, st)?;
        let k = self.review_tier(st, 0);
        self.redrawn(hist, rpc, k, due, self.review_size(k))
    }

    /// The independent arbitrators still free to sit on this review at block `h`.
    fn eligible_left(&self, hist: &[Envelope], rpc: &Rpc, h: u32) -> usize {
        let mut ex = self.review_excluded();
        ex.extend(self.case_parties.iter().cloned());
        self.eligible_reviewers(hist, rpc, h, &ex).len()
    }

    /// The block panel `k` of `size` seats is drawn from: `due`, unless that block, once buried, has
    /// too few eligible arbitrators; then the first buried recovery checkpoint with enough, plus the
    /// normal draw delay, or None while there is none. Random and flagged reviews alike. An already
    /// valid draw is never moved, and none moves on a timeout.
    fn redrawn(&self, hist: &[Envelope], rpc: &Rpc, k: u32, due: u32, size: usize) -> Option<u32> {
        if size == 0 || self.reviews.contains_key(&k) || due + crate::draw_depth() > rpc.height() || self.eligible_left(hist, rpc, due) >= size {
            return Some(due);
        }
        let mut ex = self.review_excluded();
        ex.extend(self.case_parties.iter().cloned());
        let delay = crate::draw_blocks();
        let end = rpc.height().saturating_sub(crate::draw_depth()).saturating_sub(delay);
        self.book.checkpoints(hist, rpc, due, end).into_iter()
            .map(|h| h + delay).find(|h| self.eligible_reviewers(hist, rpc, *h, &ex).len() >= size)
    }

    /// A stage's own draw block, before any shortage moves it.
    fn stage_due(&self, a: &Alerted, rpc: &Rpc, st: u32) -> Option<u32> {
        let base = if st == 0 || (st == 1 && !self.reviews.contains_key(&self.review_tier(0, 0))) {
            let d = self.review_draw(a, rpc)?;
            if d.drawn {
                d.height
            } else {
                self.budget.as_ref()?.height.max(d.height)
            }
        } else {
            // the next stage is drawn only once this one's full voting time has run, on its own clock
            // (a stage still pending has no start, so nothing after it is drawn)
            // the previous round's last panel (its own, or its last supplementary one)
            let last = (0..).take_while(|j| self.reviews.contains_key(&self.review_tier(st - 1, *j))).last()?;
            let prev = self.reviews.get(&self.review_tier(st - 1, last))?;
            // never before the block a waiting review resumed at
            (prev.stage_start? + a.template.commit_blocks + a.template.reveal_blocks).max(self.review_resume_h.unwrap_or(0))
        };
        Some(base + crate::draw_blocks())
    }

    pub fn review_draw(&self, a: &Alerted, rpc: &Rpc) -> Option<ReviewDraw> {
        let (ft, fv) = self.final_ruling()?;
        // closed at the last tier commitment on chain (a later tier that hung or lapsed included)
        let close = self
            .tiers
            .values()
            .filter_map(|t| t.commit_txid.as_ref().and_then(|x| rpc.tx_height(x)))
            .max()?;
        let height = close + a.template.review_delay.max(1);
        if rpc.height() < height + crate::draw_depth() {
            return None;
        }
        let hash = rpc.block_hash(height)?;
        let fk = verdict_key(&fv);
        let split = self.tiers[&ft]
            .reveals
            .iter()
            .any(|x| verdict_key(&x.1) != fk)
            || self.tiers[&ft].reveals.len() < self.tiers[&ft].seats.len();
        let value: u64 = a.template.pots.iter().sum();
        let rate_bp = match a.template.review_pct {
            None => review_rate_bp(value, split),
            Some(p) => p.min(100) as u64 * 100,
        };
        Some(ReviewDraw {
            height,
            split,
            rate_bp,
            drawn: review_drawn(&self.case, &hash, rate_bp),
        })
    }

    /// Round `r`'s votes: its own panel and every supplementary panel merged, each seat's valid
    /// vote once (a superseded seat never votes again: later panels draw from others).
    pub fn round_votes(&self, r: u32) -> Option<StageVotes> {
        let first = self.reviews.get(&self.review_tier(r, 0))?;
        let mut v = StageVotes { fee_paid: first.fee_paid, committed: first.committed, reveals: first.reveals.clone() };
        for j in 1.. {
            let Some(t) = self.reviews.get(&self.review_tier(r, j)) else { break };
            v.committed &= t.committed;
            for x in &t.reveals {
                if !v.reveals.iter().any(|y| y.0 == x.0) {
                    v.reveals.push(x.clone());
                }
            }
        }
        Some(v)
    }

    /// The staged review and, if a recorded round's missing votes could still change its binding
    /// result, the supplementary panel it needs: (round, missing seats, its supplement number).
    /// A round decides only if every completion of its missing seats (each filled with the
    /// original verdict or any ballot revealed so far) gives the same state, the same overturned
    /// findings and the same expulsion; otherwise it waits for its supplementary panel (Astra's
    /// wording, FaithStandard: an outage delays a review, it never ends it). The denominator stays
    /// the round's scheduled seats.
    pub fn review_eval(&self, a: &Alerted, rpc: &Rpc) -> Option<(StagedReviewOutcome, Option<(u32, usize, u32)>)> {
        let dr = self.review_draw(a, rpc)?;
        let (_, fv) = self.final_ruling()?;
        if !dr.drawn && self.flagger.is_none() {
            return None;
        }
        let flagged = self.flagger.is_some();
        let base = self.review_sched.unwrap_or(REVIEW_FULL);
        let mut rounds: [Option<StageVotes>; 4] = [0, 1, 2, 3].map(|r| self.round_votes(r));
        let sched = if rounds[0].is_none() && rounds[1].is_some() {
            ReviewSchedule { prelim: 0, ..base }
        } else {
            base
        };
        let eval = |rs: &[Option<StageVotes>; 4]| {
            evaluate_staged_review(&fv, sched, rs[0].as_ref(), [&rs[1], &rs[2], &rs[3]], flagged, self.review_pool)
        };
        let mut due = None;
        for r in 0..4usize {
            let Some(v) = rounds[r].clone() else { break };
            let missing = sched.size(review_tier(r as u32, 0)).saturating_sub(v.reveals.len());
            if !v.committed || missing == 0 {
                continue;
            }
            if !round_decided(&fv, sched, &rounds, r, missing, flagged, self.review_pool) {
                let next = (1..).find(|j| !self.reviews.contains_key(&self.review_tier(r as u32, *j))).unwrap_or(1);
                due = Some((r as u32, missing, next));
                for x in rounds.iter_mut().skip(r) {
                    *x = None;
                }
                break;
            }
        }
        Some((eval(&rounds), due))
    }

    /// Full two-key gated staged review evaluation for this replay (§10.3, PR #63–#65).
    pub fn review_outcome(&self, a: &Alerted, rpc: &Rpc) -> Option<StagedReviewOutcome> {
        self.review_eval(a, rpc).map(|x| x.0)
    }

    /// The supplementary panel a recorded round still needs: (its tier, its seats).
    pub fn supplement_due(&self, a: &Alerted, rpc: &Rpc) -> Option<(u32, usize)> {
        self.review_eval(a, rpc).and_then(|x| x.1).map(|(r, m, j)| (self.review_tier(r, j), m))
    }


    /// A supplementary panel's draw block: its previous panel's reveal window closed, then the
    /// normal draw delay; never before that panel's clock exists.
    /// Moved like a stage's when that block came up short of its `size` seats.
    pub fn supplement_draw_height(&self, a: &Alerted, rpc: &Rpc, hist: &[Envelope], sk: u32, size: usize) -> Option<u32> {
        self.redrawn(hist, rpc, sk, self.supplement_due_height(a, sk)?, size)
    }

    fn supplement_due_height(&self, a: &Alerted, sk: u32) -> Option<u32> {
        let (r, j) = (review_round(sk), review_supplement(sk));
        let prev = self.reviews.get(&self.review_tier(r, j.checked_sub(1)?))?;
        Some(prev.stage_start? + a.template.commit_blocks + a.template.reveal_blocks + crate::draw_blocks())
    }

    /// Seats in review tier `k`, under the review's scaled schedule (the full one before it is known).
    pub fn review_size(&self, k: u32) -> usize {
        self.review_sched.unwrap_or(REVIEW_FULL).size(k)
    }

    /// Where the case's staged review stands (§10.3): two-key gated tally (fault_key + pay_key).
    pub fn review_state(&self, a: &Alerted, rpc: &Rpc) -> ReviewState {
        self.review_outcome(a, rpc)
            .map(|o| o.state)
            .unwrap_or(ReviewState::NotDrawn)
    }

    /// The staged review's count (§10.3): the combined alternative (fault or pay) for legacy callers.
    pub fn review_tally(&self, fk: &[u8]) -> Option<(Vec<u8>, Ballot, [usize; 3])> {
        let first = self.reviews.get(&self.review_tier(1, 0)).filter(|t| t.committed)?;
        let prelim = self.reviews.get(&self.review_tier(0, 0)).filter(|t| t.committed);
        let mut count: std::collections::BTreeMap<Vec<u8>, (usize, Ballot)> = Default::default();
        for (_, b) in prelim
            .into_iter()
            .flat_map(|t| t.reveals.iter())
            .chain(first.reveals.iter())
        {
            let k = verdict_key(b);
            if k.as_slice() != fk {
                count.entry(k).or_insert((0, b.clone())).0 += 1;
            }
        }
        let best = count.values().map(|x| x.0).max()?;
        let (k, (_, v)) = count.into_iter().find(|(_, (c, _))| *c == best)?;
        let mut n = [0usize; 3];
        if let Some(p) = prelim {
            n[0] += p.reveals.iter().filter(|x| verdict_key(&x.1) == k).count();
        }
        for st in 1..=REVIEW_STAGES.min(3) {
            if let Some(t) = self.reviews.get(&self.review_tier(st, 0)).filter(|t| t.committed) {
                n[st as usize - 1] += t.reveals.iter().filter(|x| verdict_key(&x.1) == k).count();
            }
        }
        Some((k, v, n))
    }

    /// Each seat's case unit: (tier, arbitrator, unit). Every unit the replay verified.
    pub fn units(&self) -> Vec<(u32, String, Bond)> {
        let mut v: Vec<(u32, String, Bond)> = self
            .tiers
            .iter()
            .flat_map(|(k, t)| {
                t.forfeits
                    .iter()
                    .map(move |(s, (b, _))| (*k, s.clone(), b.clone()))
            })
            .collect();
        v.sort_by(|a, b| (a.0, &a.1).cmp(&(b.0, &b.1)));
        v
    }

    /// Whether an open review still holds the collateral of the case: every pending review, except a
    /// random one waiting for enough eligible reviewers, which releases it until it resumes.
    pub fn review_holds(&self, a: &Alerted, rpc: &Rpc) -> bool {
        matches!(self.review_state(a, rpc), ReviewState::Pending(_)) && !(self.review_short && self.flagger.is_none())
    }

    /// The units the oracle may release now: the case is closed, the draw passed it over, and the seat
    /// owes no penalty (a penalised unit's remainder is already returned under the bond's script by
    /// its forfeiture) and was not forfeit for a missed deadline. Each with its release digest.
    pub fn releasable(
        &self,
        a: &Alerted,
        rpc: &Rpc,
    ) -> Vec<(u32, String, Bond, Transaction, [u8; 32])> {
        let Some(dr) = self.review_draw(a, rpc) else {
            return vec![];
        };
        // drawn: held until the staged review clears the case, or, if it confirms a different
        // verdict, released except for those who voted for the overturned one (§10.3)
        // a random review waiting for enough eligible reviewers holds no unit meanwhile: it could wait
        // for long, and it still reaches what stays collectible when it resumes
        let state = self.review_state(a, rpc);
        if self.review_holds(a, rpc) || (dr.drawn && state == ReviewState::NotDrawn) {
            return vec![];
        }
        let seized: Vec<(u32, String)> = match state {
            ReviewState::Confirmed(_) => self.overturned_voters(),
            _ => vec![],
        };
        let pens = self.penalties();
        self.units()
            .into_iter()
            .filter(|(k, s, _)| {
                !pens.iter().any(|p| p.tier == *k && p.arbitrator == *s)
                    && !self.tiers[k].forfeited.contains(s)
                    && !seized.iter().any(|x| x.0 == *k && x.1 == *s)
            })
            .map(|(k, s, b)| {
                let (tx, d) = b.release_tx(&self.bond_oracle(&b.op));
                (k, s, b, tx, d)
            })
            .collect()
    }

    /// Every arbitrator seated on an arbitration tier of the case so far that put up no stake: no
    /// later tier of the case draws them (review of issue #1). With them, in a case nobody signed, the
    /// archival nodes drawn to keep its record: what they are paid is what a rejected claim leaves (§3.6).
    pub fn nonstakers(&self) -> Vec<String> {
        let mut v: Vec<String> = self.tiers.values().flat_map(|t| t.nonstakers.iter().cloned()).collect();
        v.extend(self.barred.iter().map(|x| x.0.clone()));
        v.sort();
        v.dedup();
        v
    }

    /// The final ruling: the last tier that reached two thirds (hung tiers above it decide nothing).
    pub fn final_ruling(&self) -> Option<(u32, Ballot)> {
        self.tiers
            .iter()
            .rev()
            .find_map(|(k, t)| t.verdict().map(|v| (*k, v)))
    }

    /// Every incoherent vote, in every tier, settled against the final ruling (§10.4): the isolation
    /// measured on the final tier's split, rounded down to the half fee, at that vote's own seat fee.
    pub fn penalties(&self) -> Vec<Penalty> {
        let (Some((ft, fv)), Some(spk)) = (self.final_ruling(), self.seizure_spk()) else {
            return vec![];
        };
        let fk = verdict_key(&fv);
        let fin = &self.tiers[&ft];
        let n_f = fin.seats.len();
        let mut out = vec![];
        for (k, t) in &self.tiers {
            if !t.committed {
                continue;
            }
            // each incoherent vote, and each commitment never revealed (charged at the isolation penalty);
            // a hung tier (no two thirds) has no dissenters, only its silent seats (§10.5)
            let hung = t.verdict().is_none();
            let mut owed: Vec<(String, f64)> = vec![];
            for (arb, v) in t.reveals.iter().filter(|_| !hung) {
                let vk = verdict_key(v);
                if vk == fk {
                    continue;
                }
                let agree = fin
                    .reveals
                    .iter()
                    .filter(|x| verdict_key(&x.1) == vk)
                    .count();
                owed.push((arb.clone(), penalty_factor(n_f, agree.max(1))));
            }
            for c in &t.committers {
                if t.seats.contains(c) && !t.reveals.iter().any(|x| &x.0 == c) {
                    owed.push((c.clone(), penalty_factor(n_f, 1)));
                }
            }
            for (arb, factor) in owed {
                let d = t.momentum.get(&arb).copied().unwrap_or(0.0);
                let step = step_of(factor * multiplier(d));
                let fee = seat_fee(self.base_fee, *k);
                let Some((bond, pre)) = t.forfeits.get(&arb) else {
                    continue;
                };
                let Some(i) = steps_upto(max_step(d)).iter().position(|x| *x == step) else {
                    continue;
                };
                let amount = step * fee / 10;
                let (tx, digest) = bond.penalty_tx(&self.bond_oracle(&bond.op), amount, &spk);
                out.push(Penalty {
                    arbitrator: arb.clone(),
                    tier: *k,
                    step,
                    amount,
                    bond: bond.clone(),
                    pre: pre[i].clone(),
                    tx,
                    digest,
                });
            }
        }
        // the loser pays (§9): an attendee whose ballot the final ruling went against pays one tier-1
        // panel fee from its bond, pre-signed at acceptance; tier 0 in the list
        // "against its ballot" is on a disputed point: an answer the attendees disagreed on, where
        // this attendee's answer is not the ruling's; a seat that never revealed pays too, so silence
        // is never the cheaper course (review N5)
        let lf = self.loser_fee;
        let answers = |b: &Ballot| -> Vec<String> {
            let mut v: Vec<String> = (0..self.seats_n)
                .map(|i| {
                    b.acts
                        .iter()
                        .find(|a| a.seat as usize == i)
                        .map_or("None".into(), |a| format!("{:?}", a.class))
                })
                .collect();
            v.push(b.outcome_achieved.to_string());
            v.push(b.misuse.to_string());
            v
        };
        let ruling = answers(&fv);
        let all: Vec<Vec<String>> = self.ballots.values().map(|b| answers(b)).collect();
        let disputed: Vec<usize> = (0..ruling.len())
            .filter(|&i| all.iter().any(|x| x[i] != all[0][i]))
            .collect();
        // a responder the final ruling finds at fault forfeits its bond at the finding's severity
        // (§11.8), by the forfeiture it pre-signed at acceptance; it covers its loser-pays fee
        let mut faulted: Vec<String> = vec![];
        let mut owes_fee: Vec<&str> = vec![];
        let cf = canon_faults(&fv);
        for f in &cf {
            let Some(w) = self.parties.get(f.seat as usize + 1).map(|p| p.0.as_str()) else { continue };
            let Some((b, pre)) = self.loser_pays.get(w) else { continue };
            let i = fault_sig_index(f.severity);
            let (tx, digest) = fault_tx(b, &self.bond_oracle(&b.op), f.severity, &spk);
            let Some(sig) = pre.get(i).filter(|sg| b.verify_forfeit_sig(&digest, sg)) else { continue };
            if faulted.iter().any(|x| x == w) {
                continue;
            }
            // a finding that would take less than the loser-pays fee takes the fee instead (below)
            if fault_amount(b.value, f.severity) < lf.min(b.value) {
                owes_fee.push(w);
                continue;
            }
            faulted.push(w.to_string());
            out.push(Penalty {
                arbitrator: w.to_string(),
                tier: 0,
                step: fault_amount(b.value, f.severity),
                amount: fault_amount(b.value, f.severity),
                bond: b.clone(),
                pre: sig.clone(),
                tx,
                digest,
            });
        }
        // Silent no-show forfeiture (§5.2, §11.5, §12): a seated responder classified as Class::None
        // by the final ruling (no Q1 attendance, and not a caller-misuse alert) who did not log a
        // timely Release forfeits their full exposure bond (capped restitution to caller, remainder
        // to seizure), using the same timely-release rule as seat_rank standing replay.
        if !fv.misuse {
            if let Some(caller_spk) = &self.caller_spk {
                for (seat_idx, (w, _)) in self.parties.iter().skip(1).enumerate() {
                    if faulted.iter().any(|x| x == w) {
                        continue;
                    }
                    let attended = fv.acts.iter().any(|act| {
                        act.seat as usize == seat_idx
                            && matches!(
                                act.class,
                                wire::Class::Documentation
                                    | wire::Class::Intervention
                                    | wire::Class::Present
                            )
                    });
                    if attended {
                        continue;
                    }
                    let timely_release = self.seat_releases.get(w).is_some_and(|&rel_h| {
                        crate::seat_rank::release_is_timely_at(
                            self.seat_accepts.get(w).copied(),
                            self.roster_height,
                            rel_h,
                        )
                    });
                    if timely_release {
                        continue;
                    }
                    let Some((b, pre)) = self.loser_pays.get(w) else {
                        continue;
                    };
                    let (tx, digest) = no_show_forfeit_tx(b, &self.bond_oracle(&b.op), lf, caller_spk, &spk);
                    let Some(sig) = pre.get(3).filter(|sg| b.verify_forfeit_sig(&digest, sg)) else {
                        continue;
                    };
                    faulted.push(w.clone());
                    out.push(Penalty {
                        arbitrator: w.clone(),
                        tier: 0,
                        step: b.value,
                        amount: b.value,
                        bond: b.clone(),
                        pre: sig.clone(),
                        tx,
                        digest,
                    });
                }
            }
        }
        for (w, (b, pre)) in &self.loser_pays {
            let pre = &pre[0];
            if faulted.iter().any(|x| x == w) {
                continue;
            }
            let lost = match self.ballots.get(w) {
                // silence loses a vote that was held; nobody signed for the caller, so none was
                None => !self.unsigned,
                Some(mine) => {
                    let m = answers(mine);
                    (verdict_key(mine) != fk && disputed.iter().any(|&i| m[i] != ruling[i]))
                        // an accusation the final ruling does not bear out is a lost point like any
                        // other: whoever named a seat at fault that the ruling clears pays the panel
                        // (§9), so two seats cannot veto a settlement for nothing
                        || canon_faults(mine).iter().any(|f| !cf.iter().any(|x| x.seat == f.seat))
                }
            } || owes_fee.contains(&w.as_str());
            // only a vote that did not settle on its own makes a loser: a majority escalating a vote
            // that already had 80% pays its own panel (review)
            if !lost || lf == 0 || self.attending_settled {
                continue;
            }
            let (tx, digest) = loser_pays_tx(b, &self.bond_oracle(&b.op), lf, &spk);
            out.push(Penalty {
                arbitrator: w.clone(),
                tier: 0,
                step: 0,
                amount: lf.min(b.value),
                bond: b.clone(),
                pre: pre.clone(),
                tx,
                digest,
            });
            faulted.push(w.clone());
        }
        // the amount is what the transaction pays the seizure output (a sub-dust remainder folded in
        // makes it the whole bond), never the nominal one (review N9)
        for p in &mut out {
            if let Some(o) = p.tx.output.iter().find(|o| o.script_pubkey == spk) {
                p.amount = o.value.to_sat();
            }
        }
        // one order for everyone (reveals arrive in different orders at different nodes): the
        // distribution spends these outputs in this order, so its txid depends on it
        out.sort_by(|x, y| (x.tier, &x.arbitrator).cmp(&(y.tier, &y.arbitrator)));
        out
    }

    /// What seat `i` receives from the pots when the case settles by verdict `v` (§12: the measure of
    /// a harmed responder's loss). Recomputes protected-route shares from exact integer splits.
    pub fn pot_share(&self, v: &Ballot, i: usize) -> u64 {
        use bitaid_core::endings::{EndingKind, Pot};
        let resolved = self.resolve_ballot(v);
        let v = &resolved;
        let crate::settle::Decision::Settled(e) = crate::settle::decide_panel_with_seed(
            self.seats_n,
            self.pots,
            &self.template,
            v,
            self.fallback_seed_ref(),
        ) else {
            return 0;
        };
        let exact = if e.iter().any(|x| x.kind == EndingKind::Protected) {
            let spk = |tag: u8| {
                let mut bytes = vec![0x51, 0x20];
                bytes.extend_from_slice(&[tag; 32]);
                ScriptBuf::from_bytes(bytes)
            };
            let seat_spks: Vec<ScriptBuf> = (0..self.seats_n).map(|j| spk((j + 1) as u8)).collect();
            let p = bitaid_core::payouts::Parties {
                caller: spk(0),
                responders: seat_spks.clone(),
                merit: vec![1; self.seats_n],
                good_faith_pct: self.template.good_faith_pct as u64,
                protected: spk(255),
            };
            crate::settle::exact_panel_outputs(self.seats_n, self.pots, &self.template, &p, v)
                .map(|s| (s, seat_spks.get(i).cloned()))
        } else {
            None
        };
        let step = bitaid_core::endings::step_for(self.seats_n) as u64;
        e.iter()
            .map(|x| match &x.kind {
                EndingKind::Split(w) | EndingKind::GoodFaith(w) => {
                    self.pots[x.pot.index()] * w.get(i).copied().unwrap_or(0) as u64 * step / 100
                }
                EndingKind::Protected => exact
                    .as_ref()
                    .and_then(|(s, seat_spk)| {
                        let target = seat_spk.as_ref()?;
                        let vec_outs = match x.pot {
                            Pot::Deposit => &s.deposit,
                            Pot::Reward => &s.reward,
                            Pot::Bounty => &s.bounty,
                        };
                        Some(
                            vec_outs
                                .iter()
                                .filter(|(_, spk)| spk == target)
                                .map(|(v, _)| *v)
                                .sum::<u64>(),
                        )
                    })
                    .unwrap_or(0),
                _ => 0,
            })
            .sum()
    }

    /// Arbitrators of lower tiers who voted as the final ruling where their own panel did not.
    pub fn vindicated(&self) -> Vec<(String, ScriptBuf)> {
        let Some((ft, fv)) = self.final_ruling() else {
            return vec![];
        };
        let fk = verdict_key(&fv);
        let mut out = vec![];
        for (k, t) in &self.tiers {
            if *k >= ft || !t.committed {
                continue;
            }
            if t.verdict().map(|v| verdict_key(&v) == fk).unwrap_or(false) {
                continue;
            }
            for (arb, v) in &t.reveals {
                if verdict_key(v) == fk {
                    if let Some(b) = t.offers.get(arb) {
                        out.push((arb.clone(), b.payout.clone()));
                    }
                }
            }
        }
        out.sort();
        out.dedup();
        out
    }

    /// The seizure output's distribution (§12) over the penalties' outputs. No restitution is due when
    /// an appeal corrected a verdict before it paid out, so: half to the vindicated dissenters; then the
    /// appeal subsidy of §10.4, refunding a re-roll's fees to whoever paid them when the verdict it
    /// re-rolled was contested, or, after a unanimous panel, when the re-roll overturned it; the excess to the party that paid for the
    /// tier that overturned a verdict, or, if none was overturned, to the case's archivists.
    pub fn distribution(&self, pens: &[Penalty]) -> Option<(Transaction, Vec<TxOut>)> {
        let spk = self.seizure_spk()?;
        let total: u64 = pens.iter().map(|p| p.amount).sum();
        if total == 0 {
            return None;
        }
        let mut outs: Vec<(u64, ScriptBuf)> = vec![];
        let vind = self.vindicated();
        let mut left = total;
        // what the deposit of a case nobody signed already gives back of a tier's fee is not owed twice
        let deposit = if self.unsigned { crate::stall_live::fees_from_deposit(self) } else { vec![] };
        let back = |k: u32| deposit.iter().find(|x| x.0 == k).map_or(0, |x| x.2);
        // a party's payout script, or that of a dissenter who bought a re-roll (from its offer below)
        let payout_of = |who: &str| {
            self.parties
                .iter()
                .find(|p| p.0 == who)
                .and_then(|p| p.1.clone())
                // (the caller, wherever its own money comes back)
                .or_else(|| self.caller_spk.clone().filter(|_| self.parties.first().is_some_and(|p| p.0 == who)))
                .or_else(|| {
                    self.tiers.iter().find_map(|(k, t)| {
                        (t.challenger && t.escalator == who)
                            .then(|| self.tiers.get(&(k - 1)).and_then(|p| p.offers.get(who)))
                            .flatten()
                            .map(|b| b.payout.clone())
                    })
                })
        };
        // a fellow responder harmed by the one at fault is repaid its loss first (§12): its share of
        // the pots as the final ruling settles them, never above what the accused forfeited
        // (one finding per accused, the gravest; an accused never pays a harmed seat more than it
        // forfeited, and what the harmed seat took is no longer there for anyone else)
        let mut at_fault: Vec<String> = vec![];
        let mut repaid: u64 = 0;
        if let Some((_, fv)) = self.final_ruling() {
            for f in canon_faults(&fv) {
                let Some(acc) = self.parties.get(f.seat as usize + 1) else { continue };
                at_fault.push(acc.0.clone());
                let Some(h) = f.harmed.filter(|h| *h != f.seat) else { continue };
                let Some(p) = self.parties.get(h as usize + 1).and_then(|p| p.1.clone()) else { continue };
                let forfeited: u64 = pens.iter().filter(|x| x.tier == 0 && x.arbitrator == acc.0).map(|x| x.amount).sum();
                let x = self.pot_share(&fv, h as usize).min(forfeited).min(left);
                if x > 0 {
                    outs.push((x, p));
                    left -= x;
                    repaid += x;
                }
            }
        }
        // the loser pays (§9): what the losing attendees forfeited goes first to whoever paid the
        // tier-1 panel, up to what that panel cost it, unless the payer is among the losers (review N4)
        let losers: Vec<&str> = pens.iter().filter(|p| p.tier == 0).map(|p| p.arbitrator.as_str()).collect();
        let lp: u64 = pens
            .iter()
            .filter(|p| p.tier == 0)
            .map(|p| p.amount)
            .sum::<u64>()
            .saturating_sub(repaid)
            .min(left);
        if lp > 0 {
            if let Some(t1) = self.tiers.get(&1) {
                if t1.fee_paid && !losers.contains(&t1.escalator.as_str()) {
                    if let Some(p) = payout_of(&t1.escalator) {
                        let x = lp.min((seat_fee(self.base_fee, 1) * t1.seats.len() as u64).saturating_sub(back(1)));
                        if x > 0 {
                            outs.push((x, p));
                            left -= x;
                        }
                    }
                }
            }
        }
        if !vind.is_empty() {
            let each = left / 2 / vind.len() as u64;
            for (_, p) in &vind {
                outs.push((each, p.clone()));
                left -= each;
            }
        }
        let Some((ft, fv)) = self.final_ruling() else {
            return (!outs.is_empty()).then(|| self.dist_tx(pens, outs, &spk));
        };
        let fk = verdict_key(&fv);
        // the verdict standing before tier k, and whether its panel was split
        let before = |k: u32| -> (Option<Ballot>, bool) {
            for (_, t) in self.tiers.range(..k).rev() {
                if let Some(v) = t.verdict() {
                    let key = verdict_key(&v);
                    let split = t.reveals.iter().any(|x| verdict_key(&x.1) != key);
                    return (Some(v), split);
                }
            }
            (None, true)
        };
        for (k, t) in &self.tiers {
            if *k < 2 || !t.fee_paid || left == 0 {
                continue;
            }
            // after a unanimous panel the appeal is refunded only if it overturned that panel's
            // verdict: a bloc holding every seat then pays for its own correction, so a wronged party
            // appeals at no cost (review E2g: the bloc profits while appeals are left to the loser's
            // purse)
            let (prior, split) = before(*k);
            if !split && prior.map(|v| verdict_key(&v) == fk).unwrap_or(true) {
                continue;
            }
            // a dissenter's fees are refunded only if the larger panel agreed with it
            if t.challenger && !vind.iter().any(|v| v.0 == t.escalator) {
                continue;
            }
            // a seat the final ruling finds at fault is refunded nothing out of what it forfeited
            if at_fault.contains(&t.escalator) {
                continue;
            }
            let Some(p) = payout_of(&t.escalator) else {
                continue;
            };
            let paid = (seat_fee(self.base_fee, *k) * t.seats.len() as u64).saturating_sub(back(*k));
            let x = paid.min(left);
            if x == 0 {
                continue;
            }
            outs.push((x, p));
            left -= x;
        }
        if left > 0 {
            let overturned = before(ft)
                .0
                .map(|v| verdict_key(&v) != verdict_key(&fv))
                .unwrap_or(false);
            // the excess to the parties the overturned verdict harmed: those it classed below what the
            // final ruling finds (Intervention above Documentation above none)
            let rank = |c: &wire::Class| match c {
                wire::Class::Intervention => 2,
                wire::Class::Documentation => 1,
                wire::Class::None | wire::Class::Present => 0,
            };
            let harmed: Vec<ScriptBuf> = match before(ft).0.filter(|_| overturned) {
                Some(old) => fv
                    .acts
                    .iter()
                    .filter(|a| {
                        old.acts
                            .iter()
                            .find(|o| o.seat == a.seat)
                            .map(|o| rank(&a.class) > rank(&o.class))
                            .unwrap_or(false)
                    })
                    .filter_map(|a| {
                        self.parties
                            .get(a.seat as usize + 1)
                            // never a seat the ruling itself finds at fault
                            .filter(|p| !at_fault.contains(&p.0))
                            .and_then(|p| p.1.clone())
                    })
                    .collect(),
                None => vec![],
            };
            match harmed.is_empty() {
                false => {
                    let each = left / harmed.len() as u64;
                    for p in harmed {
                        outs.push((each, p));
                    }
                }
                // nobody signed for the caller: A's committee signs for this output and holds the footage, so
                // it gains nothing by a finding. The nodes that proved to keep the case take it, each up to its
                // own bond. What no bond can answer for stays here, for the copies of nodes that come later
                // (§3.6). Until the proofs are in there is nothing to distribute
                true if self.unsigned => {
                    let secp = Secp256k1::verification_only();
                    let k = self.keepers.as_ref()?;
                    let bonds: Vec<u64> = k.slots.iter().map(|x| x.as_ref().map_or(0, |x| x.1)).collect();
                    // (the deposit paid the first of them already, against the same bonds)
                    let fees: u64 = crate::stall_live::fees_from_deposit(self).iter().map(|x| x.2).sum();
                    let had = crate::stall_live::slot_budgets(self.pots[0] - fees, &bonds);
                    // a slot nobody proved keeps its place with nothing at stake: its share goes on to the next
                    // nodes in the order that did prove, and never makes another slot's larger. Otherwise a node
                    // would gain by keeping the case from the others
                    let to = |w: &str| wire::xonly(w).map(|k| ScriptBuf::new_p2tr(&secp, k, None));
                    let nodes: Vec<(ScriptBuf, u64)> = k
                        .slots
                        .iter()
                        .zip(had)
                        .map(|(s, had)| s.as_ref().and_then(|s| Some((to(&s.0)?, s.1 - had))).unwrap_or_else(|| (spk.clone(), 0)))
                        .chain(k.more.iter().filter_map(|s| Some((to(&s.0)?, s.1))))
                        .collect();
                    outs = crate::stall_live::seizure_outs(left, outs, nodes, &spk);
                }
                true => {
                    let mut ks: Vec<XOnlyPublicKey> = self
                        .archivists
                        .iter()
                        .filter_map(|a| wire::xonly(a))
                        .collect();
                    ks.sort();
                    ks.dedup();
                    let secp = Secp256k1::verification_only();
                    let each = left / ks.len().max(1) as u64;
                    for k in ks {
                        outs.push((each, ScriptBuf::new_p2tr(&secp, k, None)));
                    }
                }
            }
        }
        let _ = fk;
        Some(self.dist_tx(pens, outs, &spk))
    }

    /// Whether what is seized cannot be distributed yet, since the nodes that keep the case may still prove
    /// that they do. `distribution` is None then too, and that is not "nothing to distribute".
    pub fn waits(&self) -> bool {
        self.unsigned && self.keepers.is_none()
    }

    /// A distribution of the seizure output: `outs` merged one per recipient, spending the outputs of
    /// `pens` in their order.
    fn dist_tx(&self, pens: &[Penalty], outs: Vec<(u64, ScriptBuf)>, spk: &ScriptBuf) -> (Transaction, Vec<TxOut>) {
        dist_tx_from(&seized(pens, spk), outs, spk)
    }

    /// Who may not sit on the next review stage: every seat of the case's tiers (replaced ones too)
    /// and of its earlier review stages.
    pub fn review_excluded(&self) -> std::collections::HashSet<String> {
        // the case's panels and reviewers, those of its earlier reviews too, and whoever flagged it: an
        // independent hunter never sits on, or replaces a seat in, the review it paid for (§10.3)
        let mut v = self.sat();
        v.extend(self.past.iter().map(|p| p.budget.flagger.clone()).chain(self.flagger.clone()));
        v
    }

    /// Everyone drawn for a panel of the case or of any of its reviews.
    fn sat(&self) -> std::collections::HashSet<String> {
        self.tiers
            .values()
            .chain(self.reviews.values())
            .chain(self.past.iter().flat_map(|p| p.reviews.values()))
            .flat_map(|t| t.seats.iter().chain(t.forfeited.iter()).cloned())
            .collect()
    }

    /// A confirmed review whose every stage found its verdict at 80%: only such a review takes an
    /// entry bond or expels (§10.3, two bars). Two thirds at each stage overturns and pays restitution
    /// from the units; the higher bar guards the livelihood.
    pub fn review_strong(&self) -> bool {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling())
        else {
            return false;
        };
        // Expulsion / entry-bond forfeiture requires the fault question itself to overturn at 80%;
        // pay-only overturns re-split pay through restitution without expelling anyone (PR #63).
        if fault_key(cv) == fault_key(&fv) {
            return false;
        }
        if let Some(out) = &self.review_outcome {
            return out.fault_strong;
        }
        let ck = fault_key(cv);
        let votes: usize = self
            .reviews
            .values()
            .map(|t| t.reveals.iter().filter(|x| fault_key(&x.1) == ck).count())
            .sum();
        let total: usize = self.reviews.values().map(|t| t.seats.len()).sum();
        total > 0 && 5 * votes >= 4 * total
    }

    /// Who voted, on any arbitration tier, for the verdict a confirmed review overturned (§12).
    pub fn overturned_voters(&self) -> Vec<(u32, String)> {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling())
        else {
            return vec![];
        };
        let fault_chg = fault_key(cv) != fault_key(&fv);
        let pay_chg = pay_key(cv) != pay_key(&fv);
        let fk0 = fault_key(&fv);
        let pk0 = pay_key(&fv);
        let mut v: Vec<(u32, String)> = self
            .tiers
            .iter()
            .flat_map(|(k, t)| {
                t.reveals
                    .iter()
                    .filter(|x| {
                        (fault_chg && fault_key(&x.1) == fk0)
                            || (pay_chg && pay_key(&x.1) == pk0)
                    })
                    .map(move |x| (*k, x.0.clone()))
            })
            .collect();
        v.sort();
        v
    }

    /// The forfeitures a confirmed review calls for (§10.2, B.1): the whole case unit of everyone who
    /// voted for the overturned verdict, by the forfeiture each pre-signed for that purpose.
    pub fn review_penalties(&self) -> Vec<Penalty> {
        let Some(spk) = self.seizure_spk() else {
            return vec![];
        };
        let mut out = vec![];
        for (k, w) in self.overturned_voters() {
            if self.released.iter().any(|x| x.0 == k && x.1 == w) {
                continue;
            }
            let Some((bond, pre)) = self.tiers[&k].forfeits.get(&w) else {
                continue;
            };
            // pre-signed in order: the steps, the whole unit, the seat forfeiture
            let Some(sig) = pre.len().checked_sub(2).and_then(|i| pre.get(i)) else {
                continue;
            };
            let (tx, digest) = bond.penalty_tx(&self.bond_oracle(&bond.op), bond.value, &spk);
            out.push(Penalty {
                arbitrator: w,
                tier: k,
                step: 0,
                amount: bond.value,
                bond: bond.clone(),
                pre: sig.clone(),
                tx,
                digest,
            });
        }
        out
    }

    /// After a confirmed review, the entry bonds of those who voted for the overturned verdict (§10.8,
    /// B.1): (arbitrator, bond, pre-signature, seizure, its digest, move to the seizure output, its digest).
    #[allow(clippy::type_complexity)]
    /// The preferred key an arbitrator's entry seizure was built with (original or re-locked).
    pub fn entry_preferred(
        &self,
        a: &Alerted,
        w: &str,
        bond_op: &OutPoint,
        bond_oracle: &XOnlyPublicKey,
    ) -> Option<XOnlyPublicKey> {
        let pref = self
            .entry_pref
            .get(&(w.to_string(), *bond_op))
            .copied()
            .flatten()?;
        if pref == *bond_oracle {
            return None;
        }
        if hex::encode(bond_oracle.serialize()) == a.oracle_key
            && wire::xonly(&a.preferred_key) != Some(pref)
        {
            return None;
        }
        Some(pref)
    }

    /// What the preferred door may co-sign after a confirmed review (B.1 two doors): the move of each
    /// seized entry bond whose holding output has the preferred door, the identical unsigned
    /// transaction the fallback would sign, with the preferred leaf's digest.
    pub fn preferred_review_due(&self, a: &Alerted, r: &Rostered) -> Vec<(bitcoin::Txid, usize, [u8; 32], String)> {
        let mut out = vec![];
        for (w, b, _, _, _, mv, _, paid, holders) in self.entry_seizures(a, r) {
            let bo = self.bond_oracle(&b.op);
            let Some(p) = self.entry_preferred(a, &w, &b.op, &bo) else { continue };
            if let Some(d) = holding_preferred_digest(&bo, &p, &holders, &b.cold, &mv, b.value) {
                let _ = paid;
                out.push((
                    mv.compute_txid(),
                    0,
                    d,
                    format!("the move of {}'s seized entry bond into the case's seizure output (preferred door)", crate::pre(&w, 8)),
                ));
            }
        }
        out
    }

    /// Sets aside every entry bond a confirmed review reaches only after a block spent it another way
    /// (a withdrawal completed while the review waited): the others pay, and nothing waits on it.
    pub fn mark_gone_entries(&mut self, a: &Alerted, r: &Rostered, rpc: &Rpc) {
        for (w, b, _, tx, _, mv, _, _, _) in self.entry_seizures(a, r) {
            if entry_gone(&b.op, &tx, &mv, rpc) == Ok(true) {
                self.entry_gone.insert(w, b.op);
            }
        }
    }

    /// The seizures of entry bonds a confirmed review still can collect (§12): each bond's move into
    /// the holding output, then out of it. A bond withdrawn while the review waited owes nothing here.
    pub fn entry_seizures(
        &self,
        a: &Alerted,
        r: &Rostered,
    ) -> Vec<(
        String,
        Bond,
        String,
        Transaction,
        [u8; 32],
        Transaction,
        [u8; 32],
        u64,
        Vec<XOnlyPublicKey>,
    )> {
        let Some(spk) = self.seizure_spk() else {
            return vec![];
        };
        let mut who = self.misconduct_claims(a, r);
        for debtor in self.debtor_names() {
            if !self.other_claims.contains(&debtor) && !who.iter().any(|x| x.0 == debtor) { who.push((debtor, Some(0))); }
        }
        who.sort();
        who.dedup_by(|x, y| x.0 == y.0);
        who.into_iter()
            .filter(|(w, _)| !self.entry_gone.contains_key(w))
            .filter_map(|(w, part)| {
                let (b, pre, holders) = self.entries.get(&w)?.clone();
                let bo = self.bond_oracle(&b.op);
                let pref = self.entry_preferred(a, &w, &b.op, &bo);
                let (tx, d) = b.entry_seizure(&bo, pref.as_ref(), &holders)?;
                let pay = self.bill_move(&w)?;
                // its overdue bills were already collected: a later claim takes what that move left in
                // the holding, so a small unpaid bill never shelters a bond from its review
                if let (Some(taken), true) = (self.bills_taken.get(&w), part != Some(0)) {
                    let (taken, op, rest) = taken;
                    let (mv, d2) = holding_move_from(&bo, pref.as_ref(), &holders, &b.cold, *op, *rest, &spk,
                        part.map(|p| (p, b.tree(&bo).script_pubkey())))?;
                    let claim = paid_into(&mv, &spk);
                    let left = Bond { value: *rest, ..b };
                    return Some((w, left, pre, taken.clone(), d, mv, d2, claim, holders));
                }
                if !pay.is_empty() {
                    let (tree, _) = holding_tree_with(&bo, pref.as_ref(), &holders, &b.cold)?;
                    let (mv, d2, paid) = noshow::move_from_holding(&tree, &tx, b.value,
                        part.unwrap_or(b.value), &spk, pay)?;
                    return Some((w, b, pre, tx, d, mv, d2, paid, holders));
                }
                if part == Some(0) { return None; }
                let keep = part.map(|p| (p, b.tree(&bo).script_pubkey()));
                let (mv, d2) =
                    holding_move(&bo, pref.as_ref(), &holders, &b.cold, &tx, b.value, &spk, keep)?;
                let paid = paid_into(&mv, &spk);
                Some((w, b, pre, tx, d, mv, d2, paid, holders))
            })
            .collect()
    }

    /// Whether this arbitrator's own vote on tier `k` was wrong on a question of direction: who was at
    /// fault, or whether the outcome was achieved (FaithStandard). Wrong only on how acts were
    /// classified, it owes its share of the correction and nothing more.
    fn misjudged(&self, k: u32, w: &str) -> bool {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling()) else { return false };
        self.tiers.get(&k).and_then(|t| t.reveals.iter().find(|x| x.0 == w)).is_some_and(|(_, v)| {
            (fault_key(cv) != fault_key(&fv) && fault_key(v) == fault_key(&fv))
                || (cv.outcome_achieved != fv.outcome_achieved && v.outcome_achieved == fv.outcome_achieved)
        })
    }

    /// What each held unit seized for a wrong split of the pay holds above its share of what is owed.
    fn above_share(&self, a: &Alerted, r: &Rostered, pens: &[Penalty]) -> Vec<(u64, ScriptBuf)> {
        let voters = self.overturned_voters();
        let share = self.due_before_excess(a, r).div_ceil(voters.len().max(1) as u64);
        pens.iter()
            .filter(|p| voters.contains(&(p.tier, p.arbitrator.clone())) && !self.misjudged(p.tier, &p.arbitrator))
            .filter_map(|p| {
                let b = self.tiers.get(&p.tier)?.offers.get(&p.arbitrator)?;
                Some((p.amount.saturating_sub(share), b.payout.clone()))
            })
            .collect()
    }

    fn misconduct_claims(&self, a: &Alerted, r: &Rostered) -> Vec<(String, Option<u64>)> {
        let voters = self.overturned_voters();
        let n = voters.len().max(1) as u64;
        let due = self.due_before_excess(a, r);
        let mut who: Vec<(String, Option<u64>)> = vec![];
        for (k, w) in &voters {
            if self.prior_overturns.get(w).copied().unwrap_or(0) >= 1 && self.review_strong() && self.fault_wrong(*k, w) {
                // a second confirmed overturn, this one at 80% at every stage: the whole entry bond,
                // and the arbitrator is out (§12)
                who.push((w.clone(), None));
            } else if self.released.iter().any(|x| x.0 == *k && x.1 == *w) {
                // a first offense found after the unit was released: the entry bond pays what the
                // unit would have paid before the excess, its share of it, and keeps the rest
                let unit = self.tiers[k]
                    .forfeits
                    .get(w)
                    .map(|x| x.0.value)
                    .unwrap_or(0);
                let share = due.div_ceil(n);
                // a flag that found an error of direction: the entry bond answers for the whole unit,
                // as if it had never been released, and never for more (twice the value in dispute,
                // FaithStandard). Otherwise only for its share of what is owed
                let owed = match (&self.budget, self.misjudged(*k, w)) {
                    (Some(_), true) => unit,
                    _ => share.min(unit),
                };
                who.push((w.clone(), Some(owed)));
            }
        }
        who
    }

    /// What a confirmed review's distribution owes before its excess (§12 items 1–5).
    pub fn due_before_excess(&self, a: &Alerted, r: &Rostered) -> u64 {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling())
        else {
            return 0;
        };
        let before = self.paid_under(a, r, &fv);
        let after = self.paid_under(a, r, cv);
        let due: u64 = after
            .iter()
            .map(|(x, s)| {
                let had = before.iter().find(|y| y.1 == *s).map(|y| y.0).unwrap_or(0);
                x.saturating_sub(had)
            })
            .sum();
        let fault_chg = fault_key(cv) != fault_key(&fv);
        let pay_chg = pay_key(cv) != pay_key(&fv);
        let cfk = fault_key(cv);
        let cpk = pay_key(cv);
        let first = self.penalties();
        let mut due = due;
        for (k, t) in &self.tiers {
            for (w, v) in &t.reveals {
                let backed_overturn =
                    (!fault_chg || fault_key(v) == cfk) && (!pay_chg || pay_key(v) == cpk);
                if backed_overturn {
                    due += first
                        .iter()
                        .filter(|p| p.tier == *k && p.arbitrator == *w)
                        .map(|p| p.amount)
                        .sum::<u64>()
                        + seat_fee(self.base_fee, *k);
                }
            }
        }
        // Sampled review duty is unpaid (PR #64 Amendment 1): no 3x per-reviewer bonus.
        due + self.flagger_due() + self.storage.iter().map(|x| x.1).sum::<u64>()
    }

    /// The seats of a flagged review that served: a valid vote on one of its own panels. A seat a
    /// supplementary panel filled is paid by the no-show it replaced.
    fn served_seats(reviews: &BTreeMap<u32, Tier>) -> Vec<(String, ScriptBuf)> {
        let mut v: Vec<(String, ScriptBuf)> = reviews
            .iter()
            .filter(|(k, _)| review_supplement(**k) == 0)
            .flat_map(|(_, t)| t.reveals.iter().filter_map(|x| Some((x.0.clone(), t.offers.get(&x.0)?.payout.clone()))))
            .collect();
        v.sort_by(|x, y| x.0.cmp(&y.0));
        v
    }

    /// What the flagger's budget pays the served seats.
    fn seats_pay(&self) -> u64 {
        self.budget.as_ref().map_or(0, |b| self.pay_for(b, &self.reviews))
    }

    fn pay_for(&self, b: &ReviewBudget, reviews: &BTreeMap<u32, Tier>) -> u64 {
        (Self::served_seats(reviews).len() as u64 * FLAGGED_SEAT_FEES * self.base_fee).min(b.sats)
    }

    /// Whether this arbitrator voted for the fault finding the review overturned: the one ground for
    /// expulsion (§10.3).
    fn fault_wrong(&self, k: u32, w: &str) -> bool {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling()) else { return false };
        fault_key(cv) != fault_key(&fv)
            && self.tiers.get(&k).is_some_and(|t| t.reveals.iter().any(|x| x.0 == w && fault_key(&x.1) == fault_key(&fv)))
    }

    /// Whether the review overturned the verdict on a question of direction: who was at fault, or
    /// whether the outcome was achieved. Only that repays and rewards a flag (FaithStandard): one that
    /// turned up nothing but another split of the pay lost its bet.
    pub fn directional(&self) -> bool {
        let (ReviewState::Confirmed(cv), Some((_, fv))) = (&self.review, self.final_ruling()) else { return false };
        fault_key(cv) != fault_key(&fv) || cv.outcome_achieved != fv.outcome_achieved
    }

    /// What the overturned arbitrators owe the flagger before its reward: what its budget paid the
    /// reviewers who proved it right on a question of direction.
    pub fn flagger_due(&self) -> u64 {
        if self.directional() { self.seats_pay() } else { 0 }
    }

    /// The arbitrators a flagged review cleared: who voted for the ruling it left standing.
    fn cleared_targets(&self) -> Vec<(String, ScriptBuf)> {
        let Some((_, fv)) = self.final_ruling() else { return vec![] };
        let mut v: Vec<(String, ScriptBuf)> = self
            .tiers
            .values()
            .flat_map(|t| {
                let fv = &fv;
                t.reveals
                    .iter()
                    .filter(move |x| verdict_key(&x.1) == verdict_key(fv))
                    // (one whose bond names no payout is paid at its own key: a flag that failed never
                    // gets its money back for want of an address)
                    .filter_map(|x| {
                        let known = t.offers.get(&x.0).map(|b| &b.payout).or_else(|| self.registry_spks.get(&x.0));
                        Some((x.0.clone(), known.cloned().or_else(|| key_payout(&x.0))?))
                    })
            })
            .collect();
        v.sort_by(|x, y| x.0.cmp(&y.0));
        v.dedup_by(|x, y| x.0 == y.0);
        v
    }

    /// What a budget pays where it creates no reward: each served seat its three fees and, once the
    /// verdict was `cleared`, the rest split among the arbitrators who gave it, odd satoshis in key order.
    fn budget_outs(&self, b: &ReviewBudget, reviews: &BTreeMap<u32, Tier>, cleared: bool) -> Vec<(u64, ScriptBuf)> {
        let pay = self.pay_for(b, reviews);
        let mut outs: Vec<(u64, ScriptBuf)> = split_even(pay, &Self::served_seats(reviews));
        if cleared {
            outs.extend(split_even(b.sats - pay, &self.cleared_targets()));
        }
        outs
    }

    fn flagger_payout(&self, b: &ReviewBudget) -> ScriptBuf {
        self.flagger_spks.get(&b.flagger).cloned().or_else(|| key_payout(&b.flagger)).unwrap_or_default()
    }

    /// The transactions that settle this case's flags on their own: each unused flag back whole, and
    /// the accepted budget once its review cleared the ruling. After a confirmed review the budget is
    /// an input of the review's distribution instead.
    pub fn deposit_settlements(&self) -> Vec<(Transaction, Vec<TxOut>, String)> {
        let Some(spk) = self.seizure_spk() else { return vec![] };
        let mut v: Vec<(Transaction, Vec<TxOut>, String)> = self
            .unused_flags
            .iter()
            .map(|b| {
                let (tx, prev) = dist_tx_from(&[(b.op, b.sats)], vec![(b.sats, self.flagger_payout(b))], &spk);
                (tx, prev, format!("the {}-sat budget of {}'s unused flag returned whole", b.sats, crate::pre(&b.flagger, 8)))
            })
            .collect();
        for d in &self.noshow_deposits {
            let (tx, prev) = dist_tx_from(&[(d.op, d.sats)], d.outs.clone(), &spk);
            v.push((tx, prev, d.what.clone()));
        }
        let now = self.budget.iter().filter(|_| matches!(self.review, ReviewState::Cleared(_))).map(|b| (b, &self.reviews));
        for (b, reviews) in self.past.iter().map(|p| (&p.budget, &p.reviews)).chain(now) {
            let (tx, prev) = dist_tx_from(&[(b.op, b.sats)], self.budget_outs(b, reviews, true), &spk);
            v.push((tx, prev, format!(
                "the review budget settled: {} reviewers paid {} sats each, {} unused sats split among the {} arbitrators it cleared",
                Self::served_seats(reviews).len(), FLAGGED_SEAT_FEES * self.base_fee, b.sats - self.pay_for(b, reviews), self.cleared_targets().len()
            )));
        }
        v
    }

    /// The hosts drawn for a case its review opened on, and which of them proved a copy (§12 item 5).
    /// Registered before the case was disputed, so nobody joins the draw for a case it knows; drawn by
    /// the review draw's block, leaving out everyone with a part in the case.
    fn read_hosts(&mut self, a: &Alerted, r: &Rostered, hist: &[Envelope], mine: &[&Envelope], rpc: &Rpc) {
        use crate::hosts;
        let parties: Vec<&str> = self.parties.iter().map(|p| p.0.as_str()).collect();
        let Some(disputed) = tier1_posted(rpc, &self.oracle, &self.case, &parties) else { return };
        let Some(d) = self.review_draw(a, rpc) else { return };
        let opened = match &self.budget {
            Some(b) => b.height,
            None if d.drawn => d.height,
            None => return,
        };
        let Some(hash) = rpc.block_hash(d.height) else { return };
        let mut out: std::collections::HashSet<String> = parties.iter().map(|p| p.to_string()).collect();
        out.extend(r.archivists.iter().cloned());
        out.extend(self.flagger.iter().cloned());
        out.extend(self.tiers.values().flat_map(|t| t.seats.iter().chain(t.forfeited.iter()).cloned()));
        let drawn = hosts::draw(&hosts::registered(hist, rpc, &self.oracle, disputed, d.height), &out, &self.case, &hash);
        let challenge = opened + hosts::HOST_COPY_BLOCKS;
        let due = challenge + hosts::HOST_PROOF_BLOCKS;
        let buried = rpc.height().saturating_sub(crate::draw_depth());
        let mut held = Default::default();
        if let Some(ch) = rpc.block_hash(challenge).filter(|_| challenge <= buried) {
            let items: HashMap<String, hosts::Item> = self.evidence_items(mine).into_iter().map(|i| (i.id(), i)).collect();
            let mut proofs: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
            for e in mine.iter().filter(|e| e.height > challenge && e.height <= due && drawn.contains(&e.sender)) {
                let Msg::HostProof { item, shown, .. } = &e.msg else { continue };
                if items.get(item).is_some_and(|i| i.proved(&ch, &e.sender, shown)) {
                    proofs.entry(e.sender.clone()).or_default().insert(item.clone());
                }
            }
            held = hosts::holders(&drawn, &proofs);
        }
        self.hosts = hosts::Drawn { settled: drawn.is_empty() || due <= buried, hosts: drawn, held, challenge };
    }

    /// The uploads the case's parties recorded.
    pub fn evidence_items(&self, mine: &[&Envelope]) -> Vec<crate::hosts::Item> {
        let mut v: Vec<crate::hosts::Item> = mine
            .iter()
            .filter(|e| self.parties.iter().any(|p| p.0 == e.sender))
            .filter_map(|e| match &e.msg {
                Msg::Evidence { blobs, slice_roots, .. } => Some(crate::hosts::Item {
                    uploader: e.sender.clone(),
                    blobs: blobs.clone(),
                    slice_roots: slice_roots.clone(),
                }),
                _ => None,
            })
            .filter(|i| i.well_formed())
            .collect();
        v.sort_by_key(|i| i.id());
        v.dedup();
        v
    }

    /// Each archivist's price, from its first quote anchored before the case was disputed: it cannot
    /// raise it once it sees one coming. The bytes, from its last before the review draw, never more
    /// than the evidence on record. No quote in time, nothing prepaid.
    fn read_storage(&mut self, a: &Alerted, mine: &[&Envelope], rpc: &Rpc) {
        let parties: Vec<&str> = self.parties.iter().map(|p| p.0.as_str()).collect();
        let Some(disputed) = tier1_posted(rpc, &self.oracle, &self.case, &parties) else { return };
        let Some(d) = self.review_draw(a, rpc) else { return };
        let mut blobs: HashMap<&str, u64> = HashMap::new();
        for e in mine.iter().filter(|e| parties.contains(&e.sender.as_str())) {
            if let Msg::Evidence { blobs: b, .. } = &e.msg {
                for (h, n) in b {
                    blobs.entry(h.as_str()).or_insert(*n);
                }
            }
        }
        let known = blobs.values().fold(0u64, |s, n| s.saturating_add(*n));
        self.storage = self
            .archivists
            .iter()
            .filter_map(|w| {
                let quotes: Vec<(u32, u64, u64)> = mine
                    .iter()
                    .filter(|e| e.sender == *w)
                    .filter_map(|e| match &e.msg {
                        Msg::StorageQuote { sats_per_gib_year, bytes, .. } => Some((e.height, *sats_per_gib_year, *bytes)),
                        _ => None,
                    })
                    .collect();
                let price = quotes.iter().filter(|q| q.0 <= disputed).min()?.1;
                let bytes = quotes.iter().filter(|q| q.0 <= d.height).map(|q| (q.0, q.2)).max()?.1.min(known);
                Some((w.clone(), storage_cost(price, bytes)))
            })
            .filter(|x| x.1 > 0)
            .collect();
        let total: u64 = self.storage.iter().map(|x| x.1).sum();
        if total > RETENTION_MAX_SATS {
            for x in &mut self.storage {
                x.1 = (x.1 as u128 * RETENTION_MAX_SATS as u128 / total as u128) as u64;
            }
        }
    }

    /// The case's funded flags on the chain (§10.3), in its order, once buried. None is judged before the
    /// review draw is known.
    fn funded_flags(&self, a: &Alerted, rpc: &Rpc) -> std::collections::VecDeque<crate::ledger::FlagRec> {
        let (Some(_), Some(spk)) = (self.review_draw(a, rpc), self.seizure_spk()) else { return Default::default() };
        rpc.sync();
        let tip = rpc.height();
        let ours = |f: &&crate::ledger::FlagRec| f.case == self.case && f.spk == spk && f.height + crate::draw_depth() <= tip;
        rpc.ledger(|l| l.flags.iter().filter(ours).cloned().collect())
    }

    /// Opens the case's next review on the first valid one of `flags`; the ones before it are due back
    /// whole. Valid: from a registered arbitrator that never sat on the case or on a review of it,
    /// committing the full budget for the network at a recent block, `from` or later. Whether there was one.
    fn next_review(&mut self, flags: &mut std::collections::VecDeque<crate::ledger::FlagRec>, from: u32, hist: &[Envelope], rpc: &Rpc, reg: &HashMap<String, Bond>) -> bool {
        while let Some(f) = flags.pop_front() {
            if let Some(b) = reg.get(&f.flagger) {
                self.flagger_spks.insert(f.flagger.clone(), b.payout.clone());
            }
            let mut b = self.unjudged(&f);
            let may = self.may_flag(&f.flagger)
                && f.quoted >= from
                && f.quoted <= f.height
                && f.height - f.quoted <= FLAG_QUOTE_BLOCKS
                && reg.get(&f.flagger).is_some_and(|x| chain_registered(rpc, &self.oracle, x, f.height));
            if may {
                b.eligible = self.flag_eligible(hist, rpc, f.quoted, &f.flagger);
                if f.value >= flag_budget(self.base_fee, b.eligible) {
                    if let (Some(budget), Some(outcome)) = (self.budget.take(), self.review_outcome.take()) {
                        self.past.push(PastReview { budget, reviews: std::mem::take(&mut self.reviews), outcome });
                        (self.review_resume_h, self.review_short) = (None, false);
                    }
                    self.flagger = Some(f.flagger);
                    self.budget = Some(b);
                    return true;
                }
            }
            self.unused_flags.push(b);
        }
        false
    }

    fn unjudged(&self, f: &crate::ledger::FlagRec) -> ReviewBudget {
        ReviewBudget { flagger: f.flagger.clone(), op: f.op, sats: f.value, height: f.height, eligible: 0 }
    }

    fn may_flag(&self, who: &str) -> bool {
        !self.case_parties.contains(who) && !self.sat().contains(who)
    }

    /// Independent arbitrators a review flagged by `who` could seat at block `h`.
    fn flag_eligible(&self, hist: &[Envelope], rpc: &Rpc, h: u32, who: &str) -> usize {
        let mut ex = self.review_excluded();
        ex.extend(self.case_parties.iter().cloned());
        ex.insert(who.to_string());
        self.eligible_if(true, hist, rpc, h, &ex).len()
    }

    /// The budget a flag by `me` needs now, the block it is quoted on, and which review of the case it would
    /// open. Err says why the case can't be flagged by it.
    pub fn quote_flag(&self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, me: &str) -> Result<(u64, u32, usize), String> {
        let d = self.review_draw(a, rpc).ok_or("its review draw is not known yet")?;
        if d.drawn {
            return Err("the random draw already chose it".into());
        }
        let q = rpc.height();
        let nth = match (&self.budget, self.cleared_at(a)) {
            (None, _) => 0,
            (_, Some(end)) if q > end => self.past.len() + 1,
            (_, Some(end)) => return Err(format!("the review before it closes at block {end}")),
            _ if matches!(self.review, ReviewState::Pending(_)) => return Err("another funded flag came first".into()),
            _ => return Err("a review went through its rounds already: no other flag can open one".into()),
        };
        if !self.may_flag(me) {
            return Err("this arbitrator sat on it".into());
        }
        Ok((flag_budget(self.base_fee, self.flag_eligible(hist, rpc, q, me)), q, nth))
    }

    pub fn review_inputs(&self, a: &Alerted, r: &Rostered) -> Vec<Penalty> {
        let mut v = self.review_penalties();
        for (w, b, pre, _, _, mv, d2, paid, _) in self.entry_seizures(a, r) {
            if paid == 0 { continue; }
            v.push(Penalty {
                arbitrator: w,
                tier: 0,
                step: 0,
                amount: paid,
                bond: b,
                pre,
                tx: mv,
                digest: d2,
            });
        }
        v
    }

    /// What each payout script receives under `v` (the attending-vote payout rules, §9).
    /// Resolves `EndingKind::Protected` pots to exact child shares via `exact_panel_outputs`.
    pub fn paid_under(&self, a: &Alerted, r: &Rostered, v: &Ballot) -> Vec<(u64, ScriptBuf)> {
        use bitaid_core::endings::{EndingKind, Pot};
        let resolved = self.resolve_ballot(v);
        let v = &resolved;
        let parties = crate::case::terms(a, r).parties;
        let crate::settle::Decision::Settled(ends) = crate::settle::decide_panel_with_seed(
            r.seats.len(),
            a.template.pots,
            &a.template,
            v,
            self.fallback_seed_ref(),
        ) else {
            return vec![];
        };
        let exact = if ends.iter().any(|e| e.kind == EndingKind::Protected) {
            crate::settle::exact_panel_outputs(r.seats.len(), a.template.pots, &a.template, &parties, v)
        } else {
            None
        };
        let mut m: Vec<(u64, ScriptBuf)> = vec![];
        for e in ends {
            let outs = if e.kind == EndingKind::Protected {
                if let Some(ref s) = exact {
                    match e.pot {
                        Pot::Deposit => s.deposit.clone(),
                        Pot::Reward => s.reward.clone(),
                        Pot::Bounty => s.bounty.clone(),
                    }
                } else {
                    vec![]
                }
            } else {
                bitaid_core::payouts::outputs(&e, a.template.pots[e.pot.index()], &parties)
            };
            for (x, s) in outs {
                match m.iter_mut().find(|y| y.1 == s) {
                    Some(y) => y.0 += x,
                    None => m.push((x, s)),
                }
            }
        }
        m
    }

    /// The distribution of what a confirmed review seized (§12): restitution first — each party paid
    /// the difference between what the overturned verdict paid it and what the confirmed one would
    /// have — then the dissenters who voted for the confirmed verdict, their earlier penalty refunded
    /// with the fee it cost them; then the review premium, 3× the base fee to each reviewer whose
    /// finding was confirmed; retention of the case's evidence; the flagger; the excess to a harmed
    /// party out of appeals worth making, otherwise to the independent hosts that proved a copy.
    pub fn review_distribution(
        &self,
        a: &Alerted,
        r: &Rostered,
        pens: &[Penalty],
    ) -> Option<(Transaction, Vec<TxOut>)> {
        let ReviewState::Confirmed(cv) = &self.review else {
            return None;
        };
        let spk = self.seizure_spk()?;
        let (_, fv) = self.final_ruling()?;
        // a flagged review's budget pays its reviewers, and what they did not need goes back to the
        // flagger: its own money never makes good what others owe (§10.3)
        let mut ins = seized(pens, &spk);
        let mut left: u64 = pens.iter().map(|p| p.amount).sum();
        let mut outs: Vec<(u64, ScriptBuf)> = vec![];
        if let Some(b) = &self.budget {
            outs = self.budget_outs(b, &self.reviews, false);
            ins.push((b.op, b.sats));
            outs.push((b.sats - self.seats_pay(), self.flagger_payout(b)));
        }
        if ins.iter().all(|x| x.1 == 0) {
            return None;
        }
        let before = self.paid_under(a, r, &fv);
        let after = self.paid_under(a, r, cv);
        // the excess goes only to a harmed party that had exhausted the appeals worth making: one for
        // which the next re-roll would have cost more than the amount in dispute (§12); a party that
        // could still have appealed is made whole, and the excess goes to independent hosts of the evidence
        let (ft, _) = self.final_ruling()?;
        let next_cost = seat_fee(self.base_fee, ft + 1) * panel_size(ft + 1) as u64;
        let mut harmed: Vec<ScriptBuf> = vec![];
        let mut wronged: Vec<ScriptBuf> = vec![];
        let mut owed: Vec<(u64, ScriptBuf)> = vec![];
        for (x, s) in &after {
            let had = before.iter().find(|y| y.1 == *s).map(|y| y.0).unwrap_or(0);
            if *x > had {
                owed.push((*x - had, s.clone()));
                wronged.push(s.clone());
                if next_cost > *x - had {
                    harmed.push(s.clone());
                }
            }
        }
        outs.extend(prorated(&mut left, owed));
        let fault_chg = fault_key(cv) != fault_key(&fv);
        let pay_chg = pay_key(cv) != pay_key(&fv);
        let cfk = fault_key(cv);
        let cpk = pay_key(cv);
        let first = self.penalties();
        let mut owed: Vec<(u64, ScriptBuf)> = vec![];
        for (k, t) in &self.tiers {
            for (w, v) in &t.reveals {
                let backed_overturn =
                    (!fault_chg || fault_key(v) == cfk) && (!pay_chg || pay_key(v) == cpk);
                if !backed_overturn {
                    continue;
                }
                let Some(b) = t.offers.get(w) else { continue };
                let back = first
                    .iter()
                    .filter(|p| p.tier == *k && p.arbitrator == *w)
                    .map(|p| p.amount)
                    .sum::<u64>()
                    + seat_fee(self.base_fee, *k);
                owed.push((back, b.payout.clone()));
            }
        }
        outs.extend(prorated(&mut left, owed));
        // Sampled review duty is unpaid (PR #64 Amendment 1): no 3x per-reviewer bonus.
        // retention of the case's evidence (§12 item 5): a case overturned on review is precedent and
        // review material, and its seizure pays for keeping it, to the base-slot archivists
        let secp = Secp256k1::verification_only();
        let keep = self
            .storage
            .iter()
            .filter_map(|(w, x)| Some((*x, ScriptBuf::new_p2tr(&secp, wire::xonly(w)?, None))))
            .collect();
        outs.extend(prorated(&mut left, keep));
        // the flagger's cost, back from the guilty: only for an error of direction (§10.3)
        if let Some(b) = &self.budget {
            let back = self.flagger_due().min(left);
            outs.push((back, self.flagger_payout(b)));
            left -= back;
        }
        // a unit still held is forfeited whole, there being no smaller forfeiture for it: whoever was
        // wrong only on the split of the pay gets back what is above its share of what is owed (§12)
        outs.extend(prorated(&mut left, self.above_share(a, r, pens)));
        // and its reward, as much again as the budget the flag had to put up, from what is left
        if let (Some(b), true) = (&self.budget, self.directional()) {
            let reward = b.sats.min(flag_budget(self.base_fee, b.eligible)).min(left);
            outs.push((reward, self.flagger_payout(b)));
            left -= reward;
        }
        // (less than one output can carry joins the largest share below)
        if left >= bitaid_core::payouts::DUST {
            // never the case's own archivists: whoever the guilty might have had picked. Bonded hosts a
            // block drew share it, each for a copy it proved. A share nobody proved goes to the parties
            // the verdict had harmed, or waits in the seizure output if it harmed none
            let mut to = harmed;
            if to.is_empty() {
                if !self.hosts.settled {
                    return None;
                }
                let (paid, rest) = self.hosts.split(left);
                for (x, w) in paid {
                    outs.push((x, ScriptBuf::new_p2tr(&secp, wire::xonly(&w)?, None)));
                }
                left = rest;
                to = wronged;
            }
            if to.is_empty() {
                to = vec![spk.clone()];
            }
            let each = left / to.len() as u64;
            for s in to {
                outs.push((each, s));
            }
        }
        Some(dist_tx_from(&ins, outs, &spk))
    }

    /// Every co-signature a confirmed review calls for: the whole-unit forfeitures and each input of
    /// their distribution, as (txid, input, digest, description).
    pub fn review_due(
        &self,
        a: &Alerted,
        r: &Rostered,
    ) -> Vec<(bitcoin::Txid, usize, [u8; 32], String)> {
        let mut out: Vec<(bitcoin::Txid, usize, [u8; 32], String)> = vec![];
        for (tx, prev, what) in self.deposit_settlements() {
            let id = tx.compute_txid();
            for i in 0..tx.input.len() {
                if let Some(d) = self.distribution_digest(&tx, &prev, i) {
                    out.push((id, i, d, what.clone()));
                }
            }
        }
        if self.pending_claims(a, r) {
            return out;
        }
        let pens = self.review_inputs(a, r);
        out.extend(self
            .review_penalties()
            .iter()
            .map(|p| {
                (
                    p.tx.compute_txid(),
                    0,
                    p.digest,
                    format!(
                        "the forfeiture of the whole {}-sat tier-{} unit of {} (review confirmed)",
                        p.amount,
                        p.tier,
                        crate::pre(&p.arbitrator, 8)
                    ),
                )
            })
        );
        for (w, b, _, tx, d, mv, d2, _, _) in self.entry_seizures(a, r) {
            out.push((
                tx.compute_txid(),
                0,
                d,
                format!(
                    "the entry hold for {} ({} sats) pre-signed at joining",
                    crate::pre(&w, 8),
                    b.value
                ),
            ));
            out.push((
                mv.compute_txid(),
                0,
                d2,
                format!(
                    "the distribution of {}'s entry holding",
                    crate::pre(&w, 8)
                ),
            ));
        }
        if let Some((dist, prev)) = self.review_distribution(a, r, &pens) {
            for i in 0..dist.input.len() {
                if let Some(d) = self.distribution_digest(&dist, &prev, i) {
                    out.push((
                        dist.compute_txid(),
                        i,
                        d,
                        format!("input {i} of the review seizure's distribution"),
                    ));
                }
            }
        }
        // Dual-live re-locked entry-bond & review candidates so either old_op or moved new_op is co-signable.
        out.extend(self.alternate_review_due(a, r));
        out
    }

    /// Dual-live forfeiture co-sign candidates for unsettled/unconfirmed re-locked bonds
    /// (`old_op` and `new_op` both stay co-signable until `relock_tx` confirms).
    pub fn alternate_forfeit_due(&self) -> Vec<(bitcoin::Txid, usize, [u8; 32], String)> {
        let Some(spk) = self.seizure_spk() else {
            return vec![];
        };
        let mut out = vec![];
        for p in self.penalties() {
            if p.tier == 0 {
                let Some(cands) = self.loser_pays_alts.get(&p.arbitrator) else {
                    continue;
                };
                for (cand_b, cand_oracle, _) in cands {
                    if cand_b.op == p.bond.op {
                        continue;
                    }
                    let no_show = self.caller_spk.as_ref().is_some_and(|c| {
                        no_show_forfeit_tx(&p.bond, &self.bond_oracle(&p.bond.op), self.loser_fee, c, &spk).1 == p.digest
                    });
                    let (tx, d) = if no_show {
                        no_show_forfeit_tx(
                            cand_b,
                            cand_oracle,
                            self.loser_fee,
                            self.caller_spk.as_ref().unwrap(),
                            &spk,
                        )
                    } else if p.step > 0 {
                        cand_b.penalty_tx(cand_oracle, p.amount, &spk)
                    } else {
                        loser_pays_tx(cand_b, cand_oracle, self.loser_fee, &spk)
                    };
                    out.push((
                        tx.compute_txid(),
                        0,
                        d,
                        format!("alternate re-locked tier-0 forfeiture of {}", crate::pre(&p.arbitrator, 8)),
                    ));
                }
            } else if let Some(cands) = self.tiers.get(&p.tier).and_then(|t| t.forfeit_alts.get(&p.arbitrator)) {
                for (cand_b, cand_oracle, _) in cands {
                    if cand_b.op == p.bond.op {
                        continue;
                    }
                    let (tx, d) = cand_b.penalty_tx(cand_oracle, p.amount, &spk);
                    out.push((
                        tx.compute_txid(),
                        0,
                        d,
                        format!(
                            "alternate re-locked tier-{} forfeiture of {}",
                            p.tier,
                            crate::pre(&p.arbitrator, 8)
                        ),
                    ));
                }
            }
        }
        out
    }

    /// Dual-live review whole-unit & entry-bond forfeiture candidates for re-locked bonds.
    pub fn alternate_review_due(
        &self,
        _a: &Alerted,
        _r: &Rostered,
    ) -> Vec<(bitcoin::Txid, usize, [u8; 32], String)> {
        let Some(spk) = self.seizure_spk() else {
            return vec![];
        };
        let mut out = vec![];
        for (k, w) in self.overturned_voters() {
            if self.released.iter().any(|x| x.0 == k && x.1 == w) {
                continue;
            }
            if let Some(cands) = self.tiers.get(&k).and_then(|t| t.forfeit_alts.get(&w)) {
                let primary_op = self.tiers.get(&k).and_then(|t| t.forfeits.get(&w)).map(|x| x.0.op);
                for (cand_b, cand_oracle, _) in cands {
                    if Some(cand_b.op) == primary_op {
                        continue;
                    }
                    let (tx, d) = cand_b.penalty_tx(cand_oracle, cand_b.value, &spk);
                    out.push((
                        tx.compute_txid(),
                        0,
                        d,
                        format!("alternate re-locked review unit forfeiture of {}", crate::pre(&w, 8)),
                    ));
                }
            }
            if let Some(ecands) = self.entry_alts.get(&w) {
                let primary_op = self.entries.get(&w).map(|x| x.0.op);
                for (cand_b, cand_oracle, _, _, cand_holders) in ecands {
                    if Some(cand_b.op) == primary_op {
                        continue;
                    }
                    let cpref = self.entry_preferred(_a, &w, &cand_b.op, cand_oracle);
                    if let Some((tx, d)) = cand_b.entry_seizure(cand_oracle, cpref.as_ref(), cand_holders) {
                        out.push((
                            tx.compute_txid(),
                            0,
                            d,
                            format!("alternate re-locked entry seizure of {}", crate::pre(&w, 8)),
                        ));
                    }
                }
            }
        }
        out
    }

    /// The digest of input `i` of the distribution (DISTRIBUTE leaf).
    pub fn distribution_digest(
        &self,
        tx: &Transaction,
        prev: &[TxOut],
        i: usize,
    ) -> Option<[u8; 32]> {
        let (t, _) = self.seizure.as_ref()?;
        Some(txbuild::scriptspend_digest(
            tx,
            i,
            prev,
            &t.scripts[seizure_leaf::DISTRIBUTE],
        ))
    }

    /// Completes input `i` of the distribution: the oracle's co-signature and the archivists' signatures.
    pub fn distribution_witness(
        &self,
        tx: &mut Transaction,
        i: usize,
        osig: &[u8; 64],
        arch: &HashMap<XOnlyPublicKey, Vec<u8>>,
    ) -> Option<()> {
        let (t, pol) = self.seizure.as_ref()?;
        let mut items: Vec<Vec<u8>> = vec![osig.to_vec()];
        if pol.devices.len() == 1 {
            items.push(arch.get(&pol.devices[0])?.clone());
        } else {
            let mut given = 0;
            for d in pol.devices.iter().rev() {
                match arch.get(d).filter(|_| given < pol.threshold) {
                    Some(s) => {
                        items.push(s.clone());
                        given += 1;
                    }
                    None => items.push(vec![]),
                }
            }
            if given < pol.threshold {
                return None;
            }
        }
        items.push(t.scripts[seizure_leaf::DISTRIBUTE].to_bytes());
        items.push(t.control(seizure_leaf::DISTRIBUTE).serialize());
        tx.input[i].witness = Witness::from_slice(&items);
        Some(())
    }
}

// =================================================================== momentum across cases

/// One tier (or review stage) `k` of `case` as the log records it: offers, the draw, replacements,
/// fees, reveals, the on-chain commitment and the seats' pre-signed forfeitures (verified later).
#[allow(clippy::too_many_arguments)]
fn read_tier(
    hist: &[Envelope],
    mine: &[&Envelope],
    case: &str,
    k: u32,
    escalator: &str,
    challenger: bool,
    // who may publish the tier's draw: the escalator, and for an appeal every party or dissenter who
    // appealed in time (with whether it is a dissenter); the first draw anchored counts
    carriers: &[(String, bool)],
    base_fee: u64,
    rpc: &Rpc,
    registry: Option<&HashMap<String, Bond>>,
    payer: Option<&str>,
    commit_blocks: u32,
    reveal_blocks: u32,
    seats_n: usize,
    relayers: &[String],
    oracle: &XOnlyPublicKey,
    // tier 1: the height the chain gives its opening (the market took the case up), in place of the
    // height its escalator stated
    anchor: Option<u32>,
    // the escalation window, in blocks: commitments confirmed within it of the first compete
    contest: u32,
    // the case's seizure output and value: a seat's stake is judged against them
    seizure: Option<&ScriptBuf>,
    case_value: u64,
    // arbitrators no draw of this tier may include: those who were seated on a lower tier of the case
    // and put up no stake
    excluded: &[String],
    review: Option<&Replay>,
) -> Tier {
    let mut t = Tier {
        escalator: escalator.to_string(),
        challenger,
        ..Default::default()
    };
    // a review stage is drawn from the whole pool, not from offers for it (§10.3)
    if let Some(reg) = registry {
        t.offers = reg.clone();
    }
    let mut vcommits: HashMap<String, String> = HashMap::new();
    let mut commit_h: HashMap<String, u32> = HashMap::new();
    let mut btc_msg_commits: HashMap<String, Vec<Envelope>> = HashMap::new();
    let mut all_commits: HashMap<String, Vec<(u32, String)>> = HashMap::new();
    for e in mine {
        let s = &e.sender;
        match &e.msg {
            Msg::SeatOffer { tier, .. } if *tier == k => {
                // Opt-in 2FA (Spec B.4, PR #62): drop missing/bad 2FA signature BEFORE deduplication.
                if crate::twofa::verify_envelope(hist, e, e.height).is_err() {
                    continue;
                }
                // one offer per bond per tier: one arbitrator cannot take several seats under several
                // identities backed by one stake (review)
                if let Some(b) = Bond::from_offer(&e.msg) {
                    if !t.offers.contains_key(s) && !t.offers.values().any(|x| x.op == b.op) {
                        t.offer_height.insert(s.clone(), e.height);
                        t.offers.insert(s.clone(), b);
                    }
                }
            }
            Msg::VerdictCommit {
                tier, commitment, ..
            } if *tier == k => {
                // Opt-in 2FA (Spec B.4, PR #62): drop missing/bad 2FA signature BEFORE deduplication.
                if crate::twofa::verify_envelope(hist, e, e.height).is_err() {
                    continue;
                }
                if !vcommits.iter().any(|(w, c)| *c == *commitment && w != s) {
                    let is_btc_msg = matches!(
                        crate::twofa::active_key_at(hist, s, e.height).map(|x| x.key),
                        Some(crate::twofa::TwoFaKey::BtcMessage { .. })
                    );
                    if is_btc_msg {
                        // Keep candidate commits up to 8 so malware with a junk 65B sig cannot
                        // shadow the real commit verified at VerdictReveal.
                        let cands = btc_msg_commits.entry(s.clone()).or_default();
                        if cands.len() < 8 {
                            cands.push((*e).clone());
                        }
                    } else {
                        vcommits.entry(s.clone()).or_insert(commitment.clone());
                        commit_h.entry(s.clone()).or_insert(e.height);
                        // every commitment a seat stated, so an early (invalid) one cannot mask a
                        // later valid one once the stage clock is known
                        all_commits.entry(s.clone()).or_default().push((e.height, commitment.clone()));
                    }
                }
            }
            _ => {}
        }
    }
    for e in mine {
        if let Msg::VerdictReveal {
            tier,
            verdict,
            salt,
            ..
        } = &e.msg
        {
            if *tier != k || vcommits.contains_key(&e.sender) {
                continue;
            }
            let Some(cands) = btc_msg_commits.get(&e.sender) else {
                continue;
            };
            let want = hex::encode(verdict.commitment(&wire::h32(salt).unwrap_or_default(), &e.sender));
            if vcommits.iter().any(|(w, c)| *c == want && w != &e.sender) {
                continue;
            }
            for c_env in cands {
                if let Msg::VerdictCommit { commitment, .. } = &c_env.msg {
                    if *commitment == want
                        && crate::twofa::verify_verdict_reveal_twofa(hist, c_env, e).is_ok()
                    {
                        vcommits.insert(e.sender.clone(), commitment.clone());
                        commit_h.insert(e.sender.clone(), c_env.height);
                        break;
                    }
                }
            }
        }
    }
    // the draws published, earliest anchored first (ties by sender): the first valid one counts, and
    // its publisher carries the tier, paying its seats and taking any refund
    let mut drawn: Vec<&&Envelope> = mine
        .iter()
        .filter(|e| matches!(&e.msg, Msg::Seated { tier, .. } if *tier == k) && carriers.iter().any(|c| c.0 == e.sender))
        .collect();
    drawn.sort_by(|x, y| (x.height, &x.sender).cmp(&(y.height, &y.sender)));
    let mut carrier: Option<(String, bool)> = None;
    for e in drawn {
        if let Msg::Seated {
            tier,
            height,
            block_hash,
            offers,
            seats,
            ..
        } = &e.msg
        {
            if *tier != k || !t.seats.is_empty() {
                continue;
            }
            // a tier's draw block is draw_blocks() after its escalation, as live members check it (D-1);
            // a review stage's is checked by the caller of this function (stage_draw_height)
            let h_esc = anchor.or_else(|| {
                mine.iter().find_map(|x| match &x.msg {
                    Msg::Escalate { tier: et, .. } if *et == k && x.sender == escalator => Some(x.height),
                    _ => None,
                })
            });
            // and nobody draws from a block until it is buried (a reorganisation would change it)
            let block_ok = (registry.is_some() || h_esc.is_some_and(|h| *height == h + crate::draw_blocks()))
                && rpc.height() >= *height + crate::draw_depth();
            // an arbitration draw counts only if a block anchored it by the draw block plus the
            // stake deadline: after that the tier has lapsed (seats told later could not stake)
            let told_ok = registry.is_some() || e.height <= crate::draw_by(*height, commit_blocks);
            // and every listed offer was stated at least two blocks before the draw
            let window_ok = offers.iter().all(|o| t.offer_height.get(o).is_none_or(|oh| oh + 2 <= *height));
            // and every listed offer rests on an entry bond the chain registers, unspent at the draw
            let bonded = registry.is_some()
                || offers.iter().all(|o| t.offers.get(o).is_some_and(|b| chain_registered(rpc, oracle, b, *height)));
            let fresh = offers.iter().all(|o| !excluded.contains(o));
            if block_ok
                && told_ok
                && fresh
                && window_ok
                && bonded
                && offers.iter().all(|o| t.offers.contains_key(o))
                && draw(block_hash, case, k, offers, seats_n) == *seats
                && rpc.block_hash(*height).as_deref() == Some(block_hash.as_str())
            {
                t.seats = seats.clone();
                t.listed = offers.clone();
                carrier = carriers.iter().find(|c| c.0 == e.sender).cloned();
                // an arbitration seat's stake deadline runs from the block anchoring the draw (the
                // seats learn of it then), never earlier than the draw block itself
                let told = if registry.is_some() { *height } else { (*height).max(e.height) };
                for x in seats {
                    t.seat_height.insert(x.clone(), told);
                }
                if let Msg::Seated { refund_spk, .. } = &e.msg {
                    t.refund = ScriptBuf::from_hex(refund_spk).ok();
                }
            }
        }
    }
    // whoever published the draw that counts carries the tier from here: its fees, its replacements
    let carried = carrier.unwrap_or((escalator.to_string(), challenger));
    t.escalator = carried.0.clone();
    t.challenger = carried.1;
    let escalator: &str = &carried.0;
    // each seat's deadline runs from the block confirming its fee, as live members judge it (§10.4)
    let fee_amt = if payer.is_some() {
        base_fee
    } else {
        seat_fee(base_fee, k)
    };
    let fee_payer = payer.unwrap_or(escalator);
    let fee_tx_list: Vec<String> = mine
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::FeePaid { tier, txid, .. } if *tier == k && e.sender == fee_payer => Some(txid.clone()),
            _ => None,
        })
        .collect();
    let offers_now = t.offers.clone();
    let is_review = registry.is_some();
    // the earliest confirmed payment of a seat's fee, by the tier's payer (§10.4)
    // the block by which a seat's payout script had received everything owed to it: one fee per
    // seat paid there (two seats sharing a destination are owed two fees), summed over the payer's
    // confirmed payments in block order (Astra's review)
    let paid_at = |w: &str, seats: &[String]| -> Option<u32> {
        let o = offers_now.get(w)?;
        let sharing = seats.iter().filter(|x| offers_now.get(*x).is_some_and(|b| b.payout == o.payout)).count().max(1);
        let owed = fee_amt.saturating_mul(sharing as u64);
        let mut paid: Vec<(u32, u64)> = fee_tx_list
            .iter()
            .collect::<std::collections::BTreeSet<_>>()
            .into_iter()
            .filter_map(|txid| Some((rpc.tx_height(txid)?, rpc.paid_to(txid, &o.payout))))
            .collect();
        paid.sort();
        let mut sum = 0u64;
        paid.into_iter().find_map(|(h, v)| {
            sum += v;
            (sum >= owed).then_some(h)
        })
    };
    // an arbitration seat's forfeiture, if the chain has it: the transaction its stake pre-signed,
    // which only the pool's co-signature completes, and the block that confirmed it. That, and
    // nothing a sender states, is what says a seat missed its deadline.
    let seat_fee_k = seat_fee(base_fee, k);
    let forfeited_at = |t: &Tier, w: &str| -> Option<u32> {
        let refund = t.refund.as_ref()?;
        let off = t.offers.get(w)?;
        mine.iter().find_map(|e| match &e.msg {
            Msg::Forfeits { tier, stake, value, .. } if *tier == k && e.sender == w => {
                let st = off.stake(OutPoint::from_str(stake).ok()?, *value);
                let (tx, _) = st.penalty_tx(oracle, seat_fee_k, refund);
                rpc.tx_height(&tx.compute_txid().to_string())
            }
            _ => None,
        })
    };
    // a seat that put up its stake by its stake deadline: a Forfeits message, anchored on chain
    // before the deadline (the seat's draw block plus commit_blocks), whose stake is well formed
    let staked_by = |t: &Tier, w: &str, deadline: u32| -> bool {
        let (Some(refund), Some(spk), Some(off)) = (t.refund.as_ref(), seizure, t.offers.get(w)) else {
            return false;
        };
        mine.iter().any(|e| match &e.msg {
            Msg::Forfeits { tier, stake, value, sigs, .. } if *tier == k && e.sender == w && e.height < deadline => {
                stake_put_up(off, stake, *value, sigs, oracle, seat_fee_k, spk, refund, case_value, rpc)
            }
            _ => false,
        })
    };
    // a seat that missed its commit deadline, or put up no stake by its stake deadline, replaced by a
    // draw from the offers left (§10.4); never before the deadline has passed. In the order of their
    // draw blocks, so links that reorder the messages do not change the draws
    let mut reseats: Vec<&&Envelope> = mine
        .iter()
        .filter(|e| matches!(&e.msg, Msg::Reseated { tier, .. } if *tier == k))
        .collect();
    reseats.sort_by_key(|e| match &e.msg {
        Msg::Reseated { height, .. } => *height,
        _ => 0,
    });
    for e in reseats {
        if let Msg::Reseated {
            tier,
            height,
            block_hash,
            replaced,
            seat,
            from,
            ..
        } = &e.msg
        {
            // a review stage's replacements come from whichever relayer of the case is running it
            // (one may resume a stage another seated); an arbitration tier's from its escalator
            let by_relayer = is_review && relayers.contains(&e.sender);
            if *tier != k || (e.sender != escalator && !by_relayer) {
                continue;
            }
            let Some(pos) = t.seats.iter().position(|x| x == replaced) else {
                continue;
            };
            // a reviewer whose entry bond has no room for one more no-show bill is passed over, on the
            // list or not
            let may = |w: &String| review.is_none_or(|rp| rp.has_room(*height, t.offers.get(w)));
            let left: Vec<String> = if from.is_empty() && is_review {
                let gone = |o: &String| t.seats.contains(o) || t.forfeited.contains(o) || !may(o);
                review_replacements(&t.listed, gone, hist, rpc, oracle, *height, excluded)
            } else if from.is_empty() {
                t.listed
                    .iter()
                    .filter(|o| !t.seats.contains(o) && !t.forfeited.contains(o) && !t.unstaked.contains(o))
                    .cloned()
                    .collect()
            } else {
                // a reviewer that posted a replacement fee, replaced by a draw from those who then
                // offered for the seat, none already on the panel
                let left_it = mine.iter().any(|x| {
                    &x.sender == replaced
                        && matches!(&x.msg, Msg::ReviewAnswer { tier, accept: false, .. } if *tier == k)
                });
                let offered = from.iter().all(|w| {
                    may(w) && !t.seats.contains(w) && !t.forfeited.contains(w) && mine.iter().any(|x| {
                        &x.sender == w
                            && matches!(&x.msg, Msg::ReviewAnswer { tier, accept: true, seat, .. }
                                    if *tier == k && seat == replaced)
                    })
                });
                if !(left_it && offered && review_may_replace(from, &t.listed, hist, rpc, oracle, *height, excluded)) {
                    continue;
                }
                from.clone()
            };
            // a seat that missed its deadline only; a reviewer that paid its way out leaves at once
            // (a review seat that never answers its assignment is replaced within the answer window,
            // before any commit deadline: §10.3, so the deadline applies to arbitration tiers only)
            // an arbitration seat is replaced only once its forfeiture is on the chain, and its
            // replacement is drawn from the block draw_blocks() after the one that confirmed it: the
            // escalator chooses neither whether nor from which block
            // a seat with no stake by its deadline: the i-th of those due at the same deadline (in the
            // order of their keys) is replaced from the block draw_blocks() + i after it, unpaid
            let unstaked = from.is_empty() && !is_review && {
                let due = |w: &String| t.seat_height.get(w).map(|h| h + commit_blocks);
                match due(replaced) {
                    Some(d) if !staked_by(&t, replaced, d) => {
                        let mut same: Vec<&String> = t
                            .seats
                            .iter()
                            .chain(t.unstaked.iter())
                            .filter(|w| due(w) == Some(d) && !staked_by(&t, w, d))
                            .collect();
                        same.sort();
                        same.dedup();
                        let i = same.iter().position(|w| *w == replaced).unwrap_or(0) as u32;
                        *height == d + crate::draw_blocks() + i
                    }
                    _ => false,
                }
            };
            let ok = if from.is_empty() && !is_review {
                unstaked || forfeited_at(&t, replaced).is_some_and(|hf| *height == hf + crate::draw_blocks())
            } else {
                !vcommits.contains_key(replaced)
            };
            if ok
                && rpc.height() >= *height + crate::draw_depth()
                && draw(block_hash, case, k, &left, 1) == vec![seat.clone()]
                && rpc.block_hash(*height).as_deref() == Some(block_hash.as_str())
            {
                vcommits.remove(replaced);
                if unstaked {
                    t.unstaked.push(replaced.clone());
                } else {
                    t.forfeited.push(replaced.clone());
                }
                t.seats[pos] = seat.clone();
                if let Some(fee) = agreed_fee(mine, e, replaced, k).filter(|_| !from.is_empty()) {
                    t.paid_in.insert(seat.clone(), (replaced.clone(), fee));
                }
                let told = if is_review { *height } else { (*height).max(e.height) };
                t.seat_height.insert(seat.clone(), told);
            }
        }
    }
    // a review stage's one clock, once its roster is final (replacements above applied): the later of
    // the last seating and, on a paid stage, the last seat's earliest confirmed payment. A commitment
    // counts only when anchored at or after that start and strictly before start + commit_blocks,
    // live and in the replay (D-5); until the start exists none counts and the stage is pending.
    if is_review {
        let roster: Vec<u32> = t.seats.iter().filter_map(|w| t.seat_height.get(w).copied()).collect();
        let paid: Option<Vec<u32>> = if payer.is_some() {
            t.seats.iter().map(|w| paid_at(w, &t.seats)).collect()
        } else {
            Some(vec![])
        };
        // the roster is final only once a relayer of the case has declared it so (ReviewSeats naming
        // exactly the seats replay holds, after every replacement): until then a later replacement
        // could still move the start, so none exists (random reviews have no payment to mark it)
        let mut want = t.seats.clone();
        want.sort();
        let declared = mine
            .iter()
            .filter(|e| relayers.contains(&e.sender))
            .filter_map(|e| match &e.msg {
                Msg::ReviewSeats { tier, seats, .. } if *tier == k => {
                    let mut got = seats.clone();
                    got.sort();
                    (got == want).then_some(e.height)
                }
                _ => None,
            })
            .min();
        t.stage_start = (roster.len() == t.seats.len() && !roster.is_empty())
            .then(|| declared.and_then(|d| paid.map(|mut p| {
                p.push(d);
                review_stage_start(&roster, &p)
            })))
            .flatten();
        let start = t.stage_start;
        // each seat's first commitment inside the window counts (an early one does not mask it)
        if let Some(st) = start {
            for (w, list) in &all_commits {
                if let Some((h, c)) = list.iter().filter(|(h, _)| commit_in_window(st, commit_blocks, *h)).min_by_key(|x| x.0) {
                    if !vcommits.iter().any(|(o, oc)| oc == c && o != w) {
                        vcommits.insert(w.clone(), c.clone());
                        commit_h.insert(w.clone(), *h);
                    }
                }
            }
        }
        vcommits.retain(|w, _| match (start, commit_h.get(w)) {
            (Some(st), Some(ch)) => commit_in_window(st, commit_blocks, *ch),
            _ => false,
        });
    }
    // lapse (§10.5): only an arbitration tier, judged by the chain alone
    if !is_review {
        let tip = rpc.height();
        let h_esc = anchor.or_else(|| {
            mine.iter().find_map(|x| match &x.msg {
                Msg::Escalate { tier: et, .. } if *et == k && x.sender == escalator => Some(x.height),
                _ => None,
            })
        });
        if t.seats.is_empty() {
            // never seated: no draw anchored by the draw block plus the stake deadline
            if let Some(he) = h_esc {
                let l = crate::draw_by(he + crate::draw_blocks(), commit_blocks);
                if tip > l {
                    t.lapsed_at = Some(l);
                    t.lapse_carries = false;
                }
            }
        } else {
            // a seat with no stake by its deadline and no offer left for its replacement
            let left = t
                .listed
                .iter()
                .filter(|o| !t.seats.contains(o) && !t.forfeited.contains(o) && !t.unstaked.contains(o))
                .count();
            let mut due: Vec<(u32, &String)> = t
                .seats
                .iter()
                .filter_map(|w| t.seat_height.get(w).map(|h| (h + commit_blocks, w)))
                .filter(|(d, w)| !staked_by(&t, w, *d))
                .collect();
            due.sort();
            // the i-th seat due at the same deadline is replaced from the block draw_blocks() + i
            // after it, as long as offers last: the first with none left is where the tier lapses
            let mut used = 0usize;
            for (i, (d, _)) in due.iter().enumerate() {
                let same_before = due[..i].iter().filter(|x| x.0 == *d).count() as u32;
                let l = d + crate::draw_blocks() + same_before;
                if used >= left {
                    if tip >= l + crate::draw_depth() {
                        t.lapsed_at = Some(l);
                        t.lapse_carries = true;
                        t.nonstakers.extend(due.iter().filter(|x| x.0 <= *d).map(|x| x.1.clone()));
                    }
                    break;
                }
                used += 1;
            }
        }
    }
    let replaced_unstaked = t.unstaked.clone();
    t.nonstakers.extend(replaced_unstaked);
    t.nonstakers.sort();
    t.nonstakers.dedup();
    // a flagged review stage is paid by the flagger, the case fee to each seat (§10.3)
    let fee = if payer.is_some() {
        base_fee
    } else {
        seat_fee(base_fee, k)
    };
    let payer = payer.unwrap_or(escalator);
    // each seat paid its fee by the escalator, in one transaction or several
    let fee_txs: Vec<&String> = mine
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::FeePaid { tier, txid, .. } if *tier == k && e.sender == payer => Some(txid),
            _ => None,
        })
        .collect();
    // a seat with no offer on record (a review replacement from outside the registry) is unpaid,
    // never a panic (review); seats sharing a payout script are owed a fee each (Astra's review)
    let uniq_fee_txs: std::collections::BTreeSet<&String> = fee_txs.iter().copied().collect();
    t.fee_paid = !t.seats.is_empty()
        && (fee == 0
            || t.seats.iter().all(|x| {
                t.offers.get(x).is_some_and(|o| {
                    let sharing = t.seats.iter().filter(|y| t.offers.get(*y).is_some_and(|b| b.payout == o.payout)).count() as u64;
                    uniq_fee_txs.iter().map(|txid| rpc.paid_to(txid, &o.payout)).sum::<u64>() >= fee.saturating_mul(sharing)
                })
            }));
    // a panel staked and never paid (its carrier withholding the fees) lapses too, once a further
    // stake window has passed after the last seat's stake deadline: it must not hold the case open
    if !is_review && t.lapsed_at.is_none() && !t.seats.is_empty() && !t.fee_paid {
        if let Some(last) = t.seats.iter().filter_map(|w| t.seat_height.get(w)).max() {
            let l = last + 2 * commit_blocks;
            if rpc.height() > l {
                t.lapsed_at = Some(l);
                t.lapse_carries = false;
            }
        }
    }
    // a review stage's reveal window, on its own clock: it opens when the commit window closes, or
    // earlier once every seat has a valid commitment, and closes reveal_blocks after the commit
    // window; a reveal anchored outside it does not count, live or in the replay (Astra's review)
    let reveal_window: Option<(u32, u32)> = if is_review {
        t.stage_start.map(|st| review_reveal_window(st, commit_blocks, reveal_blocks, &t.seats, &commit_h, &vcommits))
    } else {
        None
    };
    for e in mine {
        if let Msg::VerdictReveal {
            tier,
            verdict,
            salt,
            ..
        } = &e.msg
        {
            let ok = *tier == k
                && (!is_review || reveal_window.is_some_and(|(open, close)| e.height >= open && e.height < close))
                && t.seats.contains(&e.sender)
                && !t.reveals.iter().any(|x| x.0 == e.sender)
                && vcommits.get(&e.sender).map(|c| {
                    *c == hex::encode(verdict.commitment(&wire::h32(salt).unwrap_or_default(), &e.sender))
                }) == Some(true);
            if ok {
                t.reveals.push((e.sender.clone(), verdict.clone()));
            }
        }
    }
    // The tier's commitment (§10.4). Anyone may post one: a transaction recording the roster and the
    // reveals it counts. Whoever posts first could leave out a reveal it dislikes, so the first does
    // not win by being first: of the commitments confirmed within the escalation window that the
    // first one opens, the one that counts the most valid reveals stands (the earliest of equals).
    // A seat left out posts one that includes it. The window, and every deadline that runs from the
    // commitment, still runs from the first.
    let mut cands: Vec<(u32, String, Vec<(String, Ballot)>)> = vec![];
    for e in mine {
        if let Msg::TierCommitted { tier, txid, revealed, committed, .. } = &e.msg {
            if *tier != k || !t.fee_paid || cands.iter().any(|c| c.1 == *txid) {
                continue;
            }
            // the reveals the commitment counts: those it lists (each a valid reveal of a seat), or,
            // for a commitment that lists none, every reveal in the log
            let counted: Vec<(String, Ballot)> = if revealed.is_empty() {
                t.reveals.clone()
            } else {
                t.reveals.iter().filter(|x| revealed.contains(&x.0)).cloned().collect()
            };
            if !revealed.is_empty() && counted.len() != revealed.len() {
                continue;
            }
            if rpc.has_op_return(txid, &crate::ledger::tier_record(case, k, &tier_commitment_with(case, k, &t.seats, &counted, committed))) {
                t.verified.push(txid.clone());
                // one not yet in a block counts as later than any that is
                cands.push((rpc.tx_height(txid).unwrap_or(u32::MAX), txid.clone(), counted));
            }
        }
    }
    cands.sort_by(|x, y| (x.0, &x.1).cmp(&(y.0, &y.1)));
    if let Some((first_h, first_txid, _)) = cands.first().cloned() {
        let best = cands
            .iter()
            .filter(|c| c.0 <= first_h.saturating_add(contest))
            .max_by(|x, y| x.2.len().cmp(&y.2.len()).then((y.0, &y.1).cmp(&(x.0, &x.1))))
            .cloned();
        if let Some((_, _, counted)) = best {
            t.committed = true;
            t.commit_txid = Some(first_txid);
            // a reveal the standing commitment does not count is charged as a missed reveal
            t.reveals = counted;
        }
    }
    t.committers = t
        .seats
        .iter()
        .chain(t.forfeited.iter())
        .filter(|x| vcommits.contains_key(*x))
        .cloned()
        .collect();
    if registry.is_some() {
        // a review seat owes a finding once it accepted, or took the seat by replacement
        t.accepted = t
            .seats
            .iter()
            .filter(|w| {
                mine.iter().any(|x| {
                    (&x.sender == *w
                        && matches!(&x.msg, Msg::ReviewAnswer { tier, accept: true, seat, .. }
                            if *tier == k && seat.is_empty()))
                        || (x.sender == escalator
                            && matches!(&x.msg, Msg::Reseated { tier, seat, from, .. }
                                if *tier == k && seat == *w && !from.is_empty()))
                })
            })
            .cloned()
            .collect();
    }
    for e in mine {
        if let Msg::Forfeits {
            tier,
            stake,
            value,
            sigs,
            ..
        } = &e.msg
        {
            let s = &e.sender;
            if *tier == k && (t.seats.contains(s) || t.forfeited.contains(s)) {
                t.raw_forfeits
                    .push((s.clone(), stake.clone(), *value, sigs.clone()));
            }
        }
    }
    t
}

/// Per arbitrator, the cases in which it voted for a verdict a confirmed staged review overturned.
pub fn overturned_votes(logs: &[TierLog]) -> HashMap<String, Vec<String>> {
    let mut out: HashMap<String, Vec<String>> = HashMap::new();
    for o in logs.iter().filter(|l| l.overturn.is_some()) {
        // the verdict the case stood on before the review: its last two-thirds tier
        let tiers: Vec<&TierLog> = logs
            .iter()
            .filter(|l| l.case == o.case && !l.review && l.height <= o.height)
            .collect();
        let Some(old) = tiers.iter().rev().find_map(|l| {
            let v: Vec<Ballot> = l.reveals.iter().map(|x| x.1.clone()).collect();
            supermajority(l.seats.len(), &v)
        }) else {
            continue;
        };
        let ok = verdict_key(&old);
        for l in &tiers {
            for (w, v) in &l.reveals {
                if verdict_key(v) == ok {
                    let e = out.entry(w.clone()).or_default();
                    if !e.contains(&o.case) {
                        e.push(o.case.clone());
                    }
                }
            }
        }
    }
    out
}

/// Inactivity (§10.3): an arbitrator that left more than 80% of its last 30 review assignments
/// unanswered (at least 5) is suspended: no seats, no review draws.
pub const INACTIVE_WINDOW: usize = 30;
pub const INACTIVE_MIN: usize = 5;

/// Per arbitrator, its review assignments before `height`, in order: true if it answered (accepted or
/// posted a replacement fee), false if it let the window pass.
pub fn assignments(hist: &[Envelope], height: u32) -> HashMap<String, Vec<bool>> {
    let mut drawn: Vec<(u32, String, u32, String)> = vec![];
    for e in hist.iter().filter(|e| e.height < height) {
        let Some(c) = e.msg.case_id() else { continue };
        match &e.msg {
            Msg::Seated { tier, seats, .. } if is_review(*tier) => {
                for w in seats {
                    drawn.push((e.height, c.to_string(), *tier, w.clone()));
                }
            }
            Msg::Reseated {
                tier, seat, from, ..
            } if is_review(*tier) && from.is_empty() => {
                drawn.push((e.height, c.to_string(), *tier, seat.clone()));
            }
            _ => {}
        }
    }
    drawn.sort();
    // one assignment per seat of a stage, at its first seating
    let mut once = std::collections::HashSet::new();
    drawn.retain(|(_, c, k, w)| once.insert((c.clone(), *k, w.clone())));
    let mut out: HashMap<String, Vec<bool>> = HashMap::new();
    for (hd, c, k, w) in drawn {
        // as of `height` only (Astra's review): an answer anchored by the deadline and before the
        // snapshot counts; a later answer never rewrites an earlier snapshot; an assignment whose
        // deadline has not passed yet is not counted either way
        let answered = hist.iter().any(|e| {
            e.sender == w
                && e.height < height
                && e.height <= hd + REVIEW_ANSWER_BLOCKS
                && matches!(&e.msg, Msg::ReviewAnswer { case_id, tier, seat, .. }
                    if *case_id == c && *tier == k && seat.is_empty())
        });
        if !answered && hd + REVIEW_ANSWER_BLOCKS >= height {
            continue;
        }
        out.entry(w).or_default().push(answered);
    }
    out
}

/// Blocks a drawn reviewer has to answer its assignment (accept or post a replacement fee).
pub const REVIEW_ANSWER_BLOCKS: u32 = 18;

/// The arbitrators suspended for inactivity as of `height`.
pub fn inactive(hist: &[Envelope], height: u32) -> std::collections::HashSet<String> {
    assignments(hist, height)
        .into_iter()
        .filter(|(_, v)| {
            let last = &v[v.len().saturating_sub(INACTIVE_WINDOW)..];
            let silent = last.iter().filter(|x| !**x).count();
            last.len() >= INACTIVE_MIN && silent * 5 > last.len() * 4
        })
        .map(|(w, _)| w)
        .collect()
}

/// Missed stakes (§10.3, Specification issue #38), counted apart from the inactivity ratio over each
/// arbitrator's last `STRIKE_SEATINGS` seatings or `STRIKE_BLOCKS` blocks, whichever is shorter.
pub const STRIKE_SEATINGS: usize = 20;
pub const STRIKE_BLOCKS: u32 = 4320;
/// A second miss in the window bars new offers for this many blocks.
pub const STRIKE_COOLDOWN: u32 = 144;

/// Every arbitration seating the chain shows for the given cases, by arbitrator: its stake deadline,
/// and whether the seat missed it. Read from each case's replay (a miss is a fact only once the
/// deadline has passed with no stake); a seat still within its deadline is not counted yet.
pub fn stake_events<'a>(
    hist: &[Envelope],
    rpc: &Rpc,
    alerts: impl IntoIterator<Item = &'a Alerted>,
) -> HashMap<String, Vec<(u32, bool)>> {
    let mut out: HashMap<String, Vec<(u32, bool)>> = HashMap::new();
    for a in alerts {
        let Some(r) = pinned_roster(hist, a, rpc) else { continue };
        let Some(rp) = Replay::build_core(hist, a, &r, rpc) else { continue };
        for (k, t) in &rp.tiers {
            if is_review(*k) {
                continue;
            }
            for (w, h) in &t.seat_height {
                let d = h + a.template.commit_blocks;
                if t.nonstakers.contains(w) {
                    out.entry(w.clone()).or_default().push((d, true));
                } else if t.forfeits.contains_key(w) {
                    out.entry(w.clone()).or_default().push((d, false));
                }
            }
        }
    }
    out
}

/// The arbitrators barred from new offers at `at` for missed stakes (§10.3): suspended at four misses
/// in the window, or three that are more than a quarter of its seatings; cooled for
/// `STRIKE_COOLDOWN` blocks after a second. A first miss costs nothing beyond its own case.
pub fn stake_barred(events: &HashMap<String, Vec<(u32, bool)>>, at: u32) -> std::collections::HashSet<String> {
    let mut out = std::collections::HashSet::new();
    for (w, ev) in events {
        let mut v: Vec<(u32, bool)> = ev.iter().copied().filter(|(d, _)| *d <= at && d + STRIKE_BLOCKS > at).collect();
        v.sort();
        let v = &v[v.len().saturating_sub(STRIKE_SEATINGS)..];
        let misses: Vec<u32> = v.iter().filter(|x| x.1).map(|x| x.0).collect();
        let m = misses.len();
        let suspended = m >= 4 || (m >= 3 && 4 * m > v.len());
        let cooled = m >= 2 && misses.last().is_some_and(|l| at < l + STRIKE_COOLDOWN);
        if suspended || cooled {
            out.insert(w.clone());
        }
    }
    out
}


/// The seizure outputs the penalties made. Not always a forfeiture's first output: that of a responder who
/// never came pays the caller's share before it.
fn seized(pens: &[Penalty], spk: &ScriptBuf) -> Vec<(OutPoint, u64)> {
    let vout = |p: &Penalty| p.tx.output.iter().position(|o| o.script_pubkey == *spk).unwrap_or(0) as u32;
    pens.iter().map(|p| (OutPoint { txid: p.tx.compute_txid(), vout: vout(p) }, p.amount)).collect()
}

/// `sats` in equal parts, the odd satoshis one each in the order given (anchored key order).
fn split_even(sats: u64, to: &[(String, ScriptBuf)]) -> Vec<(u64, ScriptBuf)> {
    let n = to.len().max(1) as u64;
    to.iter().enumerate().map(|(i, x)| (sats / n + u64::from((i as u64) < sats % n), x.1.clone())).collect()
}

/// Spends outputs of the seizure script to `outs`, as the pool and half the case's archivists sign it.
/// One class of §12's claims paid from `left`: whole if it reaches, otherwise each in proportion to what
/// it is owed, the odd satoshis in the order of the payees' scripts, so no order of the claims matters.
fn prorated(left: &mut u64, mut claims: Vec<(u64, ScriptBuf)>) -> Vec<(u64, ScriptBuf)> {
    claims.retain(|c| c.0 > 0);
    claims.sort_by(|x, y| (&x.1, x.0).cmp(&(&y.1, y.0)));
    let total: u128 = claims.iter().map(|c| c.0 as u128).sum();
    let have = *left;
    if total <= have as u128 {
        *left -= total as u64;
        return claims;
    }
    for c in &mut claims {
        c.0 = (c.0 as u128 * have as u128 / total) as u64;
    }
    let mut odd = have - claims.iter().map(|c| c.0).sum::<u64>();
    for c in &mut claims {
        if odd == 0 {
            break;
        }
        c.0 += 1;
        odd -= 1;
    }
    *left = 0;
    claims.retain(|c| c.0 > 0);
    claims
}

/// Where an arbitrator that named no payout is paid: its own key.
fn key_payout(who: &str) -> Option<ScriptBuf> {
    Some(ScriptBuf::new_p2tr(&Secp256k1::verification_only(), wire::xonly(who)?, None))
}

fn dist_tx_from(
    ins: &[(OutPoint, u64)],
    outs: Vec<(u64, ScriptBuf)>,
    spk: &ScriptBuf,
) -> (Transaction, Vec<TxOut>) {
    // one output per recipient
    let mut merged: Vec<(u64, ScriptBuf)> = vec![];
    for (v, s) in outs {
        match merged.iter_mut().find(|m| m.1 == s) {
            Some(m) => m.0 += v,
            None => merged.push((v, s)),
        }
    }
    // the whole input goes out: the anchor's zero-value output allows no fee at all, and no
    // output may be too small to relay. Shares below the dust limit, and what integer division
    // leaves over, go to the largest share (review finding: either made the distribution
    // unrelayable, and the seizure stranded)
    // (if every share is that small, the first recipient takes all: it must not go to the miners)
    let total: u64 = ins.iter().map(|p| p.1).sum();
    if merged.iter().all(|m| m.0 < bitaid_core::payouts::DUST) {
        merged.truncate(1);
        merged.iter_mut().for_each(|m| m.0 = total);
    }
    let mut spare = total.saturating_sub(merged.iter().map(|m| m.0).sum::<u64>());
    merged.retain(|m| {
        if m.0 < bitaid_core::payouts::DUST {
            spare += m.0;
            false
        } else {
            true
        }
    });
    if let Some(big) = merged.iter_mut().max_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1))) {
        big.0 += spare;
    }
    let mut output: Vec<TxOut> = merged
        .iter()
        .filter(|(v, _)| *v > 0)
        .map(|(v, s)| txbuild::txout(*v, s.clone()))
        .collect();
    output.push(txbuild::txout(0, bitaid_core::scripts::p2a()));
    let input = ins
        .iter()
        .map(|p| TxIn {
            previous_output: p.0,
            sequence: Sequence(0xffff_fffd),
            ..Default::default()
        })
        .collect();
    let tx = Transaction {
        version: txbuild::VERSION,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input,
        output,
    };
    let prev = ins
        .iter()
        .map(|p| txbuild::txout(p.1, spk.clone()))
        .collect();
    (tx, prev)
}

/// The penalties that can still be taken. A bond that a block spent by anything but its own forfeiture has
/// nothing left to give, and must not keep the others from being taken or the case from being closed. Err if
/// the backend could not be asked.
pub fn takeable(rp: &Replay, rpc: &Rpc) -> Result<Vec<Penalty>, String> {
    // (no forfeiture can be in a block before the first arbitrator had its seat)
    let since = rp.tiers.values().flat_map(|t| t.seat_height.values()).min().copied();
    keep_live(rp.penalties(), |op, tx| rpc.spent_otherwise(op, tx, since))
}

pub(crate) fn keep_live(
    pens: Vec<Penalty>,
    gone: impl Fn(&OutPoint, &bitcoin::Txid) -> Result<bool, String>,
) -> Result<Vec<Penalty>, String> {
    let mut out = vec![];
    for p in pens {
        let from = p.tx.input.first().map_or(p.bond.op, |i| i.previous_output);
        if !gone(&from, &p.tx.compute_txid())? {
            out.push(p);
        }
    }
    Ok(out)
}

/// Whether an entry bond can no longer pay a review: a block spent it by something other than its
/// seizure `tx`, or spent its holding output by something other than this review's move `mv`. An
/// unconfirmed spend decides nothing. Err if the backend could not be asked: the seizure stays due.
fn entry_gone(bond: &OutPoint, tx: &Transaction, mv: &Transaction, rpc: &Rpc) -> Result<bool, String> {
    if rpc.spent_otherwise(bond, &tx.compute_txid(), None)? {
        return Ok(true);
    }
    // (the holding output exists only once the seizure is in a block)
    match mv.input.first().map(|i| i.previous_output) {
        Some(holding) if rpc.confirmed_spent(bond)? => rpc.spent_otherwise(&holding, &mv.compute_txid(), None),
        _ => Ok(false),
    }
}

#[cfg(test)]
mod storage_tests {
    use super::*;
    #[test]
    fn random_reviews_start_at_half_their_reference_rate() {
        let r = |sats: u64| (review_rate_bp(crate::sats(sats), false), review_rate_bp(crate::sats(sats), true));
        assert_eq!(r(1_000_000), (250, 4_000));
        assert_eq!(r(10_000_000), (500, 4_000));
        assert_eq!(r(100_000_000), (1_000, 4_000));
        assert_eq!(r(200_000_000), (4_000, 4_000));
    }

    #[test]
    fn storage_is_paid_by_size_years_and_quote_up_to_a_ceiling() {
        assert_eq!(storage_cost(1_000, 1 << 30), 20_000, "a GiB for twenty years at 1,000 a year");
        assert_eq!(storage_cost(1_000, 1 << 29), 10_000);
        assert_eq!(storage_cost(0, 1 << 40), 0);
        assert_eq!(storage_cost(u64::MAX, u64::MAX), RETENTION_MAX_SATS, "no quote empties a seizure");
    }
}

#[cfg(test)]
mod prorated_tests {
    use super::*;
    #[test]
    fn a_short_balance_is_shared_in_proportion_whatever_the_order() {
        let (a, b) = (ScriptBuf::from_bytes(vec![1]), ScriptBuf::from_bytes(vec![2]));
        for claims in [vec![(80_000, a.clone()), (40_000, b.clone())], vec![(40_000, b.clone()), (80_000, a.clone())]] {
            let mut left = 60_000;
            assert_eq!(prorated(&mut left, claims), vec![(40_000, a.clone()), (20_000, b.clone())]);
            assert_eq!(left, 0);
        }
        let mut left = 11;
        let v = prorated(&mut left, vec![(10, b.clone()), (10, a.clone())]);
        assert_eq!((v, left), (vec![(6, a.clone()), (5, b.clone())], 0));
        let mut left = 50;
        assert_eq!((prorated(&mut left, vec![(20, a.clone()), (10, b)]).len(), left), (2, 20));
        assert!(prorated(&mut 0, vec![(20, a)]).is_empty());
    }
}

#[cfg(test)]
mod strike_tests {
    use super::*;

    fn ev(v: &[(u32, bool)]) -> HashMap<String, Vec<(u32, bool)>> {
        HashMap::from([("w".to_string(), v.to_vec())])
    }

    #[test]
    fn strikes() {
        // a first miss: nothing
        assert!(stake_barred(&ev(&[(100, true), (200, false)]), 300).is_empty());
        // a second: cooled for 144 blocks after it, then free again
        let e = ev(&[(100, true), (200, true)]);
        assert!(stake_barred(&e, 300).contains("w"));
        assert!(stake_barred(&e, 344).is_empty());
        // three of ten seatings: suspended; three of twenty: only the cooldown
        let mut t: Vec<(u32, bool)> = (0..7).map(|i| (10 + i, false)).collect();
        t.extend([(50, true), (60, true), (70, true)]);
        assert!(stake_barred(&ev(&t), 1000).contains("w"));
        let mut t: Vec<(u32, bool)> = (0..17).map(|i| (10 + i, false)).collect();
        t.extend([(50, true), (60, true), (70, true)]);
        assert!(stake_barred(&ev(&t), 1000).is_empty());
        // four in the window: suspended; out of the window (4,320 blocks later): free
        let mut t: Vec<(u32, bool)> = (0..16).map(|i| (10 + i, false)).collect();
        t.extend([(50, true), (60, true), (70, true), (80, true)]);
        assert!(stake_barred(&ev(&t), 1000).contains("w"));
        assert!(stake_barred(&ev(&t), 80 + STRIKE_BLOCKS).is_empty());
    }
}

/// The case id under which arbitrators register their bonds (the prototype's stand-in for the pool's
/// registry of bonds on chain).
pub fn registry_case() -> String {
    hex::encode(tagged("Bitaid/arbitrator-registry", b""))
}

/// The arbitrators registered by `height`: their first seat offer stated at or before it.
/// The one eligibility rule for verdict-review seats (Astra's review), at block `h`: registered at
/// least two blocks before it, not suspended for inactivity, with a live entry bond the chain
/// registers, and not in `excluded` (the case's caller, responders, panels and forfeits, earlier
/// reviewers and the flagger). Used for the schedule's count, the pool left for a round and the check
/// that a drawn roster listed everyone eligible.
pub fn review_eligible_at(
    hist: &[Envelope],
    rpc: &Rpc,
    oracle: &XOnlyPublicKey,
    h: u32,
    excluded: &std::collections::HashSet<String>,
) -> HashMap<String, Bond> {
    let off = inactive(hist, h);
    registry_at(hist, h.saturating_sub(2))
        .into_iter()
        .filter(|(w, b)| !excluded.contains(w) && !off.contains(w) && chain_registered(rpc, oracle, b, h))
        .collect()
}

/// Who a silent review seat's replacement is drawn from, at block `h`: whoever is left of the
/// panel's original list and, once that has run out, the arbitrators eligible at `h`, so ones who
/// registered or came back since the draw let the panel go on. Replay and the relayer both use it.
pub fn review_replacements(
    listed: &[String],
    gone: impl Fn(&String) -> bool,
    hist: &[Envelope],
    rpc: &Rpc,
    oracle: &XOnlyPublicKey,
    h: u32,
    excluded: &[String],
) -> Vec<String> {
    let left: Vec<String> = listed.iter().filter(|o| !gone(o)).cloned().collect();
    if !left.is_empty() {
        return left;
    }
    let ex = excluded.iter().cloned().collect();
    let mut late: Vec<String> = review_eligible_at(hist, rpc, oracle, h, &ex).into_keys().filter(|o| !gone(o)).collect();
    late.sort();
    late
}

/// Whether everyone who offered to take a leaving reviewer's seat may: on the panel's original list,
/// or eligible at the replacement's draw block `h`. Never a party, a panel member or an earlier
/// reviewer of the case.
pub fn review_may_replace(
    from: &[String],
    listed: &[String],
    hist: &[Envelope],
    rpc: &Rpc,
    oracle: &XOnlyPublicKey,
    h: u32,
    excluded: &[String],
) -> bool {
    if from.iter().all(|w| listed.contains(w)) {
        return true;
    }
    let ex = excluded.iter().cloned().collect();
    let now = review_eligible_at(hist, rpc, oracle, h, &ex);
    from.iter().all(|w| listed.contains(w) || now.contains_key(w))
}

/// Every block after `after` (and buried at `buried`) at which review eligibility can grow: an offer
/// anchored at h counts from h + 2, a chain registration from its block (and + 2 for the two-block
/// cutoff), and suspensions lapse at block boundaries the record names (Astra's review: every
/// transition, not only chain registrations).
pub fn eligibility_checkpoints(hist: &[Envelope], rpc: &Rpc, after: u32, buried: u32) -> Vec<u32> {
    let mut c: Vec<u32> = hist
        .iter()
        .filter(|e| matches!(e.msg, Msg::SeatOffer { .. }))
        .map(|e| e.height + 2)
        .collect();
    rpc.ledger(|l| {
        for x in &l.registrations {
            c.push(x.at.height);
            c.push(x.at.height + 2);
        }
    });
    // reinstatement: an answer, or an assignment's deadline passing, can lift a suspension at the
    // next block
    for e in hist {
        match &e.msg {
            Msg::ReviewAnswer { .. } => c.push(e.height + 1),
            Msg::Seated { tier, .. } | Msg::Reseated { tier, .. } if is_review(*tier) => c.push(e.height + REVIEW_ANSWER_BLOCKS + 1),
            _ => {}
        }
    }
    c.retain(|h| *h > after && *h <= buried);
    c.sort();
    c.dedup();
    c
}

/// The first buried block after `after` from which a draw `delay` blocks later finds at least `need`
/// eligible arbitrators (the recovery checkpoint of a review stage whose fixed draw came up short).
#[allow(clippy::too_many_arguments)]
pub fn eligibility_recovery(
    hist: &[Envelope],
    rpc: &Rpc,
    oracle: &XOnlyPublicKey,
    after: u32,
    delay: u32,
    need: usize,
    excluded: &std::collections::HashSet<String>,
) -> Option<u32> {
    let buried = rpc.height().saturating_sub(crate::draw_depth());
    eligibility_checkpoints(hist, rpc, after, buried.saturating_sub(delay))
        .into_iter()
        .find(|h| review_eligible_at(hist, rpc, oracle, h + delay, excluded).len() >= need)
}

pub fn registry_at(hist: &[Envelope], height: u32) -> HashMap<String, Bond> {
    let mut m: HashMap<String, Bond> = HashMap::new();
    for e in hist {
        if let Msg::SeatOffer { .. } = &e.msg {
            if e.height <= height {
                if let Some(b) = Bond::from_offer(&e.msg) {
                    m.entry(e.sender.clone()).or_insert(b);
                }
            }
        }
    }
    m
}

/// The entry bond's floor, 0.1 BTC provisional (§2.2, §10.2).
pub const ENTRY_BOND: u64 = 10_000_000;

/// What a leaver owes whoever took its seat: the most it had posted when it was replaced (a fee only
/// rises, and one posted afterwards binds nobody).
pub fn agreed_fee(mine: &[&Envelope], reseated: &Envelope, leaver: &str, k: u32) -> Option<u64> {
    mine.iter()
        .take_while(|x| !std::ptr::eq(**x, reseated))
        .filter(|x| x.sender == leaver)
        .filter_map(|x| match &x.msg {
            Msg::ReviewAnswer { tier, accept: false, fee, .. } if *tier == k => Some(*fee),
            _ => None,
        })
        .max()
}

/// The roster of a case nobody signed for the caller (§3.6): the seats the pool's certificate names, with
/// the keys and destinations of the very accepts it names. No incident goes with it, and the case's
/// archivists are A's committee, since the caller chose none. None until the certificate is on the chain
/// and this node holds each of those accepts.
pub fn unsigned_roster(hist: &[Envelope], a: &Alerted, rpc: &Rpc) -> Option<Rostered> {
    use bitcoin::hashes::Hash;
    let committee = a.stall.as_ref()?.committee.clone();
    let oracle = wire::xonly(&a.oracle_key)?;
    let claim = rpc.ledger(|l| l.unsigned(&a.case_hex, &oracle).map(|u| u.claim.clone()))?;
    if claim.funding != a.funding {
        return None;
    }
    let mut r = Rostered {
        set_version: 0,
        seats: vec![],
        musig_keys: vec![],
        payout_spks: vec![],
        oracle_nonces: [a.caller_point(); 3],
        refund_height: 0,
        incident_txid: bitcoin::Txid::all_zeros(),
        sealed_keys: vec![],
        archivists: committee,
        caller_musig: None,
        pot_slices: None,
        slice_nonces_reward: vec![],
        slice_nonces_bounty: vec![],
        candidates: vec![],
        reissue: 0,
        dropped_faults: vec![],
        witness_lists: vec![],
        answered_omissions: vec![],
        accepts: vec![],
    };
    for (k, accept) in &claim.seats {
        let who = hex::encode(k.serialize());
        let info = crate::stall_live::listed_accept(hist, a, &who, &hex::encode(accept))?;
        r.musig_keys.push(info.musig_key.parse().ok()?);
        r.payout_spks.push(ScriptBuf::from_hex(&info.payout_spk).ok()?);
        r.seats.push(who);
        r.accepts.push(hex::encode(accept));
    }
    Some(r)
}

/// Whether a roster is that of a case nobody signed.
pub fn is_unsigned(r: &Rostered) -> bool {
    use bitcoin::hashes::Hash;
    r.incident_txid == bitcoin::Txid::all_zeros()
}

/// The case's roster as the chain pins it: the caller's roster whose incident transaction confirmed
/// (every version spends the same funding output, so at most one can). Before any confirms, the
/// caller's latest. Every role reads the roster through this, so a roster the caller publishes after
/// the co-signature changes nothing (review N2).
pub fn pinned_roster(hist: &[Envelope], a: &Alerted, rpc: &Rpc) -> Option<Rostered> {
    let mut latest = None;
    for e in hist.iter().rev() {
        if let Msg::Roster { case_id, .. } = &e.msg {
            if *case_id != a.case_hex || e.sender != a.caller {
                continue;
            }
            let Some(r) = Rostered::from_msg(&e.msg) else { continue };
            if rpc.tx_height(&r.incident_txid.to_string()).is_some() {
                return Some(r);
            }
            latest.get_or_insert(r);
        }
    }
    // no incident: once the pool has certified that nobody signed, no roster of the caller's counts
    unsigned_roster(hist, a, rpc).or(latest)
}

/// One tier-1 panel fee: what an attendee whose ballot a panel rules against pays (§9, loser pays).
pub fn loser_fee(a: &Alerted) -> u64 {
    panel_size(1) as u64 * seat_fee(a.template.arb_fee, 1)
}

/// An attendee's loser-pays forfeiture: its bond pays `fee` into the case's seizure output, the rest
/// re-bonded (the same forfeiture leaf as an arbitrator's penalties).
pub fn loser_pays_tx(bond: &Bond, oracle: &XOnlyPublicKey, fee: u64, seizure: &ScriptBuf) -> (Transaction, [u8; 32]) {
    bond.penalty_tx(oracle, fee, seizure)
}

/// What a responder's bond forfeits for a fault (§11.8): a lapse a quarter; misconduct, gross
/// negligence (C2.1 Q6), or bannable takes the whole bond.
pub fn fault_amount(value: u64, s: wire::Severity) -> u64 {
    match s {
        wire::Severity::Lapse => value / 4,
        wire::Severity::Misconduct
        | wire::Severity::GrossNegligence
        | wire::Severity::Bannable => value,
    }
}

/// Which of an attendee's pre-signed forfeitures a fault takes: [fee, lapse, whole].
pub fn fault_sig_index(s: wire::Severity) -> usize {
    match s {
        wire::Severity::Lapse => 1,
        _ => 2,
    }
}

/// The forfeiture of a responder's bond for a fault, into the case's seizure output.
pub fn fault_tx(bond: &Bond, oracle: &XOnlyPublicKey, s: wire::Severity, seizure: &ScriptBuf) -> (Transaction, [u8; 32]) {
    bond.penalty_tx(oracle, fault_amount(bond.value, s), seizure)
}

/// Silent no-show forfeiture (§5.2, §11.5, §12): forfeits the whole exposure bond on a settled
/// silent no-show (no timely `Release`, Q1 not attested, no arbitration excuse).
///
/// Anti-baiting split (§12): direct restitution to `caller_spk` is capped at `caller_restitution_cap`
/// (provisionally the case's loser-pays fee) so a fake caller can never profit by jamming responders;
/// the remainder goes to `seizure`.
pub fn no_show_forfeit_tx(
    bond: &Bond,
    oracle: &XOnlyPublicKey,
    caller_restitution_cap: u64,
    caller_spk: &ScriptBuf,
    seizure: &ScriptBuf,
) -> (Transaction, [u8; 32]) {
    let t = bond.tree(oracle);
    let dust = bitaid_core::payouts::DUST;
    let cap = caller_restitution_cap.min(bond.value);
    let outs = if cap >= dust && bond.value.saturating_sub(cap) >= dust {
        vec![
            (cap, caller_spk.clone()),
            (bond.value - cap, seizure.clone()),
        ]
    } else {
        // Too small to split cleanly above dust: whole bond goes to seizure (never uncapped to caller).
        vec![(bond.value, seizure.clone())]
    };
    let tx = txbuild::payout(bond.op, &outs);
    let d = txbuild::scriptspend_digest(
        &tx,
        0,
        &[txbuild::txout(bond.value, t.script_pubkey())],
        &t.scripts[bond_leaf::FORFEIT],
    );
    (tx, d)
}

/// The digests an attendee pre-signs at acceptance, in order: the loser-pays fee, a lapse, the whole.
pub fn attendee_forfeit_digests(bond: &Bond, oracle: &XOnlyPublicKey, fee: u64, seizure: &ScriptBuf) -> Vec<[u8; 32]> {
    vec![
        loser_pays_tx(bond, oracle, fee, seizure).1,
        fault_tx(bond, oracle, wire::Severity::Lapse, seizure).1,
        fault_tx(bond, oracle, wire::Severity::Misconduct, seizure).1,
    ]
}

/// Extended attendee pre-signed forfeiture digests including the 4th digest: full exposure-bond
/// silent no-show forfeiture (§5.2, §11.5, §12) with capped caller restitution + seizure remainder.
pub fn attendee_forfeit_digests_with_noshow(
    bond: &Bond,
    oracle: &XOnlyPublicKey,
    fee: u64,
    caller_spk: &ScriptBuf,
    seizure: &ScriptBuf,
) -> Vec<[u8; 32]> {
    let mut ds = attendee_forfeit_digests(bond, oracle, fee, seizure);
    ds.push(no_show_forfeit_tx(bond, oracle, fee, caller_spk, seizure).1);
    ds
}

/// Derives the caller's per-case refund script for §12 capped no-show restitution.
pub fn caller_restitution_spk(a: &Alerted) -> Option<ScriptBuf> {
    let xpub = bitcoin::bip32::Xpub::from_str(&a.template.refund_xpub).ok()?;
    Some(bitaid_core::payouts::caller_refund_spk(&xpub, &a.case_id))
}

/// Returns the attendee pre-signed forfeiture digests for case `a`:
/// `[loser_pays, lapse, misconduct, no_show]` when `a.template.refund_xpub` is valid,
/// or the legacy 3 digests if `refund_xpub` cannot be parsed.
pub fn attendee_forfeit_digests_for_case(
    a: &Alerted,
    bond: &Bond,
    oracle: &XOnlyPublicKey,
    fee: u64,
    seizure: &ScriptBuf,
) -> Vec<[u8; 32]> {
    match caller_restitution_spk(a) {
        Some(caller_spk) => attendee_forfeit_digests_with_noshow(bond, oracle, fee, &caller_spk, seizure),
        None => attendee_forfeit_digests(bond, oracle, fee, seizure),
    }
}

/// The bond an attendee accepted the case with, as its Accept states it and the chain shows it.
pub fn accepted_bond(mine: &[&Envelope], who: &str, rpc: &Rpc) -> Option<Bond> {
    mine.iter().find_map(|e| match &e.msg {
        Msg::Accept {
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            ..
        } if e.sender == who => {
            let op = OutPoint::from_str(bond).ok()?;
            let (value, _) = rpc.output(&op)?;
            let pol = wire::bond_policy_from_fields(
                bond_scoped,
                bond_scoped_keys,
                *bond_scoped_threshold,
            )?;
            Some(Bond::with_policy(
                op,
                value,
                pol,
                wire::xonly(bond_cold)?,
                *bond_fallback,
                ScriptBuf::from_hex(payout_spk).ok()?,
            ))
        }
        _ => None,
    })
}

/// Every arbitrator the log knows, by its first seat offer (registration or any case): the pool review
/// panels are drawn from.
pub fn registry(hist: &[Envelope]) -> HashMap<String, Bond> {
    let mut m: HashMap<String, Bond> = HashMap::new();
    for e in hist {
        if let Msg::SeatOffer { .. } = &e.msg {
            if let Some(b) = Bond::from_offer(&e.msg) {
                m.entry(e.sender.clone()).or_insert(b);
            }
        }
    }
    m
}

/// One committed tier of some case, as the ledger of momentum reads it.
#[derive(Clone, Debug)]
pub struct TierLog {
    pub case: String,
    pub tier: u32,
    /// height of the block carrying the tier commitment
    pub height: u32,
    pub seats: Vec<String>,
    pub committers: Vec<String>,
    pub reveals: Vec<(String, Ballot)>,
    /// a review stage: only a seat that accepted and never revealed, or disagreed with a >= 2/3
    /// completed review result on either key, is charged (§10.3, PR #64/#65)
    pub review: bool,
    /// a confirmed review: from this height the case stands on this verdict
    pub overturn: Option<Ballot>,
    /// completed two-key staged review results (fault, pay) for symmetric >= 2/3 momentum
    pub review_questions: Option<(QuestionResult, QuestionResult)>,
}

/// Whether `who` may appeal tier `k-1` into tier `k`, and so carry tier `k`: a party to the case, or an
/// arbitrator of tier `k-1` whose revealed verdict differs from that tier's (a dissenter, §10.4).
pub fn may_appeal(rp: &Replay, k: u32, who: &str) -> bool {
    rp.parties.iter().any(|p| p.0 == who)
        || rp.tiers.get(&(k - 1)).is_some_and(|pt| {
            pt.verdict().is_some_and(|pv| pt.reveals.iter().any(|(x, v)| x == who && verdict_key(v) != verdict_key(&pv)))
        })
}

/// What a node can say of an escalation that may have come after its window closed.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Late {
    /// in time, or this node's log does not show how the tier below ended
    No,
    /// late by this node's log, which may lack a message that keeps the window open longer
    AsRead,
    /// late whatever messages this node lacks
    Sure,
}

/// Whether an escalation to tier `k` anchored at `h` came after the window of the tier below closed, by the
/// rule of the replay itself. No such tier will ever count: a pool member that waited for one never paid the
/// ruling out, and a party or an arbitrator would pay for a hearing, or wait for one, for nothing. But a pool
/// member that calls a good appeal late pays out a ruling the others hold open, so it must know which of
/// the two it has: `Sure`, or only what its own log says, to act on once it has asked the archive.
///
/// From tier 2 on, only the recorded ruling of the tier below is sure: without a seat's messages, a panel
/// still sitting reads as lapsed (`Replay::appeal_closes`). Tier 1 is opened by a posting on the chain,
/// whatever height its message has (`h` is not used): late once the window of the attending vote closed
/// without a party's posting, and sure once the latest block that vote can have closed in is past too.
pub fn late(hist: &[Envelope], rpc: &Rpc, a: &Alerted, k: u32, h: u32) -> Late {
    if is_review(k) || k == 0 {
        return Late::No;
    }
    let Some(r) = pinned_roster(hist, a, rpc) else { return Late::No };
    if k >= 2 {
        let Some(rp) = Replay::build_core(hist, a, &r, rpc) else { return Late::No };
        return match rp.appeal_closes(rpc, a, k) {
            Some(close) if h > close => {
                if rp.tiers.get(&(k - 1)).is_some_and(|t| t.commit_txid.is_some()) {
                    Late::Sure
                } else {
                    Late::AsRead
                }
            }
            _ => Late::No,
        };
    }
    let mine: Vec<&Envelope> = hist.iter().filter(|e| e.msg.case_id() == Some(a.case_hex.as_str())).collect();
    let Some(v) = attending_vote(&mine, a, &r, rpc) else { return Late::No };
    let (Some(close), Some(oracle)) = (v.close, wire::xonly(&a.oracle_key)) else { return Late::No };
    let parties: Vec<&str> = std::iter::once(a.caller.as_str()).chain(r.seats.iter().map(|x| x.as_str())).collect();
    // (the postings are read up to the ledger's own tip, which can be behind the chain's)
    let read = rpc.ledger(|l| l.tip()).unwrap_or(0);
    let posted = tier1_posted(rpc, &oracle, &a.case_hex, &parties).unwrap_or(read);
    if posted <= close.saturating_add(a.template.dispute_blocks) {
        Late::No
    } else if posted <= v.latest.saturating_add(a.template.dispute_blocks) {
        Late::AsRead
    } else {
        Late::Sure
    }
}

/// Whether an escalation is late whatever messages this node lacks (`late`).
pub fn appeal_late(hist: &[Envelope], rpc: &Rpc, a: &Alerted, k: u32, h: u32) -> bool {
    late(hist, rpc, a, k, h) == Late::Sure
}

/// The first escalation to tier `k` in this node's log by someone who may appeal the tier below: its
/// height and its sender. A stranger's is worth nothing, however early.
pub fn first_appeal(hist: &[Envelope], rpc: &Rpc, a: &Alerted, k: u32) -> Option<(u32, String)> {
    let r = pinned_roster(hist, a, rpc)?;
    let mut rp: Option<Option<Replay>> = None;
    hist.iter()
        .filter(|e| matches!(&e.msg, Msg::Escalate { case_id, tier, .. } if *case_id == a.case_hex && *tier == k))
        .filter(|e| {
            e.sender == a.caller
                || r.seats.contains(&e.sender)
                || (k >= 2
                    && rp
                        .get_or_insert_with(|| Replay::build_core(hist, a, &r, rpc))
                        .as_ref()
                        .is_some_and(|rp| may_appeal(rp, k, &e.sender)))
        })
        .map(|e| (e.height, e.sender.clone()))
        .min()
}

/// The same for all the escalations to tier `k` this node holds: the earliest that could count decides.
/// `No` if nobody who may appeal has.
pub fn appeals_late(hist: &[Envelope], rpc: &Rpc, a: &Alerted, k: u32) -> Late {
    first_appeal(hist, rpc, a, k).map_or(Late::No, |(h, _)| late(hist, rpc, a, k, h))
}

/// Whether every escalation to tier `k` this node holds is late whatever messages it lacks.
pub fn appeals_all_late(hist: &[Envelope], rpc: &Rpc, a: &Alerted, k: u32) -> bool {
    appeals_late(hist, rpc, a, k) == Late::Sure
}

/// Every committed tier of every case in the log, ordered by the height of its commitment. Old cases
/// are replayed from the log and the chain, their funding outputs read as created (spent or not).
pub fn ledger(hist: &[Envelope], rpc: &Rpc, oracle_key: &str) -> Vec<TierLog> {
    // per case, the logs read from its messages (replaying every case for every seat grows with the
    // log): kept while the case gets no new message, and only for the block they were read at (the
    // last number, 0 once settled) while a tier waits for its commitment. A commitment confirms without
    // any new message: kept past its block, a tier read just before stayed missing from its
    // voters' record
    type Cache = HashMap<(String, String, usize), (u32, Vec<TierLog>)>;
    static CACHE: std::sync::OnceLock<std::sync::Mutex<Cache>> = std::sync::OnceLock::new();
    let cache = CACHE.get_or_init(Default::default);
    let mut counts: HashMap<&str, usize> = HashMap::new();
    for e in hist {
        if let Some(c) = e.msg.case_id() {
            *counts.entry(c).or_default() += 1;
        }
    }
    // the commitments the messages of each case name
    let mut named: HashMap<&str, Vec<&str>> = HashMap::new();
    for e in hist {
        if let Msg::TierCommitted { case_id, txid, .. } = &e.msg {
            named.entry(case_id).or_default().push(txid);
        }
    }
    let mut tip: Option<u32> = None;
    let mut out = vec![];
    let mut seen = std::collections::HashSet::new();
    for e in hist {
        let Msg::Alert { case_id, .. } = &e.msg else {
            continue;
        };
        if !seen.insert(case_id.clone()) {
            continue;
        }
        let key = (
            case_id.clone(),
            oracle_key.to_string(),
            counts.get(case_id.as_str()).copied().unwrap_or(0),
        );
        let kept = cache.lock().unwrap().get(&key).cloned();
        if let Some((at, v)) = kept {
            if at == 0 || at == *tip.get_or_insert_with(|| rpc.height()) {
                out.extend(v);
                continue;
            }
        }
        let start = out.len();
        let mut complete = true;
        // the block before the chain is read: one that comes meanwhile makes the next call read again
        let at = *tip.get_or_insert_with(|| rpc.height());
        let Ok(a) = Alerted::check(&e.sender, &e.msg, |op| rpc.output(op), oracle_key) else {
            continue;
        };
        let Some(r) = pinned_roster(hist, &a, rpc) else {
            continue;
        };
        let Some(rp) = Replay::build_core(hist, &a, &r, rpc) else {
            continue;
        };
        let last_tier = rp.review_tier(REVIEW_STAGES, 0);
        let mut read: std::collections::HashSet<String> = Default::default();
        for (k, t) in rp.tiers {
            let Some(h) = t.commit_txid.as_ref().and_then(|x| rpc.tx_height(x)) else {
                complete &= t.commit_txid.is_none() && t.lapsed_at.is_some();
                continue;
            };
            read.extend(t.commit_txid.clone());
            out.push(TierLog {
                case: a.case_hex.clone(),
                tier: k,
                height: h,
                seats: t.seats,
                committers: t.committers,
                reveals: t.reveals,
                review: false,
                overturn: None,
                review_questions: None,
            });
        }
        let completed_qs = rp.review_outcome.as_ref().and_then(|o| match &o.state {
            ReviewState::Cleared(_) | ReviewState::Confirmed(_) => {
                o.fault_result.clone().zip(o.pay_result.clone())
            }
            _ => None,
        });
        let mut last = 0;
        let past = rp.past.iter().flat_map(|p| {
            let qs = p.outcome.fault_result.clone().zip(p.outcome.pay_result.clone());
            p.reviews.iter().map(move |x| (x, qs.clone()))
        });
        for ((k, t), qs) in past.chain(rp.reviews.iter().map(|x| (x, completed_qs.clone()))) {
            let Some(h) = t.commit_txid.as_ref().and_then(|x| rpc.tx_height(x)) else {
                complete &= t.commit_txid.is_none();
                continue;
            };
            last = last.max(h);
            read.extend(t.commit_txid.clone());
            out.push(TierLog {
                case: a.case_hex.clone(),
                tier: *k,
                height: h,
                seats: t.seats.clone(),
                committers: t.accepted.clone(),
                reveals: t.reveals.clone(),
                review: true,
                overturn: None,
                review_questions: qs,
            });
        }
        if let ReviewState::Confirmed(v) = &rp.review {
            out.push(TierLog {
                case: a.case_hex.clone(),
                tier: last_tier,
                height: last,
                seats: vec![],
                committers: vec![],
                reveals: vec![],
                review: true,
                overturn: Some(v.clone()),
                review_questions: completed_qs,
            });
        }
        complete &= named.get(case_id.as_str()).is_none_or(|v| v.iter().all(|x| read.contains(*x)));
        if complete || at > 0 {
            cache.lock().unwrap().insert(key, (if complete { 0 } else { at }, out[start..].to_vec()));
        }
    }
    out.sort_by(|x, y| (x.height, &x.case, x.tier).cmp(&(y.height, &y.case, y.tier)));
    out
}

/// An arbitrator's momentum D at `height` (§10.4): over every tier committed before that height, in
/// order, each vote it served decays D by λ and adds its error weight (0 if it matched the verdict its
/// case stands on at that height; factor/4 for an incoherent vote, so 1 for a lone dissenter on a large
/// panel; 1 for a commitment never revealed), less the margin times the pool's mean error weight per
/// vote so far; never below zero. A case's standing verdict is its last committed tier with two thirds.
pub fn momentum(logs: &[TierLog], arbitrator: &str, height: u32) -> f64 {
    let before: Vec<&TierLog> = logs.iter().filter(|l| l.height < height).collect();
    let mut standing: HashMap<&str, (&TierLog, Ballot)> = HashMap::new();
    // the verdict a confirmed review overturned, per case
    let mut kept: HashMap<&str, Vec<u8>> = HashMap::new();
    for l in &before {
        // a confirmed review overturns the standing verdict from its last stage on (§10.3)
        if let Some(b) = &l.overturn {
            if let Some((_, old)) = standing.get(l.case.as_str()) {
                kept.insert(l.case.as_str(), verdict_key(old));
            }
            let fin = standing.get(l.case.as_str()).map(|x| x.0).unwrap_or(l);
            standing.insert(l.case.as_str(), (fin, b.clone()));
            continue;
        }
        if l.review {
            continue;
        }
        let v: Vec<Ballot> = l.reveals.iter().map(|x| x.1.clone()).collect();
        if let Some(b) = supermajority(l.seats.len(), &v) {
            standing.insert(l.case.as_str(), (l, b));
        }
    }
    let (mut d, mut sum, mut votes) = (0.0f64, 0.0f64, 0usize);
    for l in &before {
        if l.review {
            for seat in &l.seats {
                let rev = l.reveals.iter().find(|x| &x.0 == seat);
                let e = match rev {
                    None if l.committers.contains(seat) => 1.0,
                    None => continue,
                    Some((_, v)) => {
                        if let Some((fq, pq)) = &l.review_questions {
                            // Symmetric >= 2/3-only momentum (PR #64 Amendment 2 / PR #65 Amendment 4):
                            // charge a vote only against a question whose completed winner held >= 2/3
                            // (whether keeping or overturning). Below 2/3 -> 0 error.
                            let bad_f = fq.has_two_thirds() && fault_key(v) != fq.winner_key;
                            let bad_p = pq.has_two_thirds() && pay_key(v) != pq.winner_key;
                            if bad_f || bad_p { 1.0 } else { 0.0 }
                        } else if kept
                            .get(l.case.as_str())
                            .is_some_and(|ok| verdict_key(v) == *ok)
                        {
                            1.0
                        } else {
                            // Unfinished or lapsed flag: never charge revealed votes.
                            continue;
                        }
                    }
                };
                let mean = if votes > 0 { sum / votes as f64 } else { 0.0 };
                if seat == arbitrator {
                    d = (LAMBDA * d + e - MARGIN * mean).max(0.0);
                }
                sum += e;
                votes += 1;
            }
            continue;
        }
        let Some((fin, fv)) = standing.get(l.case.as_str()) else {
            continue;
        };
        let fk = verdict_key(fv);
        // a tier with no two thirds of its own (hung) charges no one for disagreeing (§10.5)
        let hung = supermajority(
            l.seats.len(),
            &l.reveals.iter().map(|x| x.1.clone()).collect::<Vec<_>>(),
        )
        .is_none();
        for seat in &l.seats {
            let e = match l.reveals.iter().find(|x| &x.0 == seat) {
                Some((_, v)) if verdict_key(v) == fk || hung => 0.0,
                Some((_, v)) => {
                    let vk = verdict_key(v);
                    let agree = fin
                        .reveals
                        .iter()
                        .filter(|x| verdict_key(&x.1) == vk)
                        .count();
                    penalty_factor(fin.seats.len(), agree.max(1)) / 4.0
                }
                None if l.committers.contains(seat) => 1.0,
                None => continue,
            };
            let mean = if votes > 0 { sum / votes as f64 } else { 0.0 };
            if seat == arbitrator {
                d = (LAMBDA * d + e - MARGIN * mean).max(0.0);
            }
            sum += e;
            votes += 1;
        }
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{Act, Class};

    fn v(c: &[Class]) -> Ballot {
        Ballot {
            acts: c
                .iter()
                .enumerate()
                .map(|(i, c)| Act {
                    seat: i as u8,
                    class: c.clone(),
                    footage: None,
                })
                .collect(),
            outcome_achieved: true,
            misuse: false, faults: vec![], q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        }
    }

    #[test]
    fn equal_capture_findings_make_equal_votes() {
        use bitaid_core::packages::*;
        use std::collections::BTreeMap;
        let iv = |secs, seat: usize| MonitoringInterval {
            duration_secs: secs,
            views: [(seat, MonitoringView { restrained: false, began_secs: 0 })].into(),
            declared_system: false,
            undeclared_system: false,
            rollover_pause: false,
        };
        let ag = |tier, w: BTreeMap<usize, u8>, ivs| AggressorOutcome {
            tier,
            attempt: false,
            killed: false,
            released: false,
            signed: true,
            identifiers: BTreeMap::new(),
            apprehenders: w,
            monitoring_intervals: ivs,
            monitoring_clips: vec![],
        };
        let vote = |aggressors| Ballot {
            acts: vec![],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![PackageBallot {
                code: PackageCode::PersonalSecurity,
                intervention_weights: BTreeMap::new(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![],
                apprehension: Some(ApprehensionBallot { aggressor: AggressorState::Proven, aggressors }),
            }],
            disputed_items: vec![],
        };
        use ApprehensionTier::*;
        let a = vote(vec![ag(Transfer, [(1, 2)].into(), vec![iv(1200, 2)]), ag(Restraint, [(0, 1)].into(), vec![])]);
        let b = vote(vec![
            ag(Restraint, [(0, 1), (3, 0)].into(), vec![iv(5, 1)]),
            ag(Transfer, [(1, 2), (2, 0)].into(), vec![iv(600, 2), iv(0, 3), iv(600, 2)]),
        ]);
        assert_eq!(pay_key(&a), pay_key(&b));
        // a different recorder, or a second nobody recorded, is a different finding
        for ivs in [vec![iv(1200, 3)], vec![iv(1200, 2), MonitoringInterval { views: BTreeMap::new(), ..iv(0, 0) }]] {
            let c = vote(vec![ag(Transfer, [(1, 2)].into(), ivs), ag(Restraint, [(0, 1)].into(), vec![])]);
            assert_ne!(pay_key(&a), pay_key(&c));
        }
    }

    #[test]
    fn clip_derived_monitoring_tally_and_anti_spoof() {
        use bitaid_core::packages::*;
        use bitcoin::secp256k1::{Keypair, SecretKey};
        use std::collections::BTreeMap;
        let secp = Secp256k1::new();
        let kp = |b: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());
        let h = |k: &Keypair| hex::encode(k.x_only_public_key().0.serialize());
        let caller = kp(0x11);
        let r0 = kp(0x21);
        let r1 = kp(0x22);
        let r2 = kp(0x23);
        let thug = kp(0x31);
        let cid = "ab".repeat(32);
        let seats = vec![h(&r0), h(&r1), h(&r2)];

        let ev_bytes_r2 = wire::sign(
            &r2,
            10,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![
                    wire::EvidenceClip {
                        clip_id: "c2a".into(),
                        camera: "back".into(),
                        stream_id: String::new(),
                        auto_rollover: false,
                        start_secs: 1000,
                        end_secs: 1600,
                    },
                    wire::EvidenceClip {
                        clip_id: "c2b".into(),
                        camera: "back".into(),
                        stream_id: String::new(),
                        auto_rollover: false,
                        start_secs: 1600,
                        end_secs: 2200,
                    },
                ],
            },
        );
        // Spoof attempt: another uploader re-claims clip_id "c2a" with altered timestamps
        let ev_bytes_spoof = wire::sign(
            &thug,
            11,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: Some("declared_system:spoof".into()),
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "c2a".into(),
                    camera: "cctv".into(),
                    stream_id: String::new(),
                    auto_rollover: false,
                    start_secs: 0,
                    end_secs: 10,
                }],
            },
        );
        // Same seat re-uploading same clip_id later cannot overwrite original timestamps
        let ev_bytes_r2_dup = wire::sign(
            &r2,
            12,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "c2a".into(),
                    camera: "back".into(),
                    stream_id: String::new(),
                    auto_rollover: false,
                    start_secs: 1000,
                    end_secs: 5000,
                }],
            },
        );
        let ev_bytes_decl = wire::sign(
            &caller,
            10,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: Some("declared_system:home-cctv".into()),
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "home1".into(),
                    camera: "porch".into(),
                    stream_id: String::new(),
                    auto_rollover: false,
                    start_secs: 1600,
                    end_secs: 2200,
                }],
            },
        );
        let envs = [
            wire::verify(&ev_bytes_r2).unwrap(),
            wire::verify(&ev_bytes_spoof).unwrap(),
            wire::verify(&ev_bytes_r2_dup).unwrap(),
            wire::verify(&ev_bytes_decl).unwrap(),
        ];
        let mine: Vec<&Envelope> = envs.iter().collect();
        let cat = clip_catalog_for(&cid, &seats, &mine);
        let back: Vec<&Envelope> = envs.iter().rev().collect();
        assert_eq!(cat, clip_catalog_for(&cid, &seats, &back), "whatever order they came in");
        assert_eq!(cat.len(), 4, "every sender's first listing of a file is in it: not c2a again, with a longer time");

        let make_ballot = |refs: Vec<SignedClip>| Ballot {
            acts: vec![],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![PackageBallot {
                code: PackageCode::PersonalSecurity,
                intervention_weights: BTreeMap::new(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![],
                apprehension: Some(ApprehensionBallot {
                    aggressor: AggressorState::Proven,
                    aggressors: vec![AggressorOutcome {
                        tier: ApprehensionTier::Transfer,
                        attempt: false,
                        killed: false,
                        released: false,
                        signed: true,
                        identifiers: BTreeMap::new(),
                        apprehenders: [(1, 2)].into(),
                        monitoring_intervals: vec![],
                        monitoring_clips: refs,
                    }],
                }),
            }],
            disputed_items: vec![],
        };
        let r2_stream = format!("{}:back", h(&r2));
        let home_stream = format!("{}:porch", h(&caller));
        let b1 = make_ballot(vec![
            SignedClip { clip_id: "home1".into(), source: ClipSource::DeclaredSystem, stream: home_stream.clone(), auto_rollover: false, start_secs: 1600, end_secs: 2200 },
            SignedClip { clip_id: "c2b".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1600, end_secs: 2200 },
            SignedClip { clip_id: "c2a".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1000, end_secs: 1600 },
        ]);
        let b2 = make_ballot(vec![
            SignedClip { clip_id: "c2a".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1000, end_secs: 1600 },
            SignedClip { clip_id: "c2b".into(), source: ClipSource::Seat(2), stream: r2_stream, auto_rollover: false, start_secs: 1600, end_secs: 2200 },
            SignedClip { clip_id: "home1".into(), source: ClipSource::DeclaredSystem, stream: home_stream, auto_rollover: false, start_secs: 1600, end_secs: 2200 },
        ]);
        assert_eq!(pay_key(&b1), pay_key(&b2));
        assert_eq!(verdict_key(&b1), verdict_key(&b2));

        let resolved = resolve_ballot_monitoring(&b1, &cat).unwrap();
        assert_eq!(pay_key(&b1), pay_key(&resolved));
        assert_eq!(verdict_key(&b1), verdict_key(&resolved));
        let ivs = &resolved.package_ballots[0].apprehension.as_ref().unwrap().aggressors[0].monitoring_intervals;
        assert_eq!(monitoring_shares(ivs).unwrap(), [(2, (1, 2))].into_iter().collect());
    }

    #[test]
    fn clip_catalog_first_anchored_devices_and_bounds() {
        use bitcoin::secp256k1::{Keypair, SecretKey};
        let secp = Secp256k1::new();
        let kp = |b: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());
        let h = |k: &Keypair| hex::encode(k.x_only_public_key().0.serialize());
        let r0 = kp(0x21);
        let r0_drone = kp(0x25);
        let r1 = kp(0x22);
        let cid = "cd".repeat(32);
        let seats = vec![h(&r0), h(&r1)];

        // 1. Same clip_id listed by two seats at different heights -> both are kept, whatever the arrival order.
        let r1_early = wire::verify(&wire::sign(
            &r1,
            100,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "shared".into(),
                    camera: "back".into(),
                    stream_id: "s1".into(),
                    auto_rollover: false,
                    start_secs: 1000,
                    end_secs: 1060,
                }],
            },
        ))
        .unwrap();
        let r0_late = wire::verify(&wire::sign(
            &r0,
            101,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "shared".into(),
                    camera: "back".into(),
                    stream_id: "s0".into(),
                    auto_rollover: false,
                    start_secs: 1000,
                    end_secs: 1060,
                }],
            },
        ))
        .unwrap();
        let cat_a = clip_catalog_for(&cid, &seats, &[&r0_late, &r1_early]);
        let cat_b = clip_catalog_for(&cid, &seats, &[&r1_early, &r0_late]);
        assert_eq!(cat_a, cat_b);
        // both listings stay, or seat 1, who read the hash off the wire and listed it first, would take the
        // clip from seat 0, who filmed it. The arbitrators open them in this order, and a ballot names one
        assert_eq!(cat_a.len(), 2);
        assert_eq!(clip_listings(&cid, &[&r0_late, &r1_early], "shared"), vec![(100, h(&r1)), (101, h(&r0))]);
        assert!(clip_listings("another case", &[&r0_late, &r1_early], "shared").is_empty());
        let wait = |clips: Vec<bitaid_core::packages::SignedClip>| bitaid_core::packages::AggressorOutcome {
            tier: bitaid_core::packages::ApprehensionTier::Transfer,
            attempt: true, killed: false, released: false, signed: true,
            identifiers: [(0, 1)].into(),
            apprehenders: [(0, 1)].into(),
            monitoring_intervals: vec![],
            monitoring_clips: clips,
        };
        // the same sender's second listing of the file changes nothing: neither its times nor a pause of its
        // own that it would now call automatic
        let mut again = r0_late.clone();
        again.height = 105;
        if let Msg::Evidence { clips, .. } = &mut again.msg {
            (clips[0].start_secs, clips[0].auto_rollover) = (900, true);
        }
        assert_eq!(clip_catalog_for(&cid, &seats, &[&again, &r0_late, &r1_early]), cat_a);
        assert_eq!(clip_catalog_for(&cid, &seats, &[&r0_late, &r1_early, &again]), cat_a);
        for c in &cat_a {
            let mut w = wait(vec![c.clone()]);
            w.resolve_monitoring_clips(&cat_a).unwrap();
            assert_eq!(w.monitoring_intervals.len(), 1);
        }
        let e = wait(cat_a.iter().cloned().collect()).resolve_monitoring_clips(&cat_a).unwrap_err();
        assert!(e.contains("named twice"), "one file is paid once: {e}");

        // 2. Two devices on one seat (UnitMember drone + seat phone, both camera "back", same stream_id)
        //    get distinct stream identifiers and cannot bridge a 5s gap.
        let note = Msg::UnitMember {
            case_id: cid.clone(),
            seat_key: h(&r0),
            member_device_key: h(&r0_drone),
            role: "drone".into(),
            sealed_scene_key: String::new(),
        };
        let mut note_buf = Vec::new();
        ciborium::into_writer(&note, &mut note_buf).unwrap();
        let note_hash = hex::encode(tagged("Bitaid/unit-member", &note_buf));
        let note_env = wire::verify(&wire::sign(&r0, 99, note)).unwrap();
        let ev_phone = wire::verify(&wire::sign(
            &r0,
            100,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "phone1".into(),
                    camera: "back".into(),
                    stream_id: "same".into(),
                    auto_rollover: false,
                    start_secs: 1000,
                    end_secs: 1060,
                }],
            },
        ))
        .unwrap();
        let ev_drone = wire::verify(&wire::sign(
            &r0_drone,
            100,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: Some(note_hash),
                receipts: vec![],
                clips: vec![wire::EvidenceClip {
                    clip_id: "drone1".into(),
                    camera: "back".into(),
                    stream_id: "same".into(),
                    auto_rollover: true,
                    start_secs: 1065,
                    end_secs: 1125,
                }],
            },
        ))
        .unwrap();
        let dev_cat = clip_catalog_for(&cid, &seats, &[&note_env, &ev_phone, &ev_drone]);
        let dev_clips: Vec<_> = dev_cat.into_iter().collect();
        assert_eq!(dev_clips.len(), 2);
        assert_ne!(dev_clips[0].stream, dev_clips[1].stream);
        assert!(bitaid_core::packages::derive_monitoring_intervals(&dev_clips, &Default::default()).is_err());

        // 3. Anchor block-time and verified video duration checks reject tampered clips.
        let bad_ev = wire::verify(&wire::sign(
            &r0,
            105,
            Msg::Evidence {
                case_id: cid.clone(),
                blobs: vec![],
                slice_roots: vec![],
                archivists: vec![],
                source_declaration: None,
                unit_member_note_hash: None,
                receipts: vec![],
                clips: vec![
                    wire::EvidenceClip {
                        clip_id: "future".into(),
                        camera: "back".into(),
                        stream_id: "s".into(),
                        auto_rollover: false,
                        start_secs: 1000,
                        end_secs: 1000 + bitaid_core::packages::CLIP_ANCHOR_SKEW_SECS + 100,
                    },
                    wire::EvidenceClip {
                        clip_id: "stretched".into(),
                        camera: "back".into(),
                        stream_id: "s".into(),
                        auto_rollover: false,
                        start_secs: 1000,
                        end_secs: 1060,
                    },
                    wire::EvidenceClip {
                        clip_id: "valid".into(),
                        camera: "back".into(),
                        stream_id: "s".into(),
                        auto_rollover: false,
                        start_secs: 1000,
                        end_secs: 1060,
                    },
                ],
            },
        ))
        .unwrap();
        let bt = |_: u32| Some(1000u64);
        let durs: HashMap<String, u64> = [
            ("stretched".into(), 20u64),
            ("valid".into(), 59u64),
        ]
        .into_iter()
        .collect();
        let checked = clip_catalog_checked(&cid, &seats, &[&bad_ev], Some(&bt), Some(&durs));
        let ids: Vec<_> = checked.iter().map(|c| c.clip_id.as_str()).collect();
        assert_eq!(ids, vec!["valid"]);
    }

    #[test]
    fn sizes_fees_penalties() {
        assert_eq!(
            (panel_size(1), panel_size(2), panel_size(3), panel_size(4)),
            (3, 7, 15, 31)
        );
        assert_eq!(seat_fee(20_000, 1), 20_000);
        assert_eq!(seat_fee(20_000, 2), 25_000);
        assert_eq!(penalty_factor(3, 1), 2.0);
        assert!(
            (penalty_factor(15, 1) - 4.0).abs() < 1e-9,
            "lone dissenter on 15 pays 4x"
        );
        assert!(
            (penalty_factor(15, 5) - 2.0).abs() < 1e-9,
            "a third dissenting pays 2x"
        );
    }

    #[test]
    fn steps() {
        assert_eq!(step_of(2.0), 20);
        assert_eq!(step_of(2.49), 20);
        assert_eq!(step_of(2.5), 25);
        assert_eq!(step_of(3.99), 35);
        assert_eq!(step_of(4.0), 40);
        assert_eq!(step_of(penalty_factor(7, 1)), 40);
        assert_eq!(step_of(penalty_factor(7, 2)), 25);
        assert_eq!(step_of(4.0 * multiplier(1.0)), 80);
        assert_eq!(step_of(2.5 * multiplier(1.5)), 70);
        assert_eq!(max_step(9.0), 1280);
        // inactivity: more than 80% of at least 5 review assignments left unanswered
        let env = |h: u32, who: &str, msg: Msg| crate::wire::Envelope {
            v: 1,
            height: h,
            sender: who.into(),
            msg,
            seen: Default::default(),
        };
        let mut hist = vec![];
        for i in 0..6u32 {
            let c = format!("{:064x}", i + 1);
            hist.push(env(
                10 + i,
                "conv",
                Msg::Seated {
                    case_id: c.clone(),
                    tier: REVIEW_BASE + 1,
                    height: 10 + i,
                    block_hash: String::new(),
                    offers: vec![],
                    seats: vec!["afk".into(), "busy".into()],
                    sealed_keys: vec![],
                    refund_spk: String::new(),
                },
            ));
            // "busy" answers all but the first draw, "afk" answers only the last
            for (who, ans) in [("busy", i > 0), ("afk", i == 5)] {
                if ans {
                    hist.push(env(
                        10 + i,
                        who,
                        Msg::ReviewAnswer {
                            case_id: c.clone(),
                            tier: REVIEW_BASE + 1,
                            accept: true,
                            fee: 0,
                            seat: String::new(),
                        },
                    ));
                }
            }
        }
        let off = inactive(&hist, 100);
        assert!(off.contains("afk") && !off.contains("busy"));
        assert!(inactive(&hist, 13).is_empty()); // fewer than 5 assignments yet
                                                 // a case unit: twice the case value, or the largest penalty if that is more (§10.2)
        assert_eq!(unit_value(900_000, 40, 20_000), 1_800_000);
        assert_eq!(unit_value(1_000, 1280, 20_000), 2_560_000);
        assert_eq!(steps_upto(40).len(), 5);
    }

    #[test]
    fn draw_is_deterministic_and_order_free() {
        let offers: Vec<String> = (0..9).map(|i| format!("arb{i}")).collect();
        let a = draw("00ff", "case", 1, &offers, 3);
        let mut rev = offers.clone();
        rev.reverse();
        assert_eq!(
            a,
            draw("00ff", "case", 1, &rev, 3),
            "arrival order does not matter"
        );
        assert_ne!(
            a,
            draw("00fe", "case", 1, &offers, 3),
            "another block, another panel"
        );
        assert_eq!(a.len(), 3);
    }

    #[test]
    fn two_thirds() {
        use Class::*;
        let (good, bad) = (
            v(&[Intervention, Documentation]),
            v(&[Documentation, Intervention]),
        );
        assert_eq!(
            supermajority(3, &[good.clone(), good.clone(), bad.clone()]),
            Some(good.clone())
        );
        assert_eq!(
            supermajority(3, &[good.clone(), bad.clone()]),
            Option::None,
            "two of three needed"
        );
        let seven: Vec<Ballot> = (0..7)
            .map(|i| if i < 4 { good.clone() } else { bad.clone() })
            .collect();
        assert_eq!(
            supermajority(7, &seven),
            Option::None,
            "4 of 7 is not two thirds"
        );
    }
}

/// Cases a day each registered arbitrator is taken to hear, for the market's capacity.
pub const HEARINGS_PER_DAY: u64 = 1;

/// Blocks a posting's escrow stays locked at the least (`BITAID_POST_LOCK`, a week by default): what
/// a posting costs whoever makes it, real case or not.
pub fn post_lock() -> u32 {
    crate::config::var("BITAID_POST_LOCK").ok().and_then(|v| v.parse().ok()).unwrap_or(4_320)
}

/// The market's opening fee, in sats per seat (`BITAID_FEE0`): a constant of the network, like the
/// height its ledger is read from.
pub fn fee0() -> u64 {
    crate::config::var("BITAID_FEE0").ok().and_then(|v| v.parse().ok()).unwrap_or(crate::sats(1_000).max(1))
}

/// The escrow a posting holds its fees in: the bond script of the poster's key (spent with the
/// pool's co-signature to pay the seats drawn, or by the poster alone from the lock height).
pub fn escrow(poster: &XOnlyPublicKey, lock: u32, op: OutPoint, value: u64, payout: ScriptBuf) -> Bond {
    Bond::single(op, value, *poster, *poster, lock, payout)
}

/// Whether a posting on the ledger is one this pool's market counts: tier 1, its escrow under the
/// poster's bond script for this pool's oracle key, holding the whole panel's fees at its bid, locked
/// for at least `post_lock()` blocks from its confirmation.
/// Whether a posting counts on the market: valid in itself (`posting_valid`) and for a case that
/// exists, shown by an incident transaction the pool co-signed, confirmed before the posting (§10.7).
/// A posting for a case nobody attended costs its author the escrow's lock and moves nothing.
pub fn posting_counts(l: &crate::ledger::Ledger, p: &crate::ledger::Posting, oracle: &XOnlyPublicKey) -> bool {
    posting_place(l, p, oracle).is_some()
}

/// The place on the chain (height, position) from which a posting counts. With an incident before it: its
/// own. In a case nobody signed (§3.6) the pool's certificate stands in for the incident, and it may come
/// after the claim: the posting counts once both are there and its escrow still backs it. The poster must be
/// one of the seats the certificate names, or the caller, and must have claimed within the claim period. A posting made
/// later counts only for one that had claimed in time and whose escrow has run out since, the caller only
/// as long as its claim holds the case, and nobody once the case is paid out.
pub fn posting_place(l: &crate::ledger::Ledger, p: &crate::ledger::Posting, oracle: &XOnlyPublicKey) -> Option<(u32, usize)> {
    if !posting_valid(p, oracle) {
        return None;
    }
    let own = (p.at.height, p.at.pos);
    let inc = l.incident(&p.case, oracle);
    let cert = l.unsigned(&p.case, oracle).filter(|u| inc.is_none_or(|i| (u.height, u.pos) < (i.height, i.pos)));
    let Some(u) = cert else {
        return inc.is_some_and(|i| (i.height, i.pos) < own).then_some(own);
    };
    let c = &u.claim;
    if c.caller != p.poster && !c.seats.iter().any(|x| x.0 == p.poster) {
        return None;
    }
    let timely = |q: &crate::ledger::Posting| q.at.height > c.deadline && q.at.height <= c.claim_by;
    let renews = |q: &crate::ledger::Posting| {
        q.case == p.case && q.poster == p.poster && timely(q) && posting_valid(q, oracle) && q.lock <= p.at.height
    };
    if !timely(p) && !l.postings.iter().any(renews) {
        return None;
    }
    // the caller's claim holds the case only so long, and nothing is opened over an escrow already paid out
    let hold = c.claim_by.saturating_add(crate::stall_live::CALLER_CLAIM_PERIODS.saturating_mul(c.claim_by - c.deadline));
    if c.caller == p.poster && p.at.height > hold || u.settled.is_some_and(|s| p.at.height > s) {
        return None;
    }
    let at = own.max((u.height, u.pos));
    let backed = p.at.spent.is_none_or(|s| s > at.0) && p.lock > at.0 + crate::draw_blocks() + crate::draw_depth();
    backed.then_some(at)
}

pub fn posting_valid(p: &crate::ledger::Posting, oracle: &XOnlyPublicKey) -> bool {
    let e = escrow(&p.poster, p.lock, p.at.op, p.at.value, ScriptBuf::new());
    p.tier == 1
        && p.fee > 0
        && p.at.spk == e.tree(oracle).script_pubkey()
        && p.at.value >= p.fee.saturating_mul(panel_size(1) as u64)
        && p.lock >= p.at.height.saturating_add(post_lock())
}

/// The arbitrators registered on the ledger and still bonded at `height`: an entry bond under the
/// bond script of the keys the record names, for this pool's oracle key, unspent.
pub fn registered_at(l: &crate::ledger::Ledger, oracle: &XOnlyPublicKey, height: u32) -> usize {
    l.registrations
        .iter()
        .filter(|r| {
            r.at.height <= height
                && r.at.spent.is_none_or(|s| s > height)
                && r.at.value >= crate::sats(ENTRY_BOND)
                && r.at.spk
                    == Bond::single(
                        r.at.op,
                        r.at.value,
                        r.scoped,
                        r.cold,
                        r.fallback,
                        ScriptBuf::new(),
                    )
                    .tree(oracle)
                    .script_pubkey()
        })
        .count()
}

/// Whether `b` is an entry bond the chain registers (see `registered_at`), unspent at `height`.
pub fn chain_registered(rpc: &Rpc, oracle: &XOnlyPublicKey, b: &Bond, height: u32) -> bool {
    chain_bonded(rpc, oracle, b, height, crate::sats(ENTRY_BOND))
}

/// The same for a bond of at least `min` satoshis.
pub fn chain_bonded(rpc: &Rpc, oracle: &XOnlyPublicKey, b: &Bond, height: u32, min: u64) -> bool {
    rpc.sync();
    rpc.ledger(|l| {
        l.registrations.iter().any(|r| {
            r.at.op == b.op
                && r.at.value == b.value
                && r.scoped == b.scoped
                && r.cold == b.cold
                && r.fallback == b.fallback
                && r.at.height <= height
                && r.at.spent.is_none_or(|s| s > height)
                && r.at.value >= min
                && r.at.spk == b.tree(oracle).script_pubkey()
        })
    })
}

/// The fee market (§10.6) at `height`, replayed from the ledger alone: every node with the chain
/// computes the same one. A posting is a confirmed transaction whose escrow holds the panel's fees
/// (see `posting_valid`); it counts from the block that confirmed it, at the highest fee the case has
/// posted. It clears when its escrow is spent before the lock height, which only the pool's
/// co-signature allows, and the pool gives it only to pay the seats drawn; spent from the lock
/// height on, it was withdrawn. Capacity is the arbitrators registered on the ledger, in panels.
pub fn market_at(l: &crate::ledger::Ledger, oracle: &XOnlyPublicKey, height: u32) -> crate::market::Market {
    use crate::market::{Bid, Market};
    // (height, place in the block, posting index, is a spend)
    let mut ev: Vec<(u32, usize, usize, bool)> = vec![];
    for (i, p) in l.postings.iter().enumerate() {
        let Some((h, pos)) = posting_place(l, p, oracle).filter(|x| x.0 <= height) else { continue };
        ev.push((h, pos, i, false));
        if let Some(s) = p.at.spent.filter(|s| *s <= height) {
            ev.push((s, usize::MAX, i, true));
        }
    }
    ev.sort();
    let start = crate::config::var("BITAID_INDEX_FROM")
        .ok()
        .and_then(|v| v.parse().ok())
        .or(ev.first().map(|x| x.0))
        .unwrap_or(height)
        .min(height);
    let cap = |h: u32| (registered_at(l, oracle, h) as u64 / panel_size(1) as u64).max(1) * HEARINGS_PER_DAY;
    let mut m = Market::new(fee0(), start);
    // each case's postings still standing, to know which one a spend takes away
    let mut held: HashMap<&str, Vec<usize>> = HashMap::new();
    let mut heard: std::collections::HashSet<&str> = Default::default();
    for (h, _, i, spend) in ev {
        m.advance(h, cap(h));
        let p = &l.postings[i];
        let c = p.case.as_str();
        if !spend {
            // a case is heard once: a posting for one already heard is no demand
            if heard.contains(c) {
                continue;
            }
            let best = held.get(c).into_iter().flatten().map(|j| l.postings[*j].fee).max();
            held.entry(c).or_default().push(i);
            if best.is_none_or(|b| p.fee > b) {
                // a hearing must still fit before the escrow unlocks
                let last = p.lock.saturating_sub(crate::draw_blocks() + crate::draw_depth());
                match best {
                    None => {
                        m.post(Bid { case: c.into(), fee: p.fee, weight: 1, posted_at: h, last_hearing: last });
                    }
                    Some(_) => {
                        m.top_up(c, p.fee);
                    }
                }
            }
        } else {
            let v = held.entry(c).or_default();
            v.retain(|j| *j != i);
            if p.at.released {
                // let go with the pool's co-signature (it gives it only for a case not waiting for
                // its hearing): the case stands on what it still has posted, if anything
                if !heard.contains(c) {
                    m.withdraw(c);
                    if let Some(j) = v.iter().copied().max_by_key(|j| l.postings[*j].fee) {
                        let q = &l.postings[j];
                        let last = q.lock.saturating_sub(crate::draw_blocks() + crate::draw_depth());
                        m.post(Bid { case: c.into(), fee: q.fee, weight: 1, posted_at: h, last_hearing: last });
                    }
                }
            } else if h < p.lock {
                // paid out to the seats: heard
                m.clear(c);
                m.withdraw(c);
                v.clear();
                heard.insert(c);
            } else if v.is_empty() {
                m.withdraw(c);
            }
        }
    }
    m.advance(height, cap(height));
    m
}

/// The attending vote (§9) as the chain times it. Every node with the same messages reads the same
/// vote, because each message counts from the block that anchors it and each window is measured
/// from the incident transaction's block:
///
/// * a seat's commitment counts if anchored within `commit_blocks` of the incident (its first by
///   height; two in one block, the smaller);
/// * its reveal counts if it opens that commitment and is anchored within `reveal_blocks` more;
/// * the vote closes when every seat's reveal is anchored, at the last one's block, or else when the
///   reveal window ends.
///
/// A seat reveals once every seat's commitment is anchored, or once the commit window has ended:
/// nothing anchored after that counts, so no ballot is ever written knowing another.
#[derive(Clone, Debug, Default)]
pub struct Vote {
    pub ballots: HashMap<String, Ballot>,
    /// seats whose commitment counts
    pub committed: Vec<String>,
    /// the last block a commitment counts in, and the last a reveal counts in
    pub commit_by: u32,
    pub reveal_by: u32,
    /// the block the vote closed at (None while it is open)
    pub close: Option<u32>,
    /// the last block it can close in, whatever messages this node lacks
    pub latest: u32,
}

/// Computes the chain-anchored resolution height for a case (§9, PR #52): whichever comes first of
/// - an on-scene majority of seated units anchoring `Msg::Resolve` (for 1 seat, that seat alone;
///   for >=2 seats, at least `max(2, on_scene_count / 2 + 1)` on-scene seats);
/// - the caller anchoring `Msg::Resolve` (or sending `Msg::Cancel` at or after a seat's anchored
///   `Msg::OnScene`, §11.5);
/// - the template endpoint (`inc_h + a.template.endpoint_blocks`, which is `inc_h` when 0).
///
/// Returns `(resolution_height, explicitly_resolved)` where `explicitly_resolved` is `true` if
/// either the on-scene majority or the caller resolved the case before the template endpoint.
pub fn resolution_height(mine: &[&Envelope], a: &Alerted, seats: &[String], inc_h: u32) -> (u32, bool) {
    let (h, explicit, _) = resolution_bounds(mine, a, seats, inc_h);
    (h, explicit)
}

/// `resolution_height`, and the last block the resolution can be in whatever messages this node lacks. Any
/// other message it lacks makes the resolution look later than it is, but a seat's missing `OnScene` lowers
/// the majority, so the seats' resolution may come too early (Neon's review of PR #20).
fn resolution_bounds(mine: &[&Envelope], a: &Alerted, seats: &[String], inc_h: u32) -> (u32, bool, u32) {
    let endpoint_h = inc_h.saturating_add(a.template.endpoint_blocks);
    let mut on_scene: HashMap<&str, u32> = HashMap::new();
    let mut seat_resolves: HashMap<&str, u32> = HashMap::new();
    let mut caller_resolve: Option<u32> = None;
    let mut caller_cancels: Vec<u32> = Vec::new();

    for e in mine {
        match &e.msg {
            Msg::OnScene {
                case_id,
                accuracy_m,
                ..
            } if *case_id == a.case_hex
                && seats.contains(&e.sender)
                && accuracy_m.is_finite()
                && *accuracy_m >= 0.0 =>
            {
                on_scene
                    .entry(e.sender.as_str())
                    .and_modify(|h| *h = (*h).min(e.height))
                    .or_insert(e.height);
            }
            Msg::Resolve { case_id, .. } if *case_id == a.case_hex => {
                if e.sender == a.caller {
                    caller_resolve = Some(caller_resolve.map_or(e.height, |h| h.min(e.height)));
                } else if seats.contains(&e.sender) {
                    seat_resolves
                        .entry(e.sender.as_str())
                        .and_modify(|h| *h = (*h).min(e.height))
                        .or_insert(e.height);
                }
            }
            Msg::Cancel {
                case_id,
                at_height,
                ..
            } if *case_id == a.case_hex && e.sender == a.caller => {
                caller_cancels.push((*at_height).max(e.height));
            }
            _ => {}
        }
    }

    // A caller's Msg::Cancel at or after any seated unit's anchored OnScene is treated as caller
    // resolution (§11.5), never a cancel.
    for ch in caller_cancels {
        if on_scene.values().any(|&oh| oh <= ch) {
            caller_resolve = Some(caller_resolve.map_or(ch, |h| h.min(ch)));
        }
    }

    let on_scene_majority: Option<u32> = if seats.len() <= 1 {
        seats
            .first()
            .and_then(|s| seat_resolves.get(s.as_str()).copied())
    } else {
        let mut heights: Vec<u32> = seat_resolves
            .iter()
            .filter(|(seat, _)| on_scene.contains_key(*seat))
            .map(|(_, h)| *h)
            .collect();
        heights.sort_unstable();
        let need = (on_scene.len() / 2 + 1).max(2);
        if heights.len() >= need {
            Some(heights[need - 1])
        } else {
            None
        }
    };

    let explicit = [on_scene_majority, caller_resolve].into_iter().flatten().min();
    let (h, explicit) = match explicit {
        Some(h) if h <= endpoint_h => (h, true),
        _ => (endpoint_h, false),
    };
    let latest = if seats.len() <= 1 || on_scene.len() >= seats.len() {
        h
    } else {
        caller_resolve.map_or(endpoint_h, |c| c.min(endpoint_h))
    };
    (h, explicit, latest)
}

pub fn attending_vote(mine: &[&Envelope], a: &Alerted, r: &Rostered, rpc: &Rpc) -> Option<Vote> {
    let i = rpc.tx_height(&r.incident_txid.to_string())?;
    let (res_h, _, res_latest) = resolution_bounds(mine, a, &r.seats, i);
    let max_commit_by = res_h.saturating_add(a.template.commit_blocks);
    let mut commits: HashMap<&str, (u32, &str)> = HashMap::new();
    for e in mine {
        if let Msg::BallotCommit { case_id, commitment } = &e.msg {
            if *case_id != a.case_hex || !r.seats.contains(&e.sender) || e.height > max_commit_by {
                continue;
            }
            let c = (e.height, commitment.as_str());
            match commits.get_mut(e.sender.as_str()) {
                Some(x) if *x <= c => {}
                Some(x) => *x = c,
                None => {
                    commits.insert(e.sender.as_str(), c);
                }
            }
        }
    }
    // Early close: once every seated attendee has committed, the commit window closes at the
    // last commitment's block; pre-resolution commits wait and count from resolution (§9, PR #52).
    let all_in = !r.seats.is_empty() && commits.len() == r.seats.len();
    let commit_by = if all_in {
        commits.values().map(|(h, _)| *h).max().unwrap_or(max_commit_by)
    } else {
        max_commit_by
    };
    let reveal_by = commit_by.saturating_add(a.template.reveal_blocks);
    let catalog = clip_catalog_with_rpc(mine, a, r, rpc);
    // once every commitment is here, no missing message moves the reveal window later: an earlier
    // commitment of a seat would only move it earlier. (The vote itself closes with the last reveal, which
    // may prove to be of a commitment that was not the seat's first)
    let latest = if all_in {
        reveal_by
    } else {
        res_latest.saturating_add(a.template.commit_blocks).saturating_add(a.template.reveal_blocks)
    };
    let mut v = Vote { commit_by, reveal_by, latest, ..Default::default() };
    let mut last = 0;
    for e in mine {
        if let Msg::BallotReveal { case_id, ballot, salt } = &e.msg {
            if *case_id != a.case_hex || e.height > reveal_by || v.ballots.contains_key(&e.sender) {
                continue;
            }
            let ok = commits.get(e.sender.as_str()).is_some_and(|c| {
                c.1 == hex::encode(ballot.commitment(&wire::h32(salt).unwrap_or_default(), &e.sender))
            });
            if ok {
                v.ballots
                    .insert(e.sender.clone(), resolve_ballot_or_clear(ballot, &catalog));
                last = last.max(e.height);
            }
        }
    }
    v.committed = r.seats.iter().filter(|s| commits.contains_key(s.as_str())).cloned().collect();
    v.close = if v.ballots.len() == r.seats.len() {
        Some(last)
    } else {
        (rpc.height() >= reveal_by).then_some(reveal_by)
    };
    Some(v)
}

/// The block of the first valid posting for a case by one of its parties.
pub fn tier1_posted(rpc: &Rpc, oracle: &XOnlyPublicKey, case: &str, parties: &[&str]) -> Option<u32> {
    rpc.ledger(|l| {
        l.postings
            .iter()
            .filter(|p| p.case == case && parties.contains(&hex::encode(p.poster.serialize()).as_str()))
            .filter_map(|p| posting_place(l, p, oracle).map(|x| x.0))
            .min()
    })
}

/// Whether one of `seats` (an unsigned case's, or its caller) opened a panel after block `after` and by block `by` (§3.6).
/// Such a case has no incident on the chain for the posting to follow.
pub fn claimed_unsigned(rpc: &Rpc, oracle: &XOnlyPublicKey, case: &str, seats: &[&str], after: u32, by: u32) -> bool {
    rpc.ledger(|l| l.postings.iter().any(|p| claims_unsigned(p, oracle, case, seats, after, by)))
}

fn claims_unsigned(p: &crate::ledger::Posting, oracle: &XOnlyPublicKey, case: &str, seats: &[&str], after: u32, by: u32) -> bool {
    p.case == case
        && p.at.height > after
        && p.at.height <= by
        && seats.contains(&hex::encode(p.poster.serialize()).as_str())
        && posting_valid(p, oracle)
}

/// Every party with a valid posting for the case confirmed by `close` (any height if None), in the
/// chain's order: each may carry tier 1 (§10.5).
pub fn tier1_posters(rpc: &Rpc, oracle: &XOnlyPublicKey, case: &str, parties: &[&str], close: Option<u32>) -> Vec<String> {
    rpc.ledger(|l| {
        let mut ps: Vec<&crate::ledger::Posting> = l
            .postings
            .iter()
            .filter(|p| p.case == case && posting_counts(l, p, oracle))
            .filter(|p| parties.contains(&hex::encode(p.poster.serialize()).as_str()))
            .filter(|p| close.is_none_or(|w| p.at.height <= w))
            .collect();
        ps.sort_by_key(|p| (p.at.height, p.at.pos));
        let mut out: Vec<String> = vec![];
        for p in ps {
            let w = hex::encode(p.poster.serialize());
            if !out.contains(&w) {
                out.push(w);
            }
        }
        out
    })
}

/// Who opened tier 1 of a case, and at what height, as the chain says: the party whose valid posting
/// for the case comes first in the chain's order, and the height at which the market took the case
/// up (the posting's own block if its fee met the market's, else the step that brought the fee down
/// to it). None while the case has no posting by a party, or still waits as a standing bid.
pub fn tier1_opening(rpc: &Rpc, oracle: &XOnlyPublicKey, case: &str, parties: &[&str]) -> Option<(String, u32)> {
    let tip = rpc.height();
    rpc.ledger(|l| {
        let mut ps: Vec<&crate::ledger::Posting> = l
            .postings
            .iter()
            .filter(|p| p.case == case && posting_counts(l, p, oracle))
            .filter(|p| parties.contains(&hex::encode(p.poster.serialize()).as_str()))
            .collect();
        ps.sort_by_key(|p| (p.at.height, p.at.pos));
        let who = hex::encode(ps.first()?.poster.serialize());
        let h = market_at(l, oracle, tip).activated(case)?;
        Some((who, h))
    })
}

#[cfg(test)]
mod record_tests {
    use super::*;
    use crate::ledger::{Anchor, Ledger, Posting, Registration};

    fn key(b: u8) -> XOnlyPublicKey {
        bitcoin::secp256k1::Keypair::from_seckey_slice(&Secp256k1::new(), &[b; 32]).unwrap().x_only_public_key().0
    }
    fn op(n: u8) -> OutPoint {
        OutPoint { txid: bitcoin::Txid::from_str(&hex::encode([n; 32])).unwrap(), vout: 0 }
    }

    /// A record alone moves nothing: anyone can write one, so each counts only with the output the
    /// chain shows beside it, under the script its own fields give, holding what it claims.
    /// An unsigned case (§10.7): `at` is a seat's valid posting made at a height.
    fn a_certificate_stands_in_for_the_incident(oracle: &XOnlyPublicKey, at: &dyn Fn(u32) -> Posting) {
        use crate::ledger::{Unsigned, UnsignedClaim};
        let (d, by) = (2_000, 3_008);
        let case = at(0).case;
        let cert = |h: u32, change: &dyn Fn(&mut Unsigned)| {
            let claim = UnsignedClaim {
                case: case.clone(),
                funding: op(40),
                pool: *oracle,
                caller: key(20),
                wallet: key(21),
                scoped: key(22),
                preferred: key(23),
                fallback_height: 9_000,
                committee: [31, 32, 33, 34, 35].map(key),
                passed: [0; 32],
                deadline: d,
                deadline_hash: "00".repeat(32),
                claim_by: by,
                record: [1; 32],
                seats: vec![(key(5), [5; 32]), (key(1), [1; 32])],
            };
            let mut u = Unsigned { claim, txid: op(h as u8).txid, height: h, pos: 0, real: Some(true), settled: None };
            change(&mut u);
            u
        };
        let plain = |h: u32| cert(h, &|_| ());
        let place = |ps: &[Posting], us: Vec<Unsigned>, i: usize| {
            let mut l = Ledger::default();
            (l.postings, l.unsigned) = (ps.to_vec(), us);
            posting_place(&l, &ps[i], oracle).map(|x| x.0)
        };
        let one = |p: Posting, u: Unsigned| place(&[p], vec![u], 0);
        // the later of the two is what counts, in either order; without a certificate there is no place
        assert_eq!(one(at(d + 1), plain(d + 9)), Some(d + 9));
        assert_eq!(one(at(d + 20), plain(d + 9)), Some(d + 20));
        assert_eq!(place(&[at(d + 1)], vec![], 0), None);
        // the claim period, both ends included
        assert_eq!([d, d + 1, by, by + 1].map(|h| one(at(h), plain(d + 9)).is_some()), [false, true, true, false]);
        // the caller, in the same period and not a block sooner: before it, it can still sign instead
        let callers = |h: u32| one(at(h), cert(d + 9, &|u| { u.claim.seats.truncate(1); u.claim.caller = key(1) }));
        assert_eq!([d - 1, d, d + 1, by, by + 1].map(|h| callers(h).is_some()), [false, false, true, true, false]);
        // not yet looked up, not borne out by the chain, another pool, no such seat, before its own deadline
        for f in [
            &(|u: &mut Unsigned| u.real = None) as &dyn Fn(&mut Unsigned),
            &|u| u.real = Some(false),
            &|u| u.claim.pool = key(8),
            &|u| u.claim.seats.truncate(1),
            &|u| u.height = d,
        ] {
            assert_eq!(one(at(d + 1), cert(d + 9, f)), None);
        }
        // the escrow of another case is that case's
        let other = cert(d + 5, &|u| u.claim.case = "ff".repeat(32));
        assert_eq!(place(&[at(d + 1)], vec![other.clone(), plain(d + 9)], 0), None);
        assert_eq!(place(&[at(d + 1)], vec![plain(d + 4), other], 0), Some(d + 4));
        // a certificate that comes when the fee has run out finds nothing to back the claim. The same seat
        // may then post again, though the claim period is over; one that never claimed in time may not
        let old = at(d + 1);
        let late = old.lock + 10;
        let again = at(late);
        assert_eq!(place(&[old.clone(), again.clone()], vec![plain(late - 5)], 0), None);
        assert_eq!(place(&[old.clone(), again.clone()], vec![plain(late - 5)], 1), Some(late));
        assert_eq!(place(&[again.clone()], vec![plain(late - 5)], 0), None);
        assert_eq!(place(&[at(d + 1), at(by + 1)], vec![plain(d + 9)], 1), None, "its first fee still stands");
        // the caller's own renewals only as long as its claim holds the case, and nobody's once it is paid out
        // (its first fee runs out right as the claim period ends)
        let first = at(d + 1);
        let end = first.lock;
        let hold = end + crate::stall_live::CALLER_CLAIM_PERIODS * (end - d);
        let renewed = |h: u32, settled: Option<u32>, caller: bool| {
            let u = cert(d + 9, &|u| {
                (u.settled, u.claim.claim_by) = (settled, end);
                if caller {
                    u.claim.seats.truncate(1);
                    u.claim.caller = key(1);
                }
            });
            place(&[first.clone(), at(h)], vec![u], 1).is_some()
        };
        assert_eq!([(hold, true), (hold + 1, true), (hold + 1, false)].map(|(h, c)| renewed(h, None, c)), [true, false, true]);
        assert_eq!([hold, hold - 1].map(|s| renewed(hold, Some(s), false)), [true, false]);
        // spent before the certificate came
        let mut gone = at(d + 1);
        gone.at.spent = Some(d + 5);
        assert_eq!(one(gone, plain(d + 9)), None);
        // two claims, two certificates: one place in the queue, from the first block where both stand
        let mut l = Ledger::default();
        (l.postings, l.unsigned) = (vec![at(d + 1), at(d + 3)], vec![plain(d + 9), plain(d + 12)]);
        let m = |h: u32| market_at(&l, oracle, h);
        assert!(!m(d + 8).is_active(&case) && m(d + 9).is_active(&case));
        assert_eq!(m(d + 12).backlog(), 1);
    }

    #[test]
    fn a_forged_record_counts_for_nothing() {
        let (oracle, poster) = (key(9), key(1));
        let fee = 20_000u64;
        let lock = 1_000 + post_lock();
        let spk = escrow(&poster, lock, op(1), 0, ScriptBuf::new()).tree(&oracle).script_pubkey();
        let good = Posting {
            case: hex::encode([7u8; 32]),
            tier: 1,
            fee,
            poster,
            lock,
            at: Anchor { op: op(1), value: fee * panel_size(1) as u64, spk: spk.clone(), height: 1_000, pos: 0, spent: None, released: false },
        };
        assert!(posting_valid(&good, &oracle));
        // a claim in an unsigned case (§3.6): after the deadline D, by D + 1,008, by a seat. No incident is
        // on the chain in such a case, and none is asked for
        let seat = hex::encode(poster.serialize());
        let at = |h: u32| {
            let mut p = good.clone();
            p.at.height = h;
            // (its lock counts from its block)
            p.lock = h + post_lock();
            p.at.spk = escrow(&poster, p.lock, op(1), 0, ScriptBuf::new()).tree(&oracle).script_pubkey();
            p
        };
        let d = 2_000;
        let claims = |p: &Posting, who: &str| claims_unsigned(p, &oracle, &good.case, &[who], d, d + 1_008);
        assert_eq!([d, d + 1, d + 1_008, d + 1_009].map(|h| claims(&at(h), &seat)), [false, true, true, false]);
        assert!(!claims(&at(d + 1), "the caller"));
        assert!([at(d - 5), at(d + 5)].iter().any(|p| claims(p, &seat)), "an early posting does not hide a later one");
        // the record names a fee its escrow does not hold
        let mut p = good.clone();
        p.at.value -= 1;
        assert!(!posting_valid(&p, &oracle));
        // the output beside it is not the escrow of the key, lock and oracle the record names
        let mut p = good.clone();
        p.at.spk = escrow(&key(2), lock, op(1), 0, ScriptBuf::new()).tree(&oracle).script_pubkey();
        assert!(!posting_valid(&p, &oracle));
        let mut p = good.clone();
        p.at.spk = escrow(&poster, lock, op(1), 0, ScriptBuf::new()).tree(&key(8)).script_pubkey();
        assert!(!posting_valid(&p, &oracle));
        // an escrow its poster could take back at once holds nothing
        let mut p = good.clone();
        p.lock = 1_001;
        p.at.spk = escrow(&poster, 1_001, op(1), 0, ScriptBuf::new()).tree(&oracle).script_pubkey();
        assert!(!posting_valid(&p, &oracle));

        // a posting in good order still holds no place in the queue unless the pool co-signed an
        // incident for its case, earlier on the chain
        let inc = |h: u32, by: XOnlyPublicKey| crate::ledger::Incident {
            case: good.case.clone(),
            txid: op(5).txid,
            height: h,
            pos: 0,
            signed_by: vec![by],
        };
        let queue = |i: Option<crate::ledger::Incident>| {
            let mut l = Ledger::default();
            l.postings.push(good.clone());
            l.incidents.extend(i);
            market_at(&l, &oracle, 1_010).is_active(&good.case)
        };
        assert!(queue(Some(inc(990, oracle))));
        assert!(!queue(None));
        assert!(!queue(Some(inc(990, key(8)))));
        assert!(!queue(Some(inc(1_001, oracle))));
        a_certificate_stands_in_for_the_incident(&oracle, &at);

        // a registration counts as capacity only with a whole entry bond under its own keys' script
        let bond = Bond::single(op(2), crate::sats(ENTRY_BOND), key(3), key(4), 9_000, ScriptBuf::new());
        let reg = |value: u64, spk: ScriptBuf| Registration {
            scoped: bond.scoped,
            cold: bond.cold,
            fallback: bond.fallback,
            at: Anchor { op: bond.op, value, spk, height: 1_000, pos: 0, spent: None, released: false },
        };
        let real = bond.tree(&oracle).script_pubkey();
        let count = |r: Registration| {
            let mut l = Ledger::default();
            l.registrations.push(r);
            registered_at(&l, &oracle, 1_010)
        };
        assert_eq!(count(reg(bond.value, real.clone())), 1);
        assert_eq!(count(reg(bond.value - 1, real.clone())), 0);
        assert_eq!(count(reg(bond.value, spk.clone())), 0);
        let mut spent = reg(bond.value, real);
        spent.at.spent = Some(1_005);
        assert_eq!(count(spent), 0);
    }

    #[test]
    fn no_show_forfeit_splits_capped_restitution_and_seizure() {
        let oracle = key(1);
        let caller_spk = ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(key(2)),
        );
        let seizure_spk = ScriptBuf::new_p2tr_tweaked(
            bitcoin::key::TweakedPublicKey::dangerous_assume_tweaked(key(3)),
        );
        let bond = Bond::single(
            op(10),
            100_000,
            key(4),
            key(5),
            9_000,
            ScriptBuf::new(),
        );

        // Normal split: capped restitution to caller + remainder to seizure (+ P2A anchor)
        let (tx, d_ns) = no_show_forfeit_tx(&bond, &oracle, 10_000, &caller_spk, &seizure_spk);
        assert_eq!(tx.output.len(), 3);
        assert_eq!(tx.output[0].value.to_sat(), 10_000);
        assert_eq!(tx.output[0].script_pubkey, caller_spk);
        assert_eq!(tx.output[1].value.to_sat(), 90_000);
        assert_eq!(tx.output[1].script_pubkey, seizure_spk);
        assert_eq!(tx.output[2].value.to_sat(), 0); // P2A anchor

        // Sub-dust remainder: whole bond goes to seizure, never uncapped to caller
        let (tx_small, _) = no_show_forfeit_tx(&bond, &oracle, 99_900, &caller_spk, &seizure_spk);
        assert_eq!(tx_small.output.len(), 2);
        assert_eq!(tx_small.output[0].value.to_sat(), 100_000);
        assert_eq!(tx_small.output[0].script_pubkey, seizure_spk);

        // attendee_forfeit_digests_with_noshow appends the 4th digest at index 3
        let ds = attendee_forfeit_digests_with_noshow(&bond, &oracle, 10_000, &caller_spk, &seizure_spk);
        assert_eq!(ds.len(), 4);
        assert_eq!(ds[3], d_ns);
    }

    #[test]
    fn resolution_height_handles_on_scene_majority_and_post_arrival_cancel() {
        let case_hex = "aa".repeat(32);
        let caller = "cc".repeat(32);
        let s1 = "11".repeat(32);
        let s2 = "22".repeat(32);
        let a = Alerted {
            case_hex: case_hex.clone(),
            case_id: [0xaa; 32],
            caller: caller.clone(),
            cell: "872830828ffffff".into(),
            place: String::new(),
            template: crate::wire::Template {
                pots: [100_000, 600_000, 300_000],
                intervener_pct: 70,
                good_faith_pct: 50,
                max_signers: 2,
                joining_window: 20,
                dispute_blocks: 3,
                arb_fee: 20_000,
                refund_delay: 12_960,
                refund_xpub: String::new(),
                commit_blocks: 144,
                reveal_blocks: 3,
                review_delay: 2,
                review_pct: None,
                min_labor_score: 0,
                stepdown_if_unfilled: true,
                endpoint_blocks: 60,
                service_offer: None,
                seat_classes: vec![],
                stall: None,
            },
            funding: op(1),
            funding_value: 1_000_000,
            wallet_key: String::new(),
            scoped_key: String::new(),
            oracle_key: String::new(),
            attest_key: String::new(),
            preferred_key: String::new(),
            fallback_height: 500,
            stall: None,
        };
        let r_one = vec![s1.clone()];
        let r_two = vec![s1.clone(), s2.clone()];
        let env = |sender: &str, height: u32, msg: Msg| Envelope {
            v: 1,
            sender: sender.to_string(),
            height,
            msg,
            seen: Default::default(),
        };

        // 1. No resolution yet -> falls back to template endpoint (100 + 60 = 160)
        assert_eq!(resolution_height(&[], &a, &r_one, 100), (160, false));

        // 2. Caller Cancel BEFORE any seat OnScene does NOT resolve
        let e_cancel_early = env(&caller, 110, Msg::Cancel { case_id: case_hex.clone(), at_height: 110, reason: "safe".into() });
        assert_eq!(resolution_height(&[&e_cancel_early], &a, &r_one, 100), (160, false));

        // 3. Seat OnScene at 105 + Caller Cancel at 110 -> treated as caller resolution at 110 (§11.5)
        let e_on1 = env(&s1, 105, Msg::OnScene { case_id: case_hex.clone(), lat: 40.0, lon: -3.0, accuracy_m: 15.0, at_secs: 1000 });
        assert_eq!(resolution_height(&[&e_on1, &e_cancel_early], &a, &r_one, 100), (110, true));

        // 4. 1-seat responder Resolve at 115 resolves immediately
        let e_res1 = env(&s1, 115, Msg::Resolve { case_id: case_hex.clone(), reason: "resolved".into() });
        assert_eq!(resolution_height(&[&e_res1], &a, &r_one, 100), (115, true));

        // 5. 2-seat case: 1 seat on scene + Resolve is NOT a majority (needs >= 2 seats)
        assert_eq!(resolution_height(&[&e_on1, &e_res1], &a, &r_two, 100), (160, false));

        // 6. 2-seat case: both seats on scene + both Resolve -> resolves at second seat's height (120)
        let e_on2 = env(&s2, 108, Msg::OnScene { case_id: case_hex.clone(), lat: 40.0, lon: -3.0, accuracy_m: 12.0, at_secs: 1010 });
        let e_res2 = env(&s2, 120, Msg::Resolve { case_id: case_hex.clone(), reason: "resolved".into() });
        assert_eq!(resolution_height(&[&e_on1, &e_on2, &e_res1, &e_res2], &a, &r_two, 100), (120, true));
    }

    #[test]
    fn gross_negligence_takes_full_bond_and_q4_moves_with_pay_key() {
        assert_eq!(fault_amount(1_000_000, wire::Severity::GrossNegligence), 1_000_000);
        assert_eq!(fault_sig_index(wire::Severity::GrossNegligence), 2);
        let orig = Ballot {
            acts: vec![crate::wire::Act { seat: 0, class: crate::wire::Class::Intervention, footage: None }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let q4_only = Ballot {
            q4_faults: vec![0],
            ..orig.clone()
        };
        // PR #68: Q4 is non-disciplinary, so fault_key is unchanged and pay_key carries q4_faults.
        assert_eq!(fault_key(&orig), fault_key(&q4_only));
        assert_ne!(pay_key(&orig), pay_key(&q4_only));
        let merged = merge_review_ballot(&orig, None, Some(&q4_only));
        assert_eq!(merged.q4_faults, vec![0]);
    }

    #[test]
    fn staged_review_two_key_and_astra_prelim_checks() {
        use crate::wire::{Act, Class};
        let orig = Ballot {
            acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let alt_fault = Ballot {
            acts: orig.acts.clone(),
            outcome_achieved: true,
            misuse: false,
            faults: vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: None }],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let alt_pay = Ballot {
            acts: vec![Act { seat: 0, class: Class::Intervention, footage: None }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let votes = |prefix: &str, count: usize, b: &Ballot| -> Vec<(String, Ballot)> {
            (0..count).map(|i| (format!("{prefix}-{i}"), b.clone())).collect()
        };

        // Check 1: Unanimous 3/3 keep -> prelim_clear, 3 paid seats, no stage 1 needed.
        let p3_keep = StageVotes { fee_paid: true, committed: true, reveals: votes("p", 3, &orig) };
        let o1 = evaluate_staged_review(&orig, ReviewSchedule::PROD, Some(&p3_keep), [&None, &None, &None], true, 120);
        assert_eq!(o1.state, ReviewState::Cleared(0));
        assert!(o1.prelim_clear);
        assert_eq!(o1.paid_seats, 3);
        assert!(!o1.fault_strong);

        // Check 2: 2/3 valid + 1 abstention -> incomplete, falls through to stage 1 (Pending).
        let p2_inc = StageVotes { fee_paid: true, committed: true, reveals: votes("p", 2, &orig) };
        let o2 = evaluate_staged_review(&orig, ReviewSchedule::PROD, Some(&p2_inc), [&None, &None, &None], true, 120);
        assert_eq!(o2.state, ReviewState::Pending(1));
        assert!(!o2.prelim_clear);

        // Check 3: 2 keep + 1 overturn in 3-seat opening -> does NOT clear; advances to stage 1 (27 seats).
        let mut p_split = votes("pk", 2, &orig);
        p_split.push(("po-0".into(), alt_fault.clone()));
        let p3_split = StageVotes { fee_paid: true, committed: true, reveals: p_split };
        let o3 = evaluate_staged_review(&orig, ReviewSchedule::PROD, Some(&p3_split), [&None, &None, &None], true, 120);
        assert_eq!(o3.state, ReviewState::Pending(1));
        assert!(!o3.prelim_clear);

        // Check 4: Fault stays orig, Pay overturns >= 60/90 ->
        // Confirmed(pay_only), fault_strong == false (NO expulsion!).
        let mut s1_pay = p3_split.reveals.clone();
        s1_pay[2].1 = alt_pay.clone(); // prelim had 1 pay dissent (not fault)
        let p3_pay = StageVotes { fee_paid: true, committed: true, reveals: s1_pay };
        let mut st1 = votes("s1o", 19, &alt_pay);
        st1.extend(votes("s1k", 8, &orig));
        let mut st2 = votes("s2o", 20, &alt_pay);
        st2.extend(votes("s2k", 10, &orig));
        let mut st3 = votes("s3o", 20, &alt_pay);
        st3.extend(votes("s3k", 10, &orig));
        let s1v = Some(StageVotes { fee_paid: true, committed: true, reveals: st1 });
        let s2v = Some(StageVotes { fee_paid: true, committed: true, reveals: st2 });
        let s3v = Some(StageVotes { fee_paid: true, committed: true, reveals: st3 });
        let o4 = evaluate_staged_review(&orig, ReviewSchedule::PROD, Some(&p3_pay), [&s1v, &s2v, &s3v], true, 120);
        match &o4.state {
            ReviewState::Confirmed(cv) => {
                assert_eq!(fault_key(cv), fault_key(&orig));
                assert_eq!(pay_key(cv), pay_key(&alt_pay));
            }
            other => panic!("expected pay-only confirmed overturn, got {other:?}"),
        }
        assert!(!o4.fault_strong, "pay-only overturn must never expel / reach fault_strong");
        assert_eq!(o4.paid_seats, 90);

        // Check 5: Fault overturn reaching 72/90 -> fault_strong == true (expulsion gate met).
        let mut f1 = votes("f1", 22, &alt_fault);
        f1.extend(votes("k1", 5, &orig));
        let mut f2 = votes("f2", 25, &alt_fault);
        f2.extend(votes("k2", 5, &orig));
        let mut f3 = votes("f3", 25, &alt_fault);
        f3.extend(votes("k3", 5, &orig));
        let f_s1 = Some(StageVotes { fee_paid: true, committed: true, reveals: f1 });
        let f_s2 = Some(StageVotes { fee_paid: true, committed: true, reveals: f2 });
        let f_s3 = Some(StageVotes { fee_paid: true, committed: true, reveals: f3 });
        let o5 = evaluate_staged_review(&orig, ReviewSchedule::PROD, Some(&p3_split), [&f_s1, &f_s2, &f_s3], true, 120);
        assert!(matches!(o5.state, ReviewState::Confirmed(_)));
        assert!(o5.fault_strong, "73/90 fault overturn must set fault_strong");
    }

    #[test]
    fn symmetric_review_momentum_and_unpaid_duty() {
        use crate::wire::{Act, Class};
        let orig = Ballot {
            acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let over = Ballot {
            acts: orig.acts.clone(),
            outcome_achieved: false,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let fk_orig = fault_key(&orig);
        let pk_orig = pay_key(&orig);
        let pk_over = pay_key(&over);
        let make_log = |case: &str, h: u32, keeps: usize, overs: usize, q: Option<(QuestionResult, QuestionResult)>, rev_over: Option<Ballot>| {
            let mut seats = vec![];
            let mut reveals = vec![];
            for i in 0..keeps {
                let s = format!("k{i}");
                seats.push(s.clone());
                reveals.push((s, orig.clone()));
            }
            for i in 0..overs {
                let s = format!("o{i}");
                seats.push(s.clone());
                reveals.push((s, over.clone()));
            }
            TierLog {
                case: case.into(),
                tier: REVIEW_BASE + 1,
                height: h,
                seats: seats.clone(),
                committers: seats,
                reveals,
                review: true,
                overturn: rev_over,
                review_questions: q,
            }
        };

        // 1. 59/90 (cleared, neither side >= 2/3) -> error 0 for everyone!
        let q59 = Some((
            QuestionResult { winner_key: fk_orig.clone(), winner_votes: 90, total_cast: 90 },
            QuestionResult { winner_key: pk_orig.clone(), winner_votes: 31, total_cast: 90 }, // < 2/3 (also overturn got 59/90 < 60)
        ));
        let l59 = make_log("c1", 10, 31, 59, q59, None);
        assert_eq!(momentum(&[l59.clone()], "k0", 20), 0.0);
        assert_eq!(momentum(&[l59], "o0", 20), 0.0);

        // 2. 61/90 overturn (Confirmed, >= 2/3) -> keep voters charged!
        let q61_over = Some((
            QuestionResult { winner_key: fk_orig.clone(), winner_votes: 90, total_cast: 90 },
            QuestionResult { winner_key: pk_over.clone(), winner_votes: 61, total_cast: 90 },
        ));
        let l61o = make_log("c2", 10, 29, 61, q61_over, Some(over.clone()));
        assert!(momentum(&[l61o.clone()], "k0", 20) > 0.0);
        assert_eq!(momentum(&[l61o], "o0", 20), 0.0);

        // 3. 61/90 keep (Cleared, >= 2/3) -> overturn voters charged symmetrically!
        let q61_keep = Some((
            QuestionResult { winner_key: fk_orig.clone(), winner_votes: 90, total_cast: 90 },
            QuestionResult { winner_key: pk_orig.clone(), winner_votes: 61, total_cast: 90 },
        ));
        let l61k = make_log("c3", 10, 61, 29, q61_keep, None);
        assert_eq!(momentum(&[l61k.clone()], "k0", 20), 0.0);
        assert!(momentum(&[l61k], "o0", 20) > 0.0);

        // 4. Lapsed flag (review_questions: None, no overturn) -> 0 charge for revealed votes!
        let l_lapsed = make_log("c4", 10, 1, 2, None, None);
        assert_eq!(momentum(&[l_lapsed.clone()], "k0", 20), 0.0);
        assert_eq!(momentum(&[l_lapsed], "o0", 20), 0.0);
    }

    #[test]
    fn a_review_too_short_to_seat_waits_random_or_flagged() {
        let fv = Ballot::default();
        let sched = ReviewSchedule { prelim: REVIEW_PRELIM, stage1_full: REVIEW_PANEL, stage2: REVIEW_PANEL, stage3: REVIEW_PANEL, full_round: REVIEW_PANEL };
        // two eligible reviewers left: random or flagged, it waits, short, and never clears the verdict
        for flagged in [false, true] {
            let o = evaluate_staged_review(&fv, sched, None, [&None, &None, &None], flagged, 2);
            assert_eq!((o.state, o.insufficient_reviewers), (ReviewState::Pending(0), true));
            let o = evaluate_staged_review(&fv, sched, None, [&None, &None, &None], flagged, 3);
            assert_eq!((o.state, o.insufficient_reviewers), (ReviewState::Pending(0), false));
        }
    }

    #[test]
    fn a_review_stage_runs_on_one_clock_from_its_final_roster_and_payment() {
        // drawn at 100, a replacement seated at 120, the panel's payment confirmed at 130, window 30
        let start = review_stage_start(&[100, 100, 120], &[130, 130, 130]);
        assert_eq!(start, 130);
        assert!(commit_in_window(start, 30, 159));
        assert!(!commit_in_window(start, 30, 160));
        assert!(!commit_in_window(start, 30, 129));
        // no payment due (an automatic draw): the roster alone sets the start
        assert_eq!(review_stage_start(&[100, 100, 120], &[]), 120);
        assert!(commit_in_window(120, 30, 149) && !commit_in_window(120, 30, 150));
    }

    #[test]
    fn a_review_stage_reveal_window_follows_the_same_clock() {
        let seats: Vec<String> = vec!["a".into(), "b".into(), "c".into()];
        let mut ch: HashMap<String, u32> = HashMap::new();
        let mut valid: HashMap<String, String> = HashMap::new();
        for (w, h) in [("a", 131), ("b", 159)] {
            ch.insert(w.into(), h);
            valid.insert(w.into(), format!("c{w}"));
        }
        // one seat never commits: reveals open at 130 + 30 and close before 130 + 30 + 6
        let (open, close) = review_reveal_window(130, 30, 6, &seats, &ch, &valid);
        assert_eq!((open, close), (160, 166));
        assert!(165 >= open && 165 < close && !(166 < close) && !(159 >= open));
        // every seat committed: the window opens early, from the stage start
        ch.insert("b".into(), 135);
        ch.insert("c".into(), 140);
        valid.insert("c".into(), "cc".into());
        assert_eq!(review_reveal_window(130, 30, 6, &seats, &ch, &valid), (130, 166));
    }

    #[test]
    fn the_review_schedule_scales_with_the_network_up_to_the_full_one() {
        let p = ReviewSchedule::PROD;
        // a grown network: the full 90 seats
        assert_eq!(ReviewSchedule::scaled(p, 500), p);
        assert_eq!(ReviewSchedule::scaled(p, 113).total_seats(), 90);
        // 40 independent arbitrators: 80% is 32 seats, 3 + 9 more, then 10 and 10
        let s40 = ReviewSchedule::scaled(p, 40);
        assert_eq!((s40.prelim, s40.stage1_full, s40.stage2, s40.stage3), (3, 12, 10, 10));
        assert_eq!((s40.size(REVIEW_BASE), s40.size(REVIEW_BASE + 1), s40.size(REVIEW_BASE + 3)), (3, 9, 10));
        // below 12: only the preliminary
        let s11 = ReviewSchedule::scaled(p, 11);
        assert_eq!((s11.size(REVIEW_BASE), s11.size(REVIEW_BASE + 1), s11.size(REVIEW_BASE + 2)), (3, 0, 0));
        // prototype scale: 15 eligible -> 12 seats; never above a stage's full size
        let q = ReviewSchedule::scaled(ReviewSchedule::PROTO, 15);
        assert_eq!((q.stage1_full, q.stage2, q.stage3), (5, 4, 3));
        // a schedule with no stage past the preliminary: its preliminary is still drawn
        let fv = Ballot::default();
        let o = evaluate_staged_review(&fv, s11, None, [&None, &None, &None], false, 100);
        assert_eq!(o.state, ReviewState::Pending(0));
    }

    #[test]
    fn scaled_review_gates_use_cumulative_scheduled_seats() {
        use crate::wire::{Act, Class};
        let orig = Ballot {
            acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }],
            outcome_achieved: true,
            ..Default::default()
        };
        let alt = Ballot {
            faults: vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: None }],
            ..orig.clone()
        };
        // a round of `n` seats with `a` votes for the alternative fault finding, the rest upholding
        let round = |tag: &str, n: usize, a: usize| StageVotes {
            fee_paid: true,
            committed: true,
            reveals: (0..n).map(|i| (format!("{tag}{i}"), if i < a { alt.clone() } else { orig.clone() })).collect(),
        };
        let run = |sched: ReviewSchedule, v: [Option<usize>; 4]| {
            let p = round("p", sched.prelim, v[0].unwrap_or(0));
            let s1 = v[1].map(|a| round("a", sched.stage1_full - sched.prelim, a));
            let s2 = v[2].map(|a| round("b", sched.stage2, a));
            let s3 = v[3].map(|a| round("c", sched.stage3, a));
            evaluate_staged_review(&orig, sched, Some(&p), [&s1, &s2, &s3], false, 1000).state
        };
        // E=40: 3 + 9, 10, 10. 6 of 12, then 11 of 22 advances to the last round; 10 of 22 does not
        let e40 = ReviewSchedule::scaled(ReviewSchedule::PROD, 40);
        assert_eq!((e40.stage1_full, e40.stage2, e40.stage3), (12, 10, 10));
        assert_eq!(run(e40, [Some(2), Some(4), Some(5), None]), ReviewState::Pending(3));
        assert_eq!(run(e40, [Some(2), Some(4), Some(4), None]), ReviewState::Cleared(2));
        assert_eq!(run(e40, [Some(2), Some(3), None, None]), ReviewState::Cleared(1));
        // E=12: 3 + 2, 2, 2. 3 of 5, 4 of 7, 6 of 9 overturns; one fewer at each gate does not
        let e12 = ReviewSchedule::scaled(ReviewSchedule::PROD, 12);
        assert_eq!((e12.stage1_full, e12.stage2, e12.stage3), (5, 2, 2));
        assert_eq!(run(e12, [Some(2), Some(1), None, None]), ReviewState::Pending(2));
        assert_eq!(run(e12, [Some(2), Some(0), None, None]), ReviewState::Cleared(1));
        assert_eq!(run(e12, [Some(2), Some(1), Some(1), None]), ReviewState::Pending(3));
        assert_eq!(run(e12, [Some(2), Some(1), Some(0), None]), ReviewState::Cleared(2));
        assert!(matches!(run(e12, [Some(2), Some(1), Some(1), Some(2)]), ReviewState::Confirmed(_)));
        assert_eq!(run(e12, [Some(2), Some(1), Some(1), Some(1)]), ReviewState::Cleared(3));
    }

    #[test]
    fn expulsion_needs_eighty_percent_of_a_full_round_at_production_scale() {
        let p = ReviewSchedule::PROD;
        let e29 = ReviewSchedule::scaled(p, 29);
        assert_eq!((e29.total_seats(), e29.expel_min()), (23, 24)); // even unanimous 23 cannot expel
        let e30 = ReviewSchedule::scaled(p, 30);
        assert_eq!((e30.total_seats(), e30.expel_min()), (24, 24)); // unanimous 24 can
        let e40 = ReviewSchedule::scaled(p, 40);
        assert_eq!((e40.total_seats(), e40.expel_min()), (32, 26));
        assert_eq!((p.total_seats(), p.expel_min()), (90, 72));
    }

    #[test]
    fn a_random_review_needs_only_the_next_round_from_those_left() {
        use crate::wire::{Act, Class};
        let orig = Ballot { acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }], outcome_achieved: true, ..Default::default() };
        let alt = Ballot { faults: vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: None }], ..orig.clone() };
        let round = |tag: &str, n: usize, a: usize| StageVotes {
            fee_paid: true,
            committed: true,
            reveals: (0..n).map(|i| (format!("{tag}{i}"), if i < a { alt.clone() } else { orig.clone() })).collect(),
        };
        let sched = ReviewSchedule::PROTO; // 3 + 2, 5, 5
        let p = round("p", 3, 2);
        let s1 = Some(round("a", 2, 1));
        let s2 = Some(round("b", 5, 3));
        // two rounds seated (10 seats), the third needs 5: exactly 5 left is enough, 4 is not
        let left5 = evaluate_staged_review(&orig, sched, Some(&p), [&s1, &s2, &None], false, 5).state;
        assert_eq!(left5, ReviewState::Pending(3));
        let left4 = evaluate_staged_review(&orig, sched, Some(&p), [&s1, &s2, &None], false, 4);
        assert_eq!(left4.state, ReviewState::Pending(3));
        assert!(left4.insufficient_reviewers);
    }

    #[test]
    fn a_missing_vote_that_picks_the_answer_the_next_rounds_vote_on_is_waited_for() {
        // Astra's counterexample (research/arbitration/Missing.lean): 29 of 30 agree on the fault; on the pay
        // 14 say A, 14 say B, one upholds, and one vote is missing. It picks A or B, and with it a pay
        // reversal of 75 of 90 or one of 15 of 90
        use crate::wire::{Act, Class};
        let act = |c: Class| vec![Act { seat: 0, class: c, footage: None }];
        let orig = Ballot { acts: act(Class::Documentation), outcome_achieved: true, ..Default::default() };
        let fault = vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: None }];
        let [a, b, keep] = [Class::Intervention, Class::Present, Class::Documentation].map(|c| Ballot { acts: act(c), faults: fault.clone(), ..orig.clone() });
        let sched = ReviewSchedule { prelim: 0, stage1_full: 30, stage2: 30, stage3: 30, ..REVIEW_FULL };
        let votes = |n: &[(usize, &Ballot)]| {
            let all = n.iter().flat_map(|(n, b)| std::iter::repeat_n((*b).clone(), *n));
            Some(StageVotes { fee_paid: true, committed: true, reveals: all.enumerate().map(|(i, b)| (format!("s{i}"), b)).collect() })
        };
        let decided = |v: &[(usize, &Ballot)]| {
            let missing = 30 - v.iter().map(|x| x.0).sum::<usize>();
            round_decided(&orig, sched, &[None, votes(v), None, None], 1, missing, false, 100)
        };
        assert!(!decided(&[(14, &a), (14, &b), (1, &keep)]));
        assert!(!decided(&[(15, &a), (14, &b)]), "a tie may still go the other way");
        assert!(decided(&[(16, &a), (13, &b)]) && decided(&[(16, &a), (14, &b)]));
        // against every way to fill what is missing: decided exactly when the named answers stay the same
        let name = |v: &[(usize, &Ballot)]| {
            let r = votes(v).unwrap().reveals;
            [best_alternative_for(&orig, &r, fault_key), best_alternative_for(&orig, &r, pay_key)].map(|x| x.map(|y| y.0))
        };
        let new = Ballot { acts: act(Class::None), ..orig.clone() };
        for (x, y) in (0..=27).flat_map(|x| (0..=27 - x).map(move |y| (x, y))) {
            for m in 1..=3 {
                let k = 30 - m - x - y;
                let have = [(x, &a), (y, &b), (k, &keep)];
                let mut names = std::collections::HashSet::new();
                for f in [&a, &b, &keep, &orig, &new].iter().flat_map(|p| [&a, &b, &keep, &orig, &new].map(|q| (*p, q))) {
                    for i in 0..=m {
                        names.insert(name(&[have[0], have[1], have[2], (i, f.0), (m - i, f.1)]));
                    }
                }
                // (an answer nobody can foresee may come first in the order, so a tie with it is open too)
                let ties = x.max(y) == m;
                assert_eq!(decided(&have), names.len() == 1 && !ties, "{x} {y} {k} missing {m}");
            }
        }
    }

    #[test]
    fn a_round_decides_only_when_its_missing_votes_cannot_change_it() {
        use crate::wire::{Act, Class};
        let orig = Ballot { acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }], outcome_achieved: true, ..Default::default() };
        let alt = Ballot { faults: vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: None }], ..orig.clone() };
        let sv = |v: Vec<&Ballot>| StageVotes {
            fee_paid: true,
            committed: true,
            reveals: v.into_iter().enumerate().map(|(i, b)| (format!("s{i}"), b.clone())).collect(),
        };
        let sched = ReviewSchedule::PROTO;
        // preliminary: two upholding, one missing: the missing vote decides unanimity -> undecided
        let rounds = [Some(sv(vec![&orig, &orig])), None, None, None];
        assert!(!round_decided(&orig, sched, &rounds, 0, 1, true, 100));
        // preliminary: one each way, one missing: never unanimous whatever it says -> decided
        let rounds = [Some(sv(vec![&orig, &alt])), None, None, None];
        assert!(round_decided(&orig, sched, &rounds, 0, 1, true, 100));
        // round 1 (5 cumulative): 3 of 5 find another fault, so it goes on whatever the missing seat says.
        // But nobody disputes the pay, and the missing vote could be the one that does: the later rounds
        // would then vote on its answer -> undecided
        let rounds = [Some(sv(vec![&alt, &alt, &orig])), Some(sv(vec![&alt])), None, None];
        assert!(!round_decided(&orig, sched, &rounds, 1, 1, true, 100));
        // with the same three against the pay as well, one vote changes neither answer -> decided
        let both = Ballot { outcome_achieved: false, ..alt.clone() };
        let rounds = [Some(sv(vec![&both, &both, &orig])), Some(sv(vec![&both])), None, None];
        assert!(round_decided(&orig, sched, &rounds, 1, 1, true, 100));
        // a round that ends the review names nobody: 1 of 5 at most either way -> decided
        let rounds = [Some(sv(vec![&orig, &orig, &orig])), Some(sv(vec![&orig])), None, None];
        assert!(round_decided(&orig, sched, &rounds, 1, 1, true, 100));
        // round 1: 1 alt of 3 prelim + 1 alt of 2, one missing: 2 or 3 of 5 -> undecided
        let rounds = [Some(sv(vec![&alt, &orig, &orig])), Some(sv(vec![&alt])), None, None];
        assert!(!round_decided(&orig, sched, &rounds, 1, 1, true, 100));
    }
}
