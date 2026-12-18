//! The pre-incident stall exit (Specification §3.6 "Stall before incident signing", Appendix B.1
//! "Pre-incident stall leaf").
//!
//! Funding output A (deposit and bounty) gets a fourth leaf: the oracle pool's signature together with
//! exactly a majority, 3, of an archivist committee of 5 keys committed at A's creation. The committee
//! is drawn by a future block hash, weighted by archival labor, without replacement, from archivists
//! active at the seed height, and is disjoint from the pool, so neither group can spend A alone. B (the
//! outcome reward) has no such leaf.
//!
//! The draw cannot depend on A's own outpoint (A's txid commits to the committee). So the caller first
//! anchors a [`DrawRequest`] naming a stable funding identity (the confirmed input that will fund A,
//! or the preceding A for a re-lock), the version, A's intended output index, the caller and pool,
//! the frozen eligibility root and a future seed height. One request per identity and version
//! ([`DrawLog`]); the committee follows from the request hash and the seed block; A is built; and
//! [`bind_output`] then binds the actual new outpoint to the request and checks its script.
//!
//! What the two groups may sign is fixed by [`resolve`]: one of three rows, resolved in order, each
//! with an exact satoshi split, recorded once per funding version in a [`TerminalLog`].
use crate::hashes::tagged;
use crate::scripts::{after_height, nums, policy_and, two_keys, KeyPolicy};
use crate::tree::ScriptTree;
use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::{OutPoint, ScriptBuf, Transaction, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};

/// Leaf index of the stall leaf in output A (after the three ordinary funding leaves).
pub const STALL_LEAF: usize = 3;
/// Committee size m, fixed for this version: no caller selection or shrinking.
pub const COMMITTEE_SIZE: usize = 5;
/// Signatures the leaf takes: exactly a majority of m.
pub const THRESHOLD: usize = COMMITTEE_SIZE / 2 + 1;
/// Correction rounds owed before a reissue can be an offence (template `stall_corrections`).
pub const CORRECTIONS: u8 = 2;
/// Provisional freshness window for archivist availability (inclusive), in blocks.
pub const ACTIVITY_WINDOW: u32 = 144;

/// Provisional roster deadline: three joining windows plus two minutes (180 s for a 20 s window),
/// started once at the first valid acceptance and never restarted.
pub fn deadline_secs(joining_window_secs: u32) -> u32 {
    3 * joining_window_secs + 120
}

/// Parse and check a committee: exactly five distinct canonical x-only keys, none of them a pool key.
pub fn committee_keys(keys: &[String], pool: &HashSet<String>) -> Result<Vec<XOnlyPublicKey>, String> {
    if keys.len() != COMMITTEE_SIZE {
        return Err(format!("stall committee has {} keys, {COMMITTEE_SIZE} required", keys.len()));
    }
    let mut seen = HashSet::new();
    let mut out = Vec::with_capacity(keys.len());
    for k in keys {
        let x = canonical_key(k)?;
        if !seen.insert(k.clone()) {
            return Err(format!("archivist {} repeated in the committee", short(k)));
        }
        if pool.contains(k) {
            return Err("stall committee overlaps the oracle pool".into());
        }
        out.push(x);
    }
    Ok(out)
}

fn canonical_key(k: &str) -> Result<XOnlyPublicKey, String> {
    let b = hex::decode(k).map_err(|_| format!("key {} is not hex", short(k)))?;
    let x = XOnlyPublicKey::from_slice(&b).map_err(|_| format!("key {} is not an x-only key", short(k)))?;
    if hex::encode(x.serialize()) != k {
        return Err(format!("key {} is not canonical lowercase hex", short(k)));
    }
    Ok(x)
}

/// Output A with the stall leaf. Leaves 0..=2 are the ordinary funding leaves of
/// [`crate::outputs::funding_with`]; leaf 3 is the oracle with exactly 3 of the 5 committee keys.
pub fn funding_a<C: Verification>(
    secp: &Secp256k1<C>,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
    committee: &[XOnlyPublicKey],
) -> ScriptTree {
    assert_eq!(committee.len(), COMMITTEE_SIZE, "stall committee must have {COMMITTEE_SIZE} keys");
    let committee_policy = KeyPolicy::of(THRESHOLD, committee.to_vec());
    ScriptTree::new(
        secp,
        nums(),
        vec![
            two_keys(wallet, oracle),
            policy_and(scoped, oracle),
            after_height(fallback_height, wallet),
            policy_and(&committee_policy, oracle),
        ],
    )
}

// ------------------------------------------------------------------ activity and eligibility

/// An archivist's standing in the common log.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ArchivistStatus {
    pub key: String,
    pub registered: bool,
    pub bonded: bool,
    pub exited: bool,
    pub suspended: bool,
    /// Relevant archival labor: the draw weight. Historical labor alone does not make one active.
    pub labor: u64,
    /// Height of the latest logged availability record; `None` means unknown, never affirmative.
    pub last_available: Option<u32>,
}

/// Active at `height`: registered, bonded, not exited or suspended, positive labor, and logged
/// availability within the last [`ACTIVITY_WINDOW`] blocks (inclusive).
pub fn is_active(s: &ArchivistStatus, height: u32) -> bool {
    s.registered
        && s.bonded
        && !s.exited
        && !s.suspended
        && s.labor > 0
        && s.last_available.is_some_and(|h| h <= height && height - h <= ACTIVITY_WINDOW)
}

/// An archivist eligible for the draw: its key (canonical hex x-only) and its labor (the weight).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct Eligible {
    pub key: String,
    pub labor: u64,
}

/// The eligible set frozen for a seed height: archivists active at `seed_height - 1`, minus the pool,
/// sorted by key.
pub fn eligible_at(statuses: &[ArchivistStatus], seed_height: u32, pool: &HashSet<String>) -> Vec<Eligible> {
    let h = seed_height.saturating_sub(1);
    let mut v: Vec<Eligible> = statuses
        .iter()
        .filter(|s| is_active(s, h) && !pool.contains(&s.key))
        .map(|s| Eligible { key: s.key.clone(), labor: s.labor })
        .collect();
    v.sort_by(|a, b| a.key.cmp(&b.key));
    v.dedup_by(|a, b| a.key == b.key);
    v
}

/// Commitment to a frozen eligible set (order-free: sorted by key before hashing).
pub fn eligibility_root(eligible: &[Eligible]) -> [u8; 32] {
    let mut v: Vec<&Eligible> = eligible.iter().collect();
    v.sort_by(|a, b| a.key.cmp(&b.key));
    let mut b = Vec::new();
    for e in v {
        b.extend_from_slice(e.key.as_bytes());
        b.push(b':');
        b.extend_from_slice(&e.labor.to_le_bytes());
        b.push(b';');
    }
    tagged("Bitaid/stall-eligibility/v1", &b)
}

// ------------------------------------------------------------------ the draw request

/// Anchored before the seed block. Everything that could reroll the draw is fixed here.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DrawRequest {
    /// "regtest", "signet", "main", …
    pub chain: String,
    /// Stable funding identity: the confirmed input that will fund A (creation) or the preceding A
    /// (re-lock). A must spend it.
    #[serde(with = "outpoint_text")]
    pub funding_identity: OutPoint,
    /// 0 at creation, +1 per re-lock.
    pub version: u32,
    /// A's position in the transaction that spends the funding identity.
    pub output_index: u32,
    /// Caller identity key (hex x-only).
    pub caller: String,
    /// Pool identity keys (hex x-only), excluded from the draw.
    pub pool: Vec<String>,
    /// [`eligibility_root`] of the set frozen at `seed_height - 1`.
    pub eligibility_root: [u8; 32],
    /// The future block whose hash seeds the draw.
    pub seed_height: u32,
}

impl DrawRequest {
    pub fn hash(&self) -> [u8; 32] {
        let mut pool = self.pool.clone();
        pool.sort();
        let mut b = Vec::new();
        for part in [self.chain.as_bytes(), self.caller.as_bytes()] {
            b.extend_from_slice(&(part.len() as u32).to_le_bytes());
            b.extend_from_slice(part);
        }
        b.extend_from_slice(&self.funding_identity.txid[..]);
        b.extend_from_slice(&self.funding_identity.vout.to_le_bytes());
        b.extend_from_slice(&self.version.to_le_bytes());
        b.extend_from_slice(&self.output_index.to_le_bytes());
        b.extend_from_slice(&(pool.len() as u32).to_le_bytes());
        for k in &pool {
            b.extend_from_slice(k.as_bytes());
        }
        b.extend_from_slice(&self.eligibility_root);
        b.extend_from_slice(&self.seed_height.to_le_bytes());
        tagged("Bitaid/stall-draw-request/v1", &b)
    }
}

/// One outstanding draw per funding identity and version. A request is anchored at a height
/// strictly before its seed height; a second, different request for the same identity and version
/// is refused (no rerolling by nonce, output index or seed height). Re-anchoring the same request is
/// idempotent.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct DrawLog {
    by_identity: BTreeMap<String, DrawRequest>,
}

impl DrawLog {
    fn key(r: &DrawRequest) -> String {
        format!("{}:{}:{}", r.chain, r.funding_identity, r.version)
    }
    pub fn anchor(&mut self, r: &DrawRequest, anchored_at: u32) -> Result<(), String> {
        if r.seed_height <= anchored_at {
            return Err("seed height must be after the request is anchored".into());
        }
        match self.by_identity.get(&Self::key(r)) {
            Some(prev) if prev == r => Ok(()),
            Some(_) => Err("a different draw request is already anchored for this funding identity and version".into()),
            None => {
                self.by_identity.insert(Self::key(r), r.clone());
                Ok(())
            }
        }
    }
    pub fn get(&self, chain: &str, identity: &OutPoint, version: u32) -> Option<&DrawRequest> {
        self.by_identity.get(&format!("{chain}:{identity}:{version}"))
    }
}

/// Draw the committee for an anchored request: weighted by labor, without replacement, seeded by
/// the request hash and the seed block, disjoint from the pool. `eligible` must match the request's
/// root; its keys must be canonical, distinct and of positive labor. Fails (no stall backing) if
/// fewer than five can be drawn.
pub fn draw_committee(req: &DrawRequest, seed_block_hash: &[u8; 32], eligible: &[Eligible]) -> Result<Vec<String>, String> {
    if eligibility_root(eligible) != req.eligibility_root {
        return Err("eligible set does not match the request's eligibility root".into());
    }
    let pool: HashSet<&String> = req.pool.iter().collect();
    let mut seen = HashSet::new();
    let mut cands: Vec<Eligible> = Vec::new();
    for e in eligible {
        canonical_key(&e.key)?;
        if !seen.insert(e.key.clone()) {
            return Err(format!("archivist {} listed twice", short(&e.key)));
        }
        if e.labor == 0 {
            return Err(format!("archivist {} has no labor and is not eligible", short(&e.key)));
        }
        if !pool.contains(&e.key) {
            cands.push(e.clone());
        }
    }
    if cands.len() < COMMITTEE_SIZE {
        return Err(format!("only {} eligible archivists outside the pool, {COMMITTEE_SIZE} needed", cands.len()));
    }
    cands.sort_by(|a, b| a.key.cmp(&b.key));
    let rh = req.hash();
    let mut out = Vec::with_capacity(COMMITTEE_SIZE);
    for round in 0..COMMITTEE_SIZE as u32 {
        let total: u128 = cands.iter().map(|e| e.labor as u128).sum();
        let mut b = rh.to_vec();
        b.extend_from_slice(seed_block_hash);
        b.extend_from_slice(&round.to_le_bytes());
        let h = tagged("Bitaid/stall-committee/v1", &b);
        let r = u128::from_le_bytes(h[..16].try_into().unwrap()) % total;
        let mut acc = 0u128;
        let idx = cands
            .iter()
            .position(|e| {
                acc += e.labor as u128;
                r < acc
            })
            .expect("r < total");
        out.push(cands.remove(idx).key);
    }
    Ok(out)
}

/// Bind the actual new A to its anchored request: `tx` spends the funding identity, and its output
/// at the request's index pays exactly `a_spk` (A rebuilt from the drawn committee). Returns A's
/// actual outpoint, which downstream authorizations must use.
pub fn bind_output(req: &DrawRequest, tx: &Transaction, a_spk: &ScriptBuf) -> Result<OutPoint, String> {
    if !tx.input.iter().any(|i| i.previous_output == req.funding_identity) {
        return Err("A's transaction does not spend the request's funding identity".into());
    }
    let out = tx
        .output
        .get(req.output_index as usize)
        .ok_or("A's transaction has no output at the request's index")?;
    if &out.script_pubkey != a_spk {
        return Err("A's output script is not the one built from the drawn committee".into());
    }
    Ok(OutPoint { txid: tx.compute_txid(), vout: req.output_index })
}

/// Full check of a published A at creation or re-lock: redraw from the anchored request, rebuild A
/// with the published keys, and bind the transaction.
#[allow(clippy::too_many_arguments)]
pub fn verify_a<C: Verification>(
    secp: &Secp256k1<C>,
    log: &DrawLog,
    req: &DrawRequest,
    seed_block_hash: &[u8; 32],
    eligible: &[Eligible],
    published: &[String],
    tx: &Transaction,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> Result<OutPoint, String> {
    if log.get(&req.chain, &req.funding_identity, req.version) != Some(req) {
        return Err("draw request is not the one anchored for this funding identity and version".into());
    }
    let pool: HashSet<String> = req.pool.iter().cloned().collect();
    let keys = committee_keys(published, &pool)?;
    if draw_committee(req, seed_block_hash, eligible)? != published {
        return Err("stall committee is not the draw from its anchored request and seed block".into());
    }
    let a = funding_a(secp, wallet, scoped, oracle, fallback_height, &keys);
    bind_output(req, tx, &a.script_pubkey())
}

// ------------------------------------------------------------------ backing at alert time

/// What the app shows about the exit at alert time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    /// At least three committed archivists are active and both fallbacks are far enough away.
    Backed,
    /// Fewer than three committed archivists active (missing data counts as inactive). The alert keeps
    /// ordinary incident eligibility; an A re-lock is required before the next alert, never during this one.
    CommitteeUnbacked { active: usize, needed: usize },
    /// A's or B's fallback is too close: an ordinary backing failure, separate from the committee.
    FallbackTooClose,
}

/// Backing of the stall exit at `height`, rechecking the committed keys against the log.
pub fn backing(
    committee: &[String],
    statuses: &[ArchivistStatus],
    height: u32,
    fallback_a: u32,
    fallback_b: Option<u32>,
    margin: u32,
) -> Backing {
    let far = |fb: u32| fb.saturating_sub(height) > margin;
    if !far(fallback_a) || fallback_b.is_some_and(|fb| !far(fb)) {
        return Backing::FallbackTooClose;
    }
    let active = committee
        .iter()
        .filter(|k| statuses.iter().any(|s| &s.key == *k && is_active(s, height)))
        .count();
    if active < THRESHOLD {
        return Backing::CommitteeUnbacked { active, needed: THRESHOLD };
    }
    Backing::Backed
}

// ------------------------------------------------------------------ economics and the rows

/// Refuse an uneconomic template up front: the commission is at most the bounty, and with every seat
/// filled each winner's share of the bounty after the commission is at least dust.
pub fn check_economics(bounty: u64, commission: u64, max_seats: usize, dust: u64) -> Result<(), String> {
    if max_seats == 0 {
        return Err("no seats".into());
    }
    if commission > bounty {
        return Err(format!("signing commission {commission} exceeds the bounty {bounty}"));
    }
    let per = (bounty - commission) / max_seats as u64;
    if per < dust {
        return Err(format!("with {max_seats} winners each gets {per} sats after the commission, below dust {dust}"));
    }
    Ok(())
}

/// The facts both groups replay before signing.
#[derive(Clone, Debug, Default)]
pub struct StallFacts {
    /// An incident spend is authorized for this alert. Excludes any stall spend.
    pub incident_authorized: bool,
    /// A roster was accepted and is awaiting pool signing. That is not silence and not a stall.
    pub accepted_roster: bool,
    /// Ordinary intake has closed and the full transcript and winners are fixed.
    pub intake_closed: bool,
    /// Expiry of the roster deadline, proven by replayable pool quorum evidence (never a local timer).
    pub deadline_passed: bool,
    /// One offending caller-signed reissue (numbered 1 or higher) is proven. One suffices.
    pub active_stall_proven: bool,
    /// The reconstructed winners in reconstructed seat order (excess applicants absent).
    pub winners: Vec<String>,
    /// Seats in the template; more winners than this is a contradictory input.
    pub max_seats: usize,
    pub deposit: u64,
    pub bounty: u64,
    /// Fixed signing commission accepted at registration (0 in dev). Charged once, capped by the bounty.
    pub commission: u64,
    /// Verified, effective pre-incident insurer authorizations (sum), only on an active stall.
    pub insurer_layer0: u64,
    /// The troll-tier cap on the insurer draw.
    pub troll_cap: u64,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum StallRow {
    NoWinners,
    ActiveStall,
    Silence,
}

/// One terminal decision. Amounts are exact; zero amounts are omitted from transactions.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallPlan {
    pub row: StallRow,
    /// From A: (winner, sats), in reconstructed seat order.
    pub from_a: Vec<(String, u64)>,
    /// From A back to the caller's wallet.
    pub to_wallet: u64,
    /// From A to the signers' bound destination (once).
    pub commission: u64,
    /// From the insurer's protected parent, in its child: (winner, sats). No commission.
    pub from_insurer: Vec<(String, u64)>,
    /// B is released from the alert hold on final closure, never spent through A.
    pub release_b: bool,
}

impl StallPlan {
    /// The plan's identity, for the terminal log.
    pub fn digest(&self) -> [u8; 32] {
        tagged("Bitaid/stall-plan/v1", &serde_json::to_vec(self).expect("plan serializes"))
    }
}

/// Split `net` equally among `winners`, odd satoshis to the first in seat order.
pub fn split_equal(winners: &[String], net: u64) -> Vec<(String, u64)> {
    if winners.is_empty() {
        return Vec::new();
    }
    let n = winners.len() as u64;
    let (each, odd) = (net / n, net % n);
    winners
        .iter()
        .enumerate()
        .map(|(i, w)| (w.clone(), each + u64::from((i as u64) < odd)))
        .filter(|(_, v)| *v > 0)
        .collect()
}

/// Resolve the rows in order. `Ok(None)` means pending: nothing may be signed yet.
pub fn resolve(f: &StallFacts) -> Result<Option<StallPlan>, String> {
    if f.incident_authorized {
        return Err("an incident spend is authorized for this alert; never both".into());
    }
    let mut seen = HashSet::new();
    if f.winners.iter().any(|w| !seen.insert(w)) {
        return Err("a winner is listed twice".into());
    }
    if f.max_seats == 0 || f.winners.len() > f.max_seats {
        return Err(format!("{} winners for {} seats", f.winners.len(), f.max_seats));
    }
    if f.commission > f.bounty {
        return Err("signing commission exceeds the bounty".into());
    }
    if f.active_stall_proven && f.winners.is_empty() {
        return Err("an active stall implies an eligible applicant, so winners cannot be empty".into());
    }
    if f.accepted_roster {
        return Ok(None); // awaiting pool signing: neither silence nor a stall
    }
    let a_total = f.deposit.checked_add(f.bounty).ok_or("A amounts overflow")?;
    if f.active_stall_proven && f.intake_closed {
        let insurer = f.insurer_layer0.min(f.troll_cap);
        return Ok(Some(StallPlan {
            row: StallRow::ActiveStall,
            from_a: split_equal(&f.winners, a_total - f.commission),
            to_wallet: 0,
            commission: f.commission,
            from_insurer: split_equal(&f.winners, insurer),
            release_b: true,
        }));
    }
    if !f.deadline_passed {
        return Ok(None);
    }
    if f.winners.is_empty() {
        return Ok(Some(StallPlan {
            row: StallRow::NoWinners,
            from_a: Vec::new(),
            to_wallet: a_total,
            commission: 0,
            from_insurer: Vec::new(),
            release_b: true,
        }));
    }
    if f.active_stall_proven {
        // proven but intake never closed by the deadline: the transcript is fixed now
        let insurer = f.insurer_layer0.min(f.troll_cap);
        return Ok(Some(StallPlan {
            row: StallRow::ActiveStall,
            from_a: split_equal(&f.winners, a_total - f.commission),
            to_wallet: 0,
            commission: f.commission,
            from_insurer: split_equal(&f.winners, insurer),
            release_b: true,
        }));
    }
    Ok(Some(StallPlan {
        row: StallRow::Silence,
        from_a: split_equal(&f.winners, f.bounty - f.commission),
        to_wallet: f.deposit,
        commission: f.commission,
        from_insurer: Vec::new(),
        release_b: true,
    }))
}

// ------------------------------------------------------------------ the terminal record

/// The one terminal authorization per funding version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminal {
    Incident { txid: String },
    Stall { plan: String },
}

/// Durable record of terminal authorizations, written atomically (temp file + rename) before any
/// signature is released. Re-recording the same decision is idempotent (a restart replays it);
/// a conflicting path for the same funding version is refused.
#[derive(Debug)]
pub struct TerminalLog {
    path: std::path::PathBuf,
    map: BTreeMap<String, Terminal>,
}

impl TerminalLog {
    pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, String> {
        let path = path.into();
        let map = match std::fs::read(&path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("terminal log: {e}"))?,
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => BTreeMap::new(),
            Err(e) => return Err(format!("terminal log: {e}")),
        };
        Ok(Self { path, map })
    }
    fn key(funding_a: &OutPoint, version: u32) -> String {
        format!("{funding_a}#{version}")
    }
    pub fn get(&self, funding_a: &OutPoint, version: u32) -> Option<&Terminal> {
        self.map.get(&Self::key(funding_a, version))
    }
    /// Record `t` for this funding version, or confirm it was already recorded. Only after this
    /// returns Ok may the caller release signatures.
    pub fn authorize(&mut self, funding_a: &OutPoint, version: u32, t: Terminal) -> Result<(), String> {
        let k = Self::key(funding_a, version);
        match self.map.get(&k) {
            Some(prev) if *prev == t => return Ok(()),
            Some(prev) => return Err(format!("funding version already terminally authorized: {prev:?}")),
            None => {}
        }
        self.map.insert(k.clone(), t);
        let bytes = serde_json::to_vec_pretty(&self.map).expect("log serializes");
        let tmp = self.path.with_extension("tmp");
        let res = std::fs::write(&tmp, &bytes)
            .and_then(|_| std::fs::File::open(&tmp).and_then(|f| f.sync_all()))
            .and_then(|_| std::fs::rename(&tmp, &self.path));
        if let Err(e) = res {
            self.map.remove(&k);
            return Err(format!("terminal log not written: {e}"));
        }
        Ok(())
    }
}

mod outpoint_text {
    use bitcoin::OutPoint;
    use serde::{Deserialize, Deserializer, Serializer};
    pub fn serialize<S: Serializer>(o: &OutPoint, s: S) -> Result<S::Ok, S::Error> {
        s.serialize_str(&o.to_string())
    }
    pub fn deserialize<'de, D: Deserializer<'de>>(d: D) -> Result<OutPoint, D::Error> {
        String::deserialize(d)?.parse().map_err(serde::de::Error::custom)
    }
}

fn short(k: &str) -> &str {
    &k[..8.min(k.len())]
}
