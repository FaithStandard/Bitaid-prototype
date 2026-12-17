//! The pre-incident stall exit (Specification §3.6 "Stall before incident signing", Appendix B.1
//! "Pre-incident stall leaf").
//!
//! Funding output A (deposit and bounty) gets a fourth leaf: the oracle pool's signature together with
//! exactly a majority, floor(m/2) + 1, of an archivist committee of m keys committed at A's creation.
//! The committee is drawn by block hash, weighted by archival labor, without replacement, and is
//! disjoint from the pool, so neither group can spend A alone. B (the outcome reward) has no such leaf.
//!
//! What the two groups may sign is fixed by [`resolve`]: one of three rows, resolved in order, each
//! with an exact satoshi split. Script enforces only the two signature thresholds; the rows depend on
//! honest replay by at least one group, which is why both replay independently.
use crate::hashes::tagged;
use crate::scripts::{after_height, nums, policy_and, two_keys, KeyPolicy};
use crate::tree::ScriptTree;
use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::XOnlyPublicKey;
use std::collections::HashSet;

/// Leaf index of the stall leaf in output A (after the three ordinary funding leaves).
pub const STALL_LEAF: usize = 3;

/// Committee size m (provisional). Large enough that a majority is not one or two machines, small
/// enough that a witness of floor(m/2)+1 signatures stays cheap.
pub const COMMITTEE_SIZE: usize = 5;

/// Signatures needed from an m-member committee: exactly a majority.
pub fn committee_threshold(m: usize) -> usize {
    m / 2 + 1
}

/// Output A with the stall leaf. Leaves 0..=2 are the ordinary funding leaves of
/// [`crate::outputs::funding_with`]; leaf 3 is the oracle with a committee majority.
pub fn funding_a<C: Verification>(
    secp: &Secp256k1<C>,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
    committee: &[XOnlyPublicKey],
) -> ScriptTree {
    assert!(!committee.is_empty(), "stall committee must not be empty");
    let committee_policy = KeyPolicy::of(committee_threshold(committee.len()), committee.to_vec());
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

/// An archivist eligible for the draw: its key (hex x-only) and its archival labor (the weight).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Eligible {
    pub key: String,
    pub labor: u64,
}

/// Draw the committee for one version of output A.
///
/// The eligible set is frozen before the seed block (the caller's responsibility: pass the set as
/// it stood then). Keys in `exclude` (the pool's members) are never drawn, so the groups are
/// disjoint. Zero-labor archivists are not eligible. The draw is weighted by labor, without
/// replacement, and independent of input order: anyone holding the set and the block hash can
/// redraw it. Fails if fewer than `m` distinct eligible archivists remain.
pub fn draw_committee(
    seed_block_hash: &[u8; 32],
    funding_a: &bitcoin::OutPoint,
    version: u32,
    eligible: &[Eligible],
    exclude: &HashSet<String>,
    m: usize,
) -> Result<Vec<String>, String> {
    let mut seen = HashSet::new();
    let mut pool: Vec<Eligible> = Vec::new();
    for e in eligible {
        if !seen.insert(e.key.clone()) {
            return Err(format!("archivist {} listed twice", short(&e.key)));
        }
        if e.labor > 0 && !exclude.contains(&e.key) {
            pool.push(e.clone());
        }
    }
    if pool.len() < m {
        return Err(format!("only {} eligible archivists outside the pool, {m} needed", pool.len()));
    }
    pool.sort_by(|a, b| a.key.cmp(&b.key));
    let mut out = Vec::with_capacity(m);
    for round in 0..m as u32 {
        let total: u128 = pool.iter().map(|e| e.labor as u128).sum();
        let mut b = seed_block_hash.to_vec();
        b.extend_from_slice(&funding_a.txid[..]);
        b.extend_from_slice(&funding_a.vout.to_le_bytes());
        b.extend_from_slice(&version.to_le_bytes());
        b.extend_from_slice(&round.to_le_bytes());
        let h = tagged("Bitaid/stall-committee/v1", &b);
        let r = u128::from_le_bytes(h[..16].try_into().unwrap()) % total;
        let mut acc = 0u128;
        let idx = pool
            .iter()
            .position(|e| {
                acc += e.labor as u128;
                r < acc
            })
            .expect("r < total");
        out.push(pool.remove(idx).key);
    }
    Ok(out)
}

/// Check a published committee at creation or re-lock: it is the redraw, and disjoint from the pool.
pub fn verify_committee(
    published: &[String],
    seed_block_hash: &[u8; 32],
    funding_a: &bitcoin::OutPoint,
    version: u32,
    eligible: &[Eligible],
    pool: &HashSet<String>,
) -> Result<(), String> {
    if published.iter().any(|k| pool.contains(k)) {
        return Err("stall committee overlaps the oracle pool".into());
    }
    let redraw = draw_committee(seed_block_hash, funding_a, version, eligible, pool, published.len())?;
    if redraw != published {
        return Err("stall committee is not the draw from its seed block".into());
    }
    Ok(())
}

/// What the app shows about the exit at alert time.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    /// A majority of the committee is active and both fallbacks are far enough away.
    Backed,
    /// Too few active committed archivists in the log. The alert keeps ordinary incident
    /// eligibility; an A re-lock is required before the next alert, never during this one.
    CommitteeUnbacked { active: usize, needed: usize },
    /// A's or B's fallback is too close; the wallet-alone leaf could open during the alert.
    FallbackTooClose,
}

/// Backing of the stall exit at `height`. `fallback_a` / `fallback_b` are the two outputs' fallback
/// heights (B absent for a zero reward); `margin` is the 30-day minimum remaining (in blocks).
pub fn backing(
    committee: &[String],
    active: &HashSet<String>,
    height: u32,
    fallback_a: u32,
    fallback_b: Option<u32>,
    margin: u32,
) -> Backing {
    let far = |fb: u32| fb.saturating_sub(height) > margin;
    if !far(fallback_a) || fallback_b.is_some_and(|fb| !far(fb)) {
        return Backing::FallbackTooClose;
    }
    let needed = committee_threshold(committee.len());
    let n_active = committee.iter().filter(|k| active.contains(*k)).count();
    if n_active < needed {
        return Backing::CommitteeUnbacked { active: n_active, needed };
    }
    Backing::Backed
}

/// The facts both groups replay before signing.
#[derive(Clone, Debug, Default)]
pub struct StallFacts {
    /// An incident spend was authorized for this alert (recorded in the log). Excludes any stall spend.
    pub incident_authorized: bool,
    /// The roster deadline frozen in the template has passed.
    pub deadline_passed: bool,
    /// One offending caller-signed reissue (numbered 1 or higher) is proven (see the node's
    /// `verify_active_stall`). One suffices.
    pub active_stall_proven: bool,
    /// The reconstructed winners in reconstructed seat order (§5.2 replay of the signed transcript,
    /// including any wrongly omitted winner; excess applicants are absent).
    pub winners: Vec<String>,
    /// A's two amounts.
    pub deposit: u64,
    pub bounty: u64,
    /// Fixed signing commission published at registration, deducted once from the amount
    /// distributed to responders, never from returned funds.
    pub commission: u64,
    /// Verified, effective pre-incident insurer authorizations for A-category layer 0 (sum of
    /// authorized amounts whose sources are confirmed unspent). Only counted on an active stall.
    pub insurer_layer0: u64,
    /// The troll-tier cap on the insurer draw (§4, §11.3).
    pub troll_cap: u64,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StallRow {
    /// No eligible winners: both caller amounts back to the wallet; no insurer draw or commission.
    NoWinners,
    /// A proven offending reissue: bounty and forfeited deposit to the winners, plus the capped
    /// layer-0 insurer draw in its own child.
    ActiveStall,
    /// Deadline passed without an accepted roster or proof: bounty to the winners, deposit returned.
    Silence,
}

/// One terminal decision. Amounts are exact; the transactions pay no fee of their own (v3 + anchor).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct StallPlan {
    pub row: StallRow,
    /// From A: (winner, sats), in reconstructed seat order.
    pub from_a: Vec<(String, u64)>,
    /// From A back to the caller's wallet.
    pub to_wallet: u64,
    /// From A to the signers (once).
    pub commission: u64,
    /// From the insurer's protected parent, in its child: (winner, sats). No commission.
    pub from_insurer: Vec<(String, u64)>,
    /// B is released from the alert hold on final closure, never spent through A.
    pub release_b: bool,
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
        .collect()
}

/// Resolve the rows in order. `Ok(None)` means pending (nothing may be signed yet); an unavailable
/// quorum also leaves the exit pending, which is the signers' concern, not this function's.
pub fn resolve(f: &StallFacts) -> Result<Option<StallPlan>, String> {
    if f.incident_authorized {
        return Err("an incident spend is authorized for this alert; never both".into());
    }
    let mut seen = HashSet::new();
    if f.winners.iter().any(|w| !seen.insert(w)) {
        return Err("a winner is listed twice".into());
    }
    let a_total = f.deposit.checked_add(f.bounty).ok_or("A amounts overflow")?;
    // An active stall needs a winner by construction (the omitted accept is one), so an empty
    // winner list falls to the first row.
    if f.winners.is_empty() {
        if !(f.deadline_passed || f.active_stall_proven) {
            return Ok(None);
        }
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
        let commission = f.commission.min(a_total);
        let insurer = f.insurer_layer0.min(f.troll_cap);
        return Ok(Some(StallPlan {
            row: StallRow::ActiveStall,
            from_a: split_equal(&f.winners, a_total - commission),
            to_wallet: 0,
            commission,
            from_insurer: if insurer > 0 { split_equal(&f.winners, insurer) } else { Vec::new() },
            release_b: true,
        }));
    }
    if f.deadline_passed {
        let commission = f.commission.min(f.bounty);
        return Ok(Some(StallPlan {
            row: StallRow::Silence,
            from_a: split_equal(&f.winners, f.bounty - commission),
            to_wallet: f.deposit,
            commission,
            from_insurer: Vec::new(),
            release_b: true,
        }));
    }
    Ok(None)
}

fn short(k: &str) -> &str {
    &k[..8.min(k.len())]
}
