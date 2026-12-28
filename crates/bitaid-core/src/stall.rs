//! The pre-incident stall exit (Specification §3.6 "Stall before incident signing", Appendix B.1
//! "Pre-incident stall leaf"), with two doors (FaithStandard's decision, 2026-12-18).
//!
//! Funding output A (deposit and bounty) gets two more leaves, either of which pays the stall
//! distribution:
//! - the **preferred door**: the pool's preferred key alone, a FROST group key of the same pool at
//!   [`preferred_threshold`] (⌈3N/4⌉ of the effective pool N at key generation);
//! - the **fallback door**: the pool's ordinary key ([`ordinary_threshold`], ⌊N/2⌋+1) together with
//!   exactly a majority, 3, of an archivist committee of 5 keys committed at A's creation, drawn from the
//!   senior cohort ([`senior_eligible`]) by a future block hash, weighted by archival labor, without
//!   replacement, and disjoint from the pool.
//!
//! Honest software tries the preferred door first and releases fallback signatures only after a
//! logged failed attempt or timeout, for the identical unsigned transaction ([`Terminal::Stall`]
//! binds it). Both leaves are valid on chain at once; which one a spend used is public
//! ([`door_of`]). B (the outcome reward) has no stall route.
//!
//! The draw cannot depend on A's own outpoint (A's txid commits to the committee). So the caller first
//! anchors a [`DrawRequest`] at height H naming a stable funding identity (the confirmed input that
//! will fund A, or the preceding A for a re-lock), the version (0, or one past the preceding A's, as
//! the funding history says), A's intended output index, the caller and pool, and the root of the
//! eligible set frozen from the completed snapshot at H. The seed is always block H+1, so a status
//! change after H cannot invalidate the root. One request per funding identity ([`DrawLog`]); the
//! committee follows from the request hash and the canonical seed header; A is built; and
//! [`verify_a`] binds the actual new outpoint, checking the script, the amount and the pool.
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

/// Leaf index of the fallback door in output A: ordinary pool key plus 3 of 5 archivists.
pub const STALL_LEAF: usize = 3;
/// Leaf index of the preferred door in output A: the pool's preferred key alone.
pub const PREFERRED_LEAF: usize = 4;

/// Preferred co-signing threshold for an effective pool of `n` members at key generation: ⌈3n/4⌉.
/// A ratio of the pool as it stands at each rotation, never a fixed size (80% at n = 5, → 75%).
pub fn preferred_threshold(n: usize) -> usize {
    (3 * n).div_ceil(4)
}

/// Ordinary co-signing threshold for an effective pool of `n`: a strict majority, ⌊n/2⌋ + 1.
pub fn ordinary_threshold(n: usize) -> usize {
    n / 2 + 1
}

/// Blocks between the senior cohort snapshot and the draw's anchor height (about 90 days).
pub const SENIOR_LAG: u32 = 12_960;
/// Committee size m, fixed for this version: no caller selection or shrinking.
pub const COMMITTEE_SIZE: usize = 5;
/// Signatures the leaf takes: half of m, rounded up (FaithStandard: a few senior archivists offline
/// or refusing cannot stall it; 3 of 5).
pub const THRESHOLD: usize = COMMITTEE_SIZE.div_ceil(2);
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

/// Output A with both stall doors. Leaves 0..=2 are the ordinary funding leaves of
/// [`crate::outputs::funding_with`] (ordinary key `oracle`); leaf 3 is the fallback door (ordinary key
/// with exactly 3 of the 5 committee keys); leaf 4 is the preferred door (`preferred` alone).
pub fn funding_a<C: Verification>(
    secp: &Secp256k1<C>,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    fallback_height: u32,
    committee: &[XOnlyPublicKey],
) -> ScriptTree {
    assert_ne!(oracle, preferred, "the preferred key is a separate group key");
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
            crate::scripts::single_key(preferred),
        ],
    )
}

/// Which door spent a stall output.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Door {
    Preferred,
    Fallback,
}

/// Classify a confirmed spend of output A by its revealed script (BIP 341). The leaf script is the
/// second-to-last witness item, or third-to-last when an annex (a last item starting 0x50, with at
/// least two items before it) is present. `None` for any other route (ordinary leaves, recovery,
/// unrelated spends), for a key-path or malformed witness, and for an A without the two doors (legacy
/// layout): the caller dispatches by the registered output type and version first.
pub fn door_of(a: &ScriptTree, witness: &bitcoin::Witness) -> Option<Door> {
    if a.scripts.len() <= PREFERRED_LEAF {
        return None; // not a two-door A
    }
    let mut n = witness.len();
    if n >= 3 && witness.last().is_some_and(|l| l.first() == Some(&0x50)) {
        n -= 1; // drop the annex
    }
    if n < 2 {
        return None;
    }
    let script = witness.nth(n - 2)?;
    if script == a.scripts[PREFERRED_LEAF].as_bytes() {
        Some(Door::Preferred)
    } else if script == a.scripts[STALL_LEAF].as_bytes() {
        Some(Door::Fallback)
    } else {
        None
    }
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

/// The eligible set frozen from the completed snapshot at `snapshot_height` (the request's anchor
/// height H): archivists active at H, minus the pool, sorted by key. `statuses` must be the log's
/// state as of H; later changes belong to the next request, and liveness is rechecked at alert time.
pub fn eligible_at(statuses: &[ArchivistStatus], snapshot_height: u32, pool: &HashSet<String>) -> Vec<Eligible> {
    let h = snapshot_height;
    let mut v: Vec<Eligible> = statuses
        .iter()
        .filter(|s| is_active(s, h) && !pool.contains(&s.key))
        .map(|s| Eligible { key: s.key.clone(), labor: s.labor })
        .collect();
    v.sort_by(|a, b| a.key.cmp(&b.key));
    v.dedup_by(|a, b| a.key == b.key);
    v
}

/// The senior archivist set for a draw anchored at H (§3.6 / B.1, FaithStandard 2026-12-18).
///
/// - The cohort is the archivist population at `H − SENIOR_LAG` (`cohort`, the log's state then). It
///   qualifies with **substantial** seasoned labor: at or above the labor of the cohort member at the
///   one-third point, so the senior set holds the top two-thirds of the cohort (the §8.3 ⅔ invariant,
///   provisional until a cell-scoped base-slot standard is fixed). A flood of identities after the
///   cohort height cannot lower this bar: the bar is computed from the cohort alone.
/// - A senior must also be eligible and live now (`now`, the log's state at H; [`is_active`]).
/// - The pool is excluded. The draw weight is the current labor.
///
/// Returns the eligible set sorted by key; empty if the cohort has no qualifying member.
pub fn senior_eligible(
    cohort: &[ArchivistStatus],
    cohort_height: u32,
    now: &[ArchivistStatus],
    height: u32,
    pool: &HashSet<String>,
) -> Vec<Eligible> {
    let mut labors: Vec<u64> = cohort
        .iter()
        .filter(|s| s.registered && s.bonded && !s.exited && !s.suspended && s.labor > 0)
        .filter(|s| s.last_available.is_some_and(|h| h <= cohort_height))
        .map(|s| s.labor)
        .collect();
    if labors.is_empty() {
        return Vec::new();
    }
    labors.sort_unstable();
    let bar = labors[labors.len() / 3];
    let qualified: HashSet<&str> = cohort
        .iter()
        .filter(|s| s.registered && s.bonded && !s.exited && !s.suspended && s.labor >= bar)
        .filter(|s| s.last_available.is_some_and(|h| h <= cohort_height))
        .map(|s| s.key.as_str())
        .collect();
    let mut v: Vec<Eligible> = now
        .iter()
        .filter(|s| qualified.contains(s.key.as_str()) && is_active(s, height) && !pool.contains(&s.key))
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
    /// The completed snapshot height H at which eligibility is frozen and the request is anchored.
    pub snapshot_height: u32,
    /// The senior cohort height, always `snapshot_height − SENIOR_LAG`.
    pub cohort_height: u32,
    /// [`eligibility_root`] of the set frozen at `snapshot_height`.
    pub eligibility_root: [u8; 32],
    /// The block whose hash seeds the draw: always `snapshot_height + 1`.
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
        b.extend_from_slice(&self.snapshot_height.to_le_bytes());
        b.extend_from_slice(&self.cohort_height.to_le_bytes());
        b.extend_from_slice(&self.eligibility_root);
        b.extend_from_slice(&self.seed_height.to_le_bytes());
        tagged("Bitaid/stall-draw-request/v1", &b)
    }
}

/// The funding history and its draw requests.
///
/// - One request per funding identity, ever: no second request under another version, seed, output
///   index or caller (no rerolls). Re-anchoring the identical request is idempotent.
/// - The request is anchored at its snapshot height H and seeded by H+1.
/// - Version 0 only for an identity that is not itself a bound A; version v > 0 only when the identity
///   is the A bound at version v-1. So versions follow the funding history, not the caller.
#[derive(Clone, Debug, Default)]
pub struct DrawLog {
    by_identity: BTreeMap<String, DrawRequest>,
    /// Bound A outpoints -> their version.
    bound: BTreeMap<String, u32>,
}

impl DrawLog {
    fn key(chain: &str, identity: &OutPoint) -> String {
        format!("{chain}:{identity}")
    }
    pub fn anchor(&mut self, r: &DrawRequest, anchored_at: u32) -> Result<(), String> {
        if r.snapshot_height != anchored_at {
            return Err("eligibility must be frozen at the anchor height".into());
        }
        if r.seed_height != r.snapshot_height + 1 {
            return Err("the seed block must be the one after the anchor".into());
        }
        if r.cohort_height != r.snapshot_height.saturating_sub(SENIOR_LAG) || r.snapshot_height < SENIOR_LAG {
            return Err(format!("the senior cohort must be frozen {SENIOR_LAG} blocks before the anchor"));
        }
        let k = Self::key(&r.chain, &r.funding_identity);
        match self.by_identity.get(&k) {
            Some(prev) if prev == r => return Ok(()),
            Some(_) => return Err("a draw request is already anchored for this funding identity".into()),
            None => {}
        }
        let prior = self.bound.get(&k).copied();
        match (r.version, prior) {
            (0, None) => {}
            (0, Some(_)) => return Err("version 0 cannot spend an existing A; a re-lock takes the next version".into()),
            (v, Some(p)) if v == p + 1 => {}
            (v, Some(p)) => return Err(format!("re-lock of A version {p} must be version {}, not {v}", p + 1)),
            (v, None) => return Err(format!("version {v} needs the preceding A as its funding identity")),
        }
        self.by_identity.insert(k, r.clone());
        Ok(())
    }
    pub fn get(&self, chain: &str, identity: &OutPoint) -> Option<&DrawRequest> {
        self.by_identity.get(&Self::key(chain, identity))
    }
    fn record_bound(&mut self, chain: &str, a: &OutPoint, version: u32) {
        self.bound.insert(Self::key(chain, a), version);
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
pub fn bind_output(req: &DrawRequest, tx: &Transaction, a_spk: &ScriptBuf, a_value: u64) -> Result<OutPoint, String> {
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
    if out.value.to_sat() != a_value {
        return Err(format!("A pays {} sats, the template requires {a_value}", out.value.to_sat()));
    }
    Ok(OutPoint { txid: tx.compute_txid(), vout: req.output_index })
}

/// What [`verify_a`] checks a published A against: canonical sources, never the publisher's claims.
pub struct Canonical<'a> {
    /// Canonical block hash at a height (from the node's header chain).
    pub header: &'a dyn Fn(u32) -> Option<[u8; 32]>,
    /// The pool's identities in the registry for this case.
    pub registry_pool: &'a [String],
    /// A's amount the template requires (deposit + bounty).
    pub a_value: u64,
}

/// Full check of a published A at creation or re-lock: the request is the anchored one, its pool is
/// the registry's, the seed is the canonical header at H+1, the published committee is the redraw, A
/// is rebuilt with it and the transaction spends the identity and pays exactly that script and amount.
/// Records the binding, so the next re-lock must name this A and the next version. Returns A's actual
/// outpoint.
#[allow(clippy::too_many_arguments)]
pub fn verify_a<C: Verification>(
    secp: &Secp256k1<C>,
    log: &mut DrawLog,
    req: &DrawRequest,
    canon: &Canonical<'_>,
    eligible: &[Eligible],
    published: &[String],
    tx: &Transaction,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    fallback_height: u32,
) -> Result<OutPoint, String> {
    if log.get(&req.chain, &req.funding_identity) != Some(req) {
        return Err("draw request is not the one anchored for this funding identity".into());
    }
    let mut a: Vec<&String> = req.pool.iter().collect();
    let mut b: Vec<&String> = canon.registry_pool.iter().collect();
    a.sort();
    b.sort();
    if a != b {
        return Err("draw request's pool is not the registry's pool".into());
    }
    let seed = (canon.header)(req.seed_height).ok_or("seed block not yet in the canonical chain")?;
    let pool: HashSet<String> = req.pool.iter().cloned().collect();
    let keys = committee_keys(published, &pool)?;
    if draw_committee(req, &seed, eligible)? != published {
        return Err("stall committee is not the draw from its anchored request and seed block".into());
    }
    let tree = funding_a(secp, wallet, scoped, oracle, preferred, fallback_height, &keys);
    let out = bind_output(req, tx, &tree.script_pubkey(), canon.a_value)?;
    log.record_bound(&req.chain, &out, req.version);
    Ok(out)
}

// ------------------------------------------------------------------ backing at alert time

/// What the app shows about the exit at alert time. The preferred door's reachability is a pool
/// health fact the app shows separately; this is about A's own committee and fallbacks.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum Backing {
    /// At least three committed archivists are active and both fallbacks are far enough away: both
    /// doors are available.
    Backed,
    /// Fewer than three committed archivists active (missing data counts as inactive): the fallback
    /// door is unavailable, the preferred door still works. Shown as "backup unavailable"; an A
    /// re-lock is required before the next alert, never during this one.
    CommitteeUnbacked { active: usize, needed: usize },
    /// The funding output's fallback is too close: an ordinary backing failure, separate from the
    /// committee.
    FallbackTooClose,
}

/// Backing of the stall exit at `height`, rechecking the committed keys against the log.
pub fn backing(
    committee: &[String],
    statuses: &[ArchivistStatus],
    height: u32,
    fallback: u32,
    margin: u32,
) -> Backing {
    if fallback.saturating_sub(height) <= margin {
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

/// Refuse an uneconomic template up front: the commission is at most the bounty, a positive
/// commission is itself at least `fee_dust` (its output's dust threshold; zero means no output),
/// and with every seat filled each winner's share of the bounty after the commission is at least dust.
pub fn check_economics(bounty: u64, commission: u64, max_seats: usize, dust: u64, fee_dust: u64) -> Result<(), String> {
    if max_seats == 0 {
        return Err("no seats".into());
    }
    if commission > 0 && commission < fee_dust {
        return Err(format!("signing commission {commission} is below its output's dust threshold {fee_dust}"));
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

/// One verified insurer layer-0 source passed into [`resolve`].
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurerSourceInput {
    pub anchor_height: u32,
    pub source_op: String,
    pub authorized_amount: u64,
}

/// Per-source allocation breakdown recorded in [`StallPlan`] for an active stall.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurerSourcePlan {
    pub anchor_height: u32,
    pub source_op: String,
    pub authorized_amount: u64,
    pub draw: u64,
    pub unused_return: u64,
    pub payouts: Vec<(String, u64)>,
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
    /// The single caller funding output (Specification #77): deposit + bounty + the caller's own
    /// reward. `funding_value` is the output's value on chain and must equal their sum.
    pub funding_value: u64,
    pub deposit: u64,
    pub bounty: u64,
    /// The caller's own reward: never part of a stall row, always returned to the caller's wallet.
    pub reward: u64,
    /// Fixed signing commission accepted at registration (0 in dev). Charged once, capped by the bounty.
    pub commission: u64,
    /// Verified, effective pre-incident insurer authorizations (sum), only on an active stall.
    /// Used when `insurer_sources` is empty (legacy single-number mode).
    pub insurer_layer0: u64,
    /// Per-source verified insurer authorizations (ordered by `(anchor_height, source_op)` inside
    /// [`resolve`]). When non-empty, each source is split independently and summed into
    /// [`StallPlan::from_insurer`].
    pub insurer_sources: Vec<InsurerSourceInput>,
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
    /// From the funding output: (winner, sats), in reconstructed seat order.
    pub from_a: Vec<(String, u64)>,
    /// From the funding output back to the caller's wallet (always including its own reward).
    pub to_wallet: u64,
    /// From the funding output to the signers' bound destination (once).
    pub commission: u64,
    /// From the insurer's protected parent(s), summed across sources: (winner, sats). No commission.
    pub from_insurer: Vec<(String, u64)>,
    /// Per-source breakdown for insurer layer-0 allocations (empty in legacy single-number mode
    /// and for non-`ActiveStall` rows).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub insurer_sources: Vec<InsurerSourcePlan>,
}

impl StallPlan {
    /// Everything this plan pays out of the funding output.
    pub fn from_funding(&self) -> u64 {
        self.from_a.iter().map(|x| x.1).sum::<u64>() + self.to_wallet + self.commission
    }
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

fn allocate_insurer_sources(f: &StallFacts) -> Result<(Vec<(String, u64)>, Vec<InsurerSourcePlan>), String> {
    if f.insurer_sources.is_empty() {
        let insurer = f.insurer_layer0.min(f.troll_cap);
        return Ok((split_equal(&f.winners, insurer), Vec::new()));
    }
    let mut seen = HashSet::with_capacity(f.insurer_sources.len());
    for s in &f.insurer_sources {
        if !seen.insert(s.source_op.as_str()) {
            return Err(format!("duplicate insurer source_op {}", s.source_op));
        }
    }
    let mut sorted = f.insurer_sources.clone();
    sorted.sort_by(|a, b| (a.anchor_height, &a.source_op).cmp(&(b.anchor_height, &b.source_op)));
    let mut remaining_cap = f.troll_cap;
    let mut totals = vec![0u64; f.winners.len()];
    let mut plans = Vec::new();
    for s in sorted {
        if remaining_cap == 0 {
            continue;
        }
        let want = s.authorized_amount.min(remaining_cap);
        let Some((draw, unused_return)) =
            crate::layer0::compute_source_draw(s.authorized_amount, want, f.winners.len())?
        else {
            // Tiny draw (or zero): skip source and return it whole rather than building an unrelayable child.
            continue;
        };
        let payouts = split_equal(&f.winners, draw);
        for (winner, sat) in &payouts {
            if let Some(idx) = f.winners.iter().position(|w| w == winner) {
                totals[idx] += *sat;
            }
        }
        remaining_cap -= draw;
        plans.push(InsurerSourcePlan {
            anchor_height: s.anchor_height,
            source_op: s.source_op,
            authorized_amount: s.authorized_amount,
            draw,
            unused_return,
            payouts,
        });
    }
    let from_insurer = f
        .winners
        .iter()
        .zip(totals)
        .filter(|(_, v)| *v > 0)
        .map(|(w, v)| (w.clone(), v))
        .collect();
    Ok((from_insurer, plans))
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
    let rows = f.deposit.checked_add(f.bounty).ok_or("amounts overflow")?;
    let total = rows.checked_add(f.reward).ok_or("amounts overflow")?;
    if total != f.funding_value {
        return Err(format!(
            "deposit {} + bounty {} + reward {} = {total} is not the funding output's {} sats",
            f.deposit, f.bounty, f.reward, f.funding_value
        ));
    }
    if f.accepted_roster {
        return Ok(None); // awaiting pool signing: neither silence nor a stall
    }
    let a_total = rows;
    if f.active_stall_proven && f.intake_closed {
        let (from_insurer, insurer_sources) = allocate_insurer_sources(f)?;
        return Ok(Some(StallPlan {
            row: StallRow::ActiveStall,
            from_a: split_equal(&f.winners, a_total - f.commission),
            to_wallet: f.reward,
            commission: f.commission,
            from_insurer,
            insurer_sources,
        }));
    }
    if !f.deadline_passed {
        return Ok(None);
    }
    if f.winners.is_empty() {
        return Ok(Some(StallPlan {
            row: StallRow::NoWinners,
            from_a: Vec::new(),
            to_wallet: total,
            commission: 0,
            from_insurer: Vec::new(),
            insurer_sources: Vec::new(),
        }));
    }
    if f.active_stall_proven {
        // proven but intake never closed by the deadline: the transcript is fixed now
        let (from_insurer, insurer_sources) = allocate_insurer_sources(f)?;
        return Ok(Some(StallPlan {
            row: StallRow::ActiveStall,
            from_a: split_equal(&f.winners, a_total - f.commission),
            to_wallet: f.reward,
            commission: f.commission,
            from_insurer,
            insurer_sources,
        }));
    }
    Ok(Some(StallPlan {
        row: StallRow::Silence,
        from_a: split_equal(&f.winners, f.bounty - f.commission),
        to_wallet: f.deposit + f.reward,
        commission: f.commission,
        from_insurer: Vec::new(),
        insurer_sources: Vec::new(),
    }))
}

// ------------------------------------------------------------------ the terminal record

/// The one terminal authorization per funding version.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Terminal {
    Incident { txid: String },
    /// The stall distribution: its plan, the **unsigned** transaction of output A (txid, which
    /// commits to inputs, outputs and amounts but not witnesses), and the fixed map of
    /// `source_op -> child_unsigned_txid` for every insurer layer-0 source drawn. A failed signing
    /// round may be retried through the other door only for these identical transactions; either
    /// witness is the same spend.
    Stall {
        plan: String,
        unsigned_txid: String,
        #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
        insurer_children: BTreeMap<String, String>,
    },
}

/// Durable record of terminal authorizations. Every authorization takes an OS-held exclusive lock on
/// a stable sidecar file (`<log>.lock`, never deleted; the OS releases the lock if the process dies),
/// re-reads the record from disk, decides, and commits atomically (temp file, fsync, rename, fsync of
/// the directory) before it returns; only then may signatures be released. So two handles, or two
/// processes, cannot both approve incompatible decisions, and a crash never leaves it locked. A live
/// lock is never broken on timeout. Re-recording the same decision is idempotent (a restart replays
/// it); a conflicting path for the same funding version is refused.
#[derive(Debug)]
pub struct TerminalLog {
    path: std::path::PathBuf,
}

/// Holds the OS lock; dropping the file (or the process dying) releases it.
struct LockGuard(#[allow(dead_code)] std::fs::File);

impl TerminalLog {
    pub fn open(path: impl Into<std::path::PathBuf>) -> Result<Self, String> {
        let log = Self { path: path.into() };
        log.read()?;
        Ok(log)
    }
    fn read(&self) -> Result<BTreeMap<String, Terminal>, String> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("terminal log: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("terminal log: {e}")),
        }
    }
    /// The sidecar lock file's path.
    pub fn lock_path(&self) -> std::path::PathBuf {
        self.path.with_extension("lock")
    }
    fn lock(&self) -> Result<LockGuard, String> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.lock_path())
            .map_err(|e| format!("terminal log lock: {e}"))?;
        for _ in 0..500 {
            match f.try_lock() {
                Ok(()) => return Ok(LockGuard(f)),
                Err(std::fs::TryLockError::WouldBlock) => std::thread::sleep(std::time::Duration::from_millis(10)),
                Err(std::fs::TryLockError::Error(e)) => return Err(format!("terminal log lock: {e}")),
            }
        }
        // never break a live lock: report and let the caller retry later
        Err("terminal log is locked by another writer".into())
    }
    fn key(funding_a: &OutPoint, version: u32) -> String {
        format!("{funding_a}#{version}")
    }
    /// The recorded decision, read fresh from disk.
    pub fn get(&self, funding_a: &OutPoint, version: u32) -> Result<Option<Terminal>, String> {
        Ok(self.read()?.remove(&Self::key(funding_a, version)))
    }
    /// Record `t` for this funding version, or confirm it was already recorded.
    pub fn authorize(&self, funding_a: &OutPoint, version: u32, t: Terminal) -> Result<(), String> {
        self.authorize_unless(funding_a, version, t, version, |_| None)
    }
    /// The same, unless what is recorded under `other` rules it out (`conflict` says why). Both are read and
    /// written under one lock: two processes of one node can never each miss what the other just recorded.
    pub fn authorize_unless(&self, funding_a: &OutPoint, version: u32, t: Terminal, other: u32, conflict: impl Fn(&Terminal) -> Option<&'static str>) -> Result<(), String> {
        let _guard = self.lock()?;
        let mut map = self.read()?;
        if let Some(why) = map.get(&Self::key(funding_a, other)).and_then(conflict) {
            return Err(why.into());
        }
        let k = Self::key(funding_a, version);
        match map.get(&k) {
            Some(prev) if *prev == t => return Ok(()),
            Some(prev) => return Err(format!("funding version already terminally authorized: {prev:?}")),
            None => {}
        }
        map.insert(k, t);
        let bytes = serde_json::to_vec_pretty(&map).expect("log serializes");
        let tmp = self.path.with_extension("tmp");
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => std::path::PathBuf::from("."),
        };
        std::fs::write(&tmp, &bytes)
            .and_then(|_| std::fs::File::open(&tmp).and_then(|f| f.sync_all()))
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            // make the rename itself durable
            .and_then(|_| std::fs::File::open(&dir).and_then(|d| d.sync_all()))
            .map_err(|e| format!("terminal log not written: {e}"))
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

// ------------------------------------------------------------------ pool health (B.1)

/// One confirmed two-door spend observed on chain, already classified against its committed
/// template (only eligible two-door outputs; legacy, recovery and unrelated spends never enter).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct DoorSpend {
    /// The spent outpoint: each counts once, whatever witness carried it.
    pub outpoint: OutPoint,
    /// Pool key generation the output committed to.
    pub key_generation: u32,
    /// Reporting epoch of the confirming block.
    pub epoch: u32,
    /// "stall", "insurer-layer0", "entry-holding"
    pub purpose: &'static str,
    pub door: Door,
}

/// Pool health for one (key generation, epoch, purpose): the counts, the fallback share and the
/// sample size. `share` is `None` with no observations: no data, never "healthy".
#[derive(Clone, Debug, PartialEq)]
pub struct Health {
    pub key_generation: u32,
    pub epoch: u32,
    pub purpose: &'static str,
    pub preferred: usize,
    pub fallback: usize,
    pub share: Option<f64>,
}

/// Aggregate observed spends per (key generation, epoch, purpose), each outpoint once (the first
/// observation stands), sorted. Fallback use alone proves neither a failed preferred round nor a
/// dishonest member; a complete outage may produce no spends at all.
pub fn pool_health(spends: &[DoorSpend]) -> Vec<Health> {
    let mut seen = HashSet::new();
    let mut m: BTreeMap<(u32, u32, &'static str), (usize, usize)> = BTreeMap::new();
    for s in spends {
        if !seen.insert(s.outpoint) {
            continue;
        }
        let e = m.entry((s.key_generation, s.epoch, s.purpose)).or_default();
        match s.door {
            Door::Preferred => e.0 += 1,
            Door::Fallback => e.1 += 1,
        }
    }
    m.into_iter()
        .map(|((g, ep, pu), (p, f))| Health {
            key_generation: g,
            epoch: ep,
            purpose: pu,
            preferred: p,
            fallback: f,
            share: (p + f > 0).then(|| f as f64 / (p + f) as f64),
        })
        .collect()
}

/// Rolling fallback share over the last `window` epochs up to `epoch` (all purposes, one key
/// generation): `None` with no observations in the window.
pub fn rolling_fallback_share(h: &[Health], key_generation: u32, epoch: u32, window: u32) -> Option<f64> {
    let (mut p, mut f) = (0usize, 0usize);
    for x in h.iter().filter(|x| x.key_generation == key_generation && x.epoch <= epoch && x.epoch + window > epoch) {
        p += x.preferred;
        f += x.fallback;
    }
    (p + f > 0).then(|| f as f64 / (p + f) as f64)
}
