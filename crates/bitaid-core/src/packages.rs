//! Service packages (Specification §3.6) and objective ballot / documentation quality (§11.4.1),
//! SP1 profile — single-source caller allocation, seat reservations, exact rational accounting,
//! and largest-remainder integer rounding.
//!
//! All arithmetic uses integer `u64` / `u128` intermediates with GCD-normalized rationals (zero floats).

use crate::hashes::tagged;
use serde::{Deserialize, Serialize};
use std::cmp::Reverse;
use std::collections::{BTreeMap, BTreeSet};

pub const SP1_CATALOGUE_VERSION: u16 = 1;
pub const BPS_TOTAL: u16 = 10_000;

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[repr(u8)]
pub enum PackageCode {
    PersonalSecurity = 1,
    Property = 2,
    Medical = 3,
    FireAndHazards = 4,
    Search = 5,
    RescueAndTransport = 6,
    AnimalRescue = 7,
    EssentialAssistance = 8,
}

impl PackageCode {
    pub fn from_u8(code: u8) -> Option<Self> {
        match code {
            1 => Some(PackageCode::PersonalSecurity),
            2 => Some(PackageCode::Property),
            3 => Some(PackageCode::Medical),
            4 => Some(PackageCode::FireAndHazards),
            5 => Some(PackageCode::Search),
            6 => Some(PackageCode::RescueAndTransport),
            7 => Some(PackageCode::AnimalRescue),
            8 => Some(PackageCode::EssentialAssistance),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PackageSpec {
    pub code: PackageCode,
    pub endpoint: String,
    pub split_bps: u16,
}

/// Frozen or draft SP1 offer committing package codes, endpoints, caller splits, and seat cap (§3.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceOffer {
    pub catalogue_version: u16,
    pub packages: Vec<PackageSpec>,
    pub caller_bounty: u64,
    pub caller_reward: u64,
    pub intervener_pct: u8,
    pub good_faith_pct: u8,
    pub max_seats: usize,
    #[serde(default)]
    pub frozen: bool,
}

impl ServiceOffer {
    /// Provisional §3.6 preset for a bare distress signal with no saved preset: 01 Security + 03 Medical equally.
    pub fn default_bare_distress(
        caller_bounty: u64,
        caller_reward: u64,
        intervener_pct: u8,
        good_faith_pct: u8,
        max_seats: usize,
    ) -> Self {
        ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::PersonalSecurity,
                    endpoint: "safety-endpoint".into(),
                    split_bps: 5_000,
                },
                PackageSpec {
                    code: PackageCode::Medical,
                    endpoint: "medical-endpoint".into(),
                    split_bps: 5_000,
                },
            ],
            caller_bounty,
            caller_reward,
            intervener_pct,
            good_faith_pct,
            max_seats,
            frozen: false,
        }
    }

    /// Validates SP1 offer invariants (§3.6): known version, strictly increasing unique codes,
    /// non-empty endpoints, basis-point splits summing to 10,000, valid percentages, and enough
    /// seat capacity to cover funded packages.
    pub fn validate(&self) -> Result<(), String> {
        if self.catalogue_version != SP1_CATALOGUE_VERSION {
            return Err(format!(
                "unsupported SP1 catalogue version {} (expected {SP1_CATALOGUE_VERSION})",
                self.catalogue_version
            ));
        }
        if self.packages.is_empty() {
            return Err("SP1 offer requires at least one package".into());
        }
        if self.intervener_pct > 100 || self.good_faith_pct > 100 {
            return Err("intervener_pct or good_faith_pct above 100%".into());
        }
        let mut prev: Option<u8> = None;
        let mut total_bps = 0u32;
        let mut funded_count = 0usize;
        for p in &self.packages {
            let code_num = p.code.as_u8();
            if prev.is_some_and(|pv| code_num <= pv) {
                return Err("package codes must be strictly increasing with no duplicates".into());
            }
            prev = Some(code_num);
            if p.endpoint.trim().is_empty() {
                return Err(format!("package {} has empty endpoint", code_num));
            }
            total_bps += p.split_bps as u32;
            if p.split_bps > 0 && (self.caller_bounty > 0 || self.caller_reward > 0) {
                funded_count += 1;
            }
        }
        if total_bps != BPS_TOTAL as u32 {
            return Err(format!(
                "package split_bps sum to {total_bps}, expected {BPS_TOTAL}"
            ));
        }
        if self.max_seats < funded_count {
            return Err(format!(
                "max_seats {} below funded package count {funded_count}",
                self.max_seats
            ));
        }
        Ok(())
    }

    /// Canonical commitment digest binding acceptance, seats, payouts, and replay (§3.6 Commitment).
    pub fn digest(&self, case_id: &[u8; 32]) -> [u8; 32] {
        let mut buf = case_id.to_vec();
        buf.extend_from_slice(&self.catalogue_version.to_le_bytes());
        buf.extend_from_slice(&self.caller_bounty.to_le_bytes());
        buf.extend_from_slice(&self.caller_reward.to_le_bytes());
        buf.push(self.intervener_pct);
        buf.push(self.good_faith_pct);
        buf.extend_from_slice(&(self.max_seats as u32).to_le_bytes());
        buf.extend_from_slice(&(self.packages.len() as u32).to_le_bytes());
        for p in &self.packages {
            buf.push(p.code.as_u8());
            buf.extend_from_slice(&p.split_bps.to_le_bytes());
            buf.extend_from_slice(&(p.endpoint.len() as u32).to_le_bytes());
            buf.extend_from_slice(p.endpoint.as_bytes());
        }
        tagged("Bitaid/sp1-offer", &buf)
    }

    /// Validates and freezes the offer before the first binding acceptance.
    pub fn freeze(&mut self, case_id: &[u8; 32]) -> Result<[u8; 32], String> {
        self.validate()?;
        self.frozen = true;
        Ok(self.digest(case_id))
    }

    /// Rejects adding or mutating a package once frozen ("No late report reduces an accepted allocation").
    pub fn try_add_package(&mut self, spec: PackageSpec) -> Result<(), String> {
        if self.frozen {
            return Err("offer is frozen after acceptance; request a linked supplementary offer".into());
        }
        self.packages.push(spec);
        self.packages.sort_by_key(|p| p.code);
        Ok(())
    }
}

/// Allocates `total` integer satoshis across keys by floor plus largest fractional remainder,
/// breaking ties by smallest key `K` (`BitAid-whitepaper/tests/service_packages.py::split`).
pub fn split_by_weights<K: Ord + Copy>(
    total: u64,
    weights: &BTreeMap<K, u64>,
) -> Result<BTreeMap<K, u64>, &'static str> {
    if weights.is_empty() {
        return Err("split weights must not be empty");
    }
    let denom: u128 = weights.values().map(|&w| w as u128).sum();
    if denom == 0 {
        return Err("split weight sum must be positive");
    }
    let tot = total as u128;
    let mut rows: Vec<(K, u64, u128)> = Vec::with_capacity(weights.len());
    let mut floor_sum = 0u64;
    for (&k, &w) in weights {
        let num = tot * (w as u128);
        let q = (num / denom) as u64;
        let rem = num % denom;
        floor_sum += q;
        rows.push((k, q, rem));
    }
    let mut left = total - floor_sum;
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by(|&a, &b| rows[b].2.cmp(&rows[a].2).then(rows[a].0.cmp(&rows[b].0)));
    for idx in order {
        if left == 0 {
            break;
        }
        rows[idx].1 += 1;
        left -= 1;
    }
    Ok(rows.into_iter().map(|(k, q, _)| (k, q)).collect())
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackagePots {
    pub code: PackageCode,
    pub bounty_total: u64,
    pub intervention_bounty: u64,
    pub documentation_bounty: u64,
    pub reward: u64,
    pub funded: bool,
}

/// Applies the caller's basis-point split independently to bounty and reward, and partitions each
/// funded package's bounty into intervention vs documentation pools (§3.6, §11.4.1).
pub fn allocate_caller_pots(offer: &ServiceOffer) -> Result<BTreeMap<PackageCode, PackagePots>, String> {
    offer.validate()?;
    let weights: BTreeMap<PackageCode, u64> = offer
        .packages
        .iter()
        .map(|p| (p.code, p.split_bps as u64))
        .collect();
    let bounties = split_by_weights(offer.caller_bounty, &weights).map_err(str::to_string)?;
    let rewards = split_by_weights(offer.caller_reward, &weights).map_err(str::to_string)?;
    let mut out = BTreeMap::new();
    for p in &offer.packages {
        let b = bounties[&p.code];
        let r = rewards[&p.code];
        let mut pool_weights = BTreeMap::new();
        pool_weights.insert(0u8, offer.intervener_pct as u64);
        pool_weights.insert(1u8, (100 - offer.intervener_pct) as u64);
        let sub = split_by_weights(b, &pool_weights).map_err(str::to_string)?;
        out.insert(
            p.code,
            PackagePots {
                code: p.code,
                bounty_total: b,
                intervention_bounty: sub[&0],
                documentation_bounty: sub[&1],
                reward: r,
                funded: b > 0 || r > 0,
            },
        );
    }
    Ok(out)
}

/// Candidate responder bond for SP1 seat reservation (§3.6 Seats).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatCandidate {
    pub bond_id: String,
    pub rank_score: u64,
    pub offered_packages: Vec<PackageCode>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatReservationPlan {
    pub seated: Vec<String>,
    pub primary_matches: BTreeMap<PackageCode, Option<String>>,
    pub reserved_counts: BTreeMap<PackageCode, usize>,
    pub uncovered_packages: Vec<PackageCode>,
}

/// Reserves `offer.max_seats` slots deterministically (§3.6 Seats):
/// 1. Maximize coverage of funded packages with distinct primary candidates, breaking ties
///    lexicographically by rank in ascending `PackageCode` order (unmatched last).
/// 2. Allocate remaining `max_seats - matched` reservations across funded packages proportional to
///    combined `bounty + reward` (largest remainder, ties to lower `PackageCode`).
/// 3. Fill each package's remaining reservations from best-ranked unused eligible candidates.
/// 4. Reassign any vacant reservations by global rank across remaining candidates offering at least
///    one funded package.
pub fn reserve_seats(
    offer: &ServiceOffer,
    candidates: &[SeatCandidate],
) -> Result<SeatReservationPlan, String> {
    let pots = allocate_caller_pots(offer)?;
    let funded: Vec<(PackageCode, u64)> = pots
        .values()
        .filter(|p| p.funded)
        .map(|p| (p.code, p.bounty_total + p.reward))
        .collect();
    if offer.max_seats < funded.len() {
        return Err("fewer max_seats than funded packages".into());
    }

    let mut ranked: Vec<SeatCandidate> = candidates.to_vec();
    ranked.sort_by(|a, b| Reverse(a.rank_score).cmp(&Reverse(b.rank_score)).then(a.bond_id.cmp(&b.bond_id)));

    // Precompute top-F eligible candidates per funded package (F <= 8).
    let f = funded.len();
    let elig_per_pkg: Vec<Vec<usize>> = funded
        .iter()
        .map(|&(code, _)| {
            ranked
                .iter()
                .enumerate()
                .filter(|(_, c)| c.offered_packages.contains(&code))
                .map(|(idx, _)| idx)
                .collect()
        })
        .collect();

    // Exact branch-and-bound for maximum distinct matching with lexicographic rank tie-break.
    let mut best_count = 0usize;
    let mut best_match = vec![usize::MAX; f];
    let mut cur_match = vec![usize::MAX; f];
    let mut used = vec![false; ranked.len()];

    fn dfs(
        pos: usize,
        matched: usize,
        f: usize,
        elig: &[Vec<usize>],
        used: &mut [bool],
        cur: &mut [usize],
        best_count: &mut usize,
        best: &mut [usize],
    ) {
        if matched + (f - pos) < *best_count {
            return;
        }
        if pos == f {
            let better = matched > *best_count || (matched == *best_count && cur < best);
            if better {
                *best_count = matched;
                best.copy_from_slice(cur);
            }
            return;
        }
        for &c_idx in &elig[pos] {
            if !used[c_idx] {
                used[c_idx] = true;
                cur[pos] = c_idx;
                dfs(pos + 1, matched + 1, f, elig, used, cur, best_count, best);
                cur[pos] = usize::MAX;
                used[c_idx] = false;
            }
        }
        // Option to leave package `pos` unmatched (`usize::MAX`) tried last.
        cur[pos] = usize::MAX;
        dfs(pos + 1, matched, f, elig, used, cur, best_count, best);
    }

    dfs(0, 0, f, &elig_per_pkg, &mut used, &mut cur_match, &mut best_count, &mut best_match);

    let mut seated_indices: BTreeSet<usize> = BTreeSet::new();
    let mut primary_matches = BTreeMap::new();
    let mut uncovered_packages = Vec::new();
    let mut reserved_counts: BTreeMap<PackageCode, usize> = BTreeMap::new();

    for (p_idx, &(code, _)) in funded.iter().enumerate() {
        let m = best_match[p_idx];
        if m != usize::MAX {
            seated_indices.insert(m);
            primary_matches.insert(code, Some(ranked[m].bond_id.clone()));
            reserved_counts.insert(code, 1);
        } else {
            primary_matches.insert(code, None);
            uncovered_packages.push(code);
            reserved_counts.insert(code, 0);
        }
    }

    let extra_slots = offer.max_seats.saturating_sub(seated_indices.len());
    if extra_slots > 0 && !funded.is_empty() {
        let funding_weights: BTreeMap<PackageCode, u64> = funded.iter().copied().collect();
        let extras = split_by_weights(extra_slots as u64, &funding_weights).map_err(str::to_string)?;
        let mut vacant = 0usize;
        for (p_idx, &(code, _)) in funded.iter().enumerate() {
            let want = extras[&code] as usize;
            let mut filled = 0usize;
            for &c_idx in &elig_per_pkg[p_idx] {
                if filled == want {
                    break;
                }
                if seated_indices.insert(c_idx) {
                    filled += 1;
                    *reserved_counts.entry(code).or_insert(0) += 1;
                }
            }
            vacant += want - filled;
        }
        // Step 4: reassign any vacant reservations by global rank across candidates offering any funded package.
        if vacant > 0 {
            let funded_codes: BTreeSet<PackageCode> = funded.iter().map(|&(c, _)| c).collect();
            for (c_idx, cand) in ranked.iter().enumerate() {
                if vacant == 0 {
                    break;
                }
                if cand.offered_packages.iter().any(|c| funded_codes.contains(c))
                    && seated_indices.insert(c_idx)
                {
                    vacant -= 1;
                }
            }
        }
    }

    // Preserve deterministic ranked order for the seated roster list.
    let seated: Vec<String> = seated_indices
        .into_iter()
        .map(|i| ranked[i].bond_id.clone())
        .collect();

    Ok(SeatReservationPlan {
        seated,
        primary_matches,
        reserved_counts,
        uncovered_packages,
    })
}

/// Evidence flags for SP1 documentation grading (§11.4.1 / `objective_ballot.py::grade`).
#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct DocEvidenceFlags {
    pub useful: bool,
    pub duplicate: bool,
    pub decisive: bool,
    pub linked: bool,
    pub distinguishing: bool,
    pub reliable: bool,
}

/// Returns `D2` (`2`), `D1` (`1`), or `D0` (`0`) (`BitAid-whitepaper/tests/objective_ballot.py::grade`).
pub fn grade_documentation(f: &DocEvidenceFlags) -> u8 {
    if f.duplicate || !f.useful {
        0
    } else if f.decisive || (f.linked && f.distinguishing && f.reliable) {
        2
    } else {
        1
    }
}

/// Assigns an indivisible recording covering multiple funded documentation packages once to the
/// lowest-numbered funded package (§11.4.1 Documentation pool).
pub fn assign_indivisible_recording(funded_doc_packages: &[PackageCode]) -> Option<PackageCode> {
    funded_doc_packages.iter().copied().min()
}

/// Property valuation median when `estimates.len() >= quorum` and non-empty, flooring the even
/// midpoint (`BitAid-whitepaper/tests/objective_ballot.py::valuation`).
pub fn property_valuation_median(estimates: &[u64], quorum: usize) -> Option<u64> {
    if estimates.len() < quorum || estimates.is_empty() {
        return None;
    }
    let mut v = estimates.to_vec();
    v.sort_unstable();
    let n = v.len();
    Some(((v[(n - 1) / 2] as u128 + v[n / 2] as u128) / 2) as u64)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitOutcome {
    pub applicable: bool,
    pub achieved: bool,
    pub good_faith_eligible: bool,
    /// Seat index -> contribution weight (`2` essential, `1` useful, `0` none).
    pub contributors: BTreeMap<usize, u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PropertyAsset {
    pub id: String,
    pub value_sats: u64,
    pub recovered: bool,
    pub good_faith_eligible: bool,
    /// Seat index -> contribution weight (`2` essential, `1` useful, `0` none).
    pub contributors: BTreeMap<usize, u8>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ObjectiveOutcome {
    Equal { units: Vec<UnitOutcome> },
    Property { assets: Vec<PropertyAsset> },
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct PackageBallot {
    pub code: PackageCode,
    /// Seat index -> best intervention material contribution weight (`2` / `1` / `0`).
    pub intervention_weights: BTreeMap<usize, u8>,
    /// Seat index -> best documentation grade (`D2 = 2` / `D1 = 1` / `D0 = 0`).
    pub documentation_grades: BTreeMap<usize, u8>,
    pub objectives: Vec<ObjectiveOutcome>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Sp1Settlement {
    pub seat_bounty_sats: Vec<u64>,
    pub seat_reward_sats: Vec<u64>,
    pub seat_total_sats: Vec<u64>,
    pub caller_unearned_bounty: u64,
    pub caller_unearned_reward: u64,
    pub caller_unearned_total: u64,
    pub per_package_earned: BTreeMap<PackageCode, (u64, u64)>,
    /// Exact common-denominator share numerators `[seat_0, ..., seat_{k-1}, caller_unearned]`
    /// summing to `exact_denominator`.
    pub exact_numerators: Vec<u64>,
    pub exact_denominator: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frac {
    num: u128,
    den: u128,
}

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

impl Frac {
    const ZERO: Frac = Frac { num: 0, den: 1 };

    fn new(num: u128, den: u128) -> Self {
        assert!(den > 0, "zero denominator");
        if num == 0 {
            return Frac::ZERO;
        }
        let g = gcd_u128(num, den);
        Frac {
            num: num / g,
            den: den / g,
        }
    }

    fn add(self, rhs: Self) -> Self {
        if self.num == 0 {
            return rhs;
        }
        if rhs.num == 0 {
            return self;
        }
        let g = gcd_u128(self.den, rhs.den);
        let a_scale = rhs.den / g;
        let b_scale = self.den / g;
        let num = self.num * a_scale + rhs.num * b_scale;
        let den = (self.den / g) * rhs.den;
        Frac::new(num, den)
    }

    fn add_assign(&mut self, rhs: Self) {
        *self = self.add(rhs);
    }
}

fn add_pool_fraction(
    target_seats: &mut [Frac],
    unearned: &mut Frac,
    pool_frac: Frac,
    weights: &BTreeMap<usize, u8>,
    seat_count: usize,
) {
    if pool_frac.num == 0 {
        return;
    }
    let total_w: u128 = weights
        .iter()
        .filter(|(&idx, &w)| idx < seat_count && w > 0)
        .map(|(_, &w)| w as u128)
        .sum();
    if total_w == 0 {
        unearned.add_assign(pool_frac);
        return;
    }
    for (&idx, &w) in weights {
        if idx < seat_count && w > 0 {
            let part = Frac::new(pool_frac.num * w as u128, pool_frac.den * total_w);
            target_seats[idx].add_assign(part);
        }
    }
}

/// Rounds non-negative `fracs` (last slot = `caller_unearned`) to whole satoshis using largest
/// remainder, breaking ties by canonical slot order (`0..seat_count`, `caller_unearned` last).
fn round_frac_slice(total_sats: u64, fracs: &[Frac]) -> Vec<u64> {
    let mut floors: Vec<u64> = Vec::with_capacity(fracs.len());
    let mut rems: Vec<Frac> = Vec::with_capacity(fracs.len());
    let mut sum_floor = 0u64;
    for &f in fracs {
        let q = (f.num / f.den) as u64;
        let r = f.num % f.den;
        sum_floor += q;
        floors.push(q);
        rems.push(Frac::new(r, f.den));
    }
    let mut rem_sats = total_sats.saturating_sub(sum_floor);
    let mut order: Vec<usize> = (0..fracs.len()).collect();
    order.sort_by(|&a, &b| {
        let lhs = rems[b].num * rems[a].den;
        let rhs = rems[a].num * rems[b].den;
        lhs.cmp(&rhs).then(a.cmp(&b))
    });
    for idx in order {
        if rem_sats == 0 {
            break;
        }
        if fracs[idx].num > 0 {
            floors[idx] += 1;
            rem_sats -= 1;
        }
    }
    floors
}

fn to_common_ratio(fracs: &[Frac]) -> (Vec<u64>, u64) {
    let total = fracs.iter().copied().fold(Frac::ZERO, Frac::add);
    if total.num == 0 {
        let mut z = vec![0u64; fracs.len()];
        if let Some(last) = z.last_mut() {
            *last = 1;
        }
        return (z, 1);
    }
    let mut norm = Vec::with_capacity(fracs.len());
    let mut lcm_den: u128 = 1;
    for &f in fracs {
        let r = Frac::new(f.num * total.den, f.den * total.num);
        let g = gcd_u128(lcm_den, r.den);
        if let Some(next_den) = (lcm_den / g).checked_mul(r.den) {
            lcm_den = next_den;
        } else {
            // Fallback to integer sat ratio if combined LCM exceeds u128
            let sat_nums: Vec<u64> = fracs.iter().map(|x| (x.num / x.den) as u64).collect();
            let s: u64 = sat_nums.iter().sum::<u64>().max(1);
            return (sat_nums, s);
        }
        norm.push(r);
    }
    if u64::try_from(lcm_den).is_ok() {
        let mut nums = Vec::with_capacity(norm.len());
        for r in norm {
            nums.push((r.num * (lcm_den / r.den)) as u64);
        }
        return (nums, lcm_den as u64);
    }
    let scale = 1_000_000_000u64;
    let rounded = round_frac_slice(scale, &norm);
    (rounded, scale)
}

/// Settles a single-source SP1 offer under §3.6 & §11.4.1 exact rational arithmetic.
pub fn settle_single_source(
    offer: &ServiceOffer,
    seat_count: usize,
    ballots: &[PackageBallot],
) -> Result<Sp1Settlement, String> {
    let pots = allocate_caller_pots(offer)?;
    let mut ballot_map: BTreeMap<PackageCode, &PackageBallot> = BTreeMap::new();
    for b in ballots {
        if !pots.contains_key(&b.code) {
            return Err(format!(
                "ballot references package {} not present in accepted offer",
                b.code.as_u8()
            ));
        }
        if ballot_map.insert(b.code, b).is_some() {
            return Err(format!("duplicate ballot for package {}", b.code.as_u8()));
        }
    }

    let mut seat_bounty = vec![Frac::ZERO; seat_count];
    let mut unearned_bounty = Frac::ZERO;
    let mut seat_reward = vec![Frac::ZERO; seat_count];
    let mut unearned_reward = Frac::ZERO;
    let mut per_pkg_bounty_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();
    let mut per_pkg_reward_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();

    for (&code, pkg) in &pots {
        if !pkg.funded {
            per_pkg_bounty_earned.insert(code, Frac::ZERO);
            per_pkg_reward_earned.insert(code, Frac::ZERO);
            continue;
        }
        let Some(b) = ballot_map.get(&code) else {
            unearned_bounty.add_assign(Frac::new(pkg.bounty_total as u128, 1));
            unearned_reward.add_assign(Frac::new(pkg.reward as u128, 1));
            per_pkg_bounty_earned.insert(code, Frac::ZERO);
            per_pkg_reward_earned.insert(code, Frac::ZERO);
            continue;
        };

        // --- Bounty: one pool per bond within one package, with empty-pool transfer inside package ---
        let int_w: BTreeMap<usize, u8> = b
            .intervention_weights
            .iter()
            .filter(|(&i, &w)| i < seat_count && w > 0)
            .map(|(&i, &w)| (i, w.min(2)))
            .collect();
        // A bond receiving intervention bounty cannot also draw documentation bounty in this package.
        let doc_w: BTreeMap<usize, u8> = b
            .documentation_grades
            .iter()
            .filter(|(&i, &g)| i < seat_count && g > 0 && !int_w.contains_key(&i))
            .map(|(&i, &g)| (i, g.min(2)))
            .collect();

        let has_int = !int_w.is_empty();
        let has_doc = !doc_w.is_empty();
        let mut pkg_b_earned = Frac::ZERO;
        if has_int && has_doc {
            let ib = Frac::new(pkg.intervention_bounty as u128, 1);
            let db = Frac::new(pkg.documentation_bounty as u128, 1);
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, ib, &int_w, seat_count);
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, db, &doc_w, seat_count);
            pkg_b_earned = ib.add(db);
        } else if has_int {
            let whole = Frac::new(pkg.bounty_total as u128, 1);
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, whole, &int_w, seat_count);
            pkg_b_earned = whole;
        } else if has_doc {
            let whole = Frac::new(pkg.bounty_total as u128, 1);
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, whole, &doc_w, seat_count);
            pkg_b_earned = whole;
        } else {
            unearned_bounty.add_assign(Frac::new(pkg.bounty_total as u128, 1));
        }
        per_pkg_bounty_earned.insert(code, pkg_b_earned);

        // --- Reward: divide equally across applicable ordinary objectives ---
        let applicable_objs: Vec<&ObjectiveOutcome> = b
            .objectives
            .iter()
            .filter(|o| match o {
                ObjectiveOutcome::Equal { units } => units.iter().any(|u| u.applicable),
                ObjectiveOutcome::Property { assets } => {
                    assets.iter().map(|a| a.value_sats as u128).sum::<u128>() > 0
                }
            })
            .collect();
        if applicable_objs.is_empty() || pkg.reward == 0 {
            unearned_reward.add_assign(Frac::new(pkg.reward as u128, 1));
            per_pkg_reward_earned.insert(code, Frac::ZERO);
            continue;
        }
        let obj_count = applicable_objs.len() as u128;
        let obj_share = Frac::new(pkg.reward as u128, obj_count);
        let before_unearned = unearned_reward;

        for obj in applicable_objs {
            match obj {
                ObjectiveOutcome::Equal { units } => {
                    let app: Vec<&UnitOutcome> = units.iter().filter(|u| u.applicable).collect();
                    let m = app.len() as u128;
                    let unit_share = Frac::new(obj_share.num, obj_share.den * m);
                    for u in app {
                        let has_contrib = u.contributors.iter().any(|(&i, &w)| i < seat_count && w > 0);
                        if u.achieved && has_contrib {
                            add_pool_fraction(
                                &mut seat_reward,
                                &mut unearned_reward,
                                unit_share,
                                &u.contributors,
                                seat_count,
                            );
                        } else if u.good_faith_eligible && has_contrib && offer.good_faith_pct > 0 {
                            let gf = Frac::new(
                                unit_share.num * offer.good_faith_pct as u128,
                                unit_share.den * 100,
                            );
                            let rem = Frac::new(
                                unit_share.num * (100 - offer.good_faith_pct as u128),
                                unit_share.den * 100,
                            );
                            add_pool_fraction(
                                &mut seat_reward,
                                &mut unearned_reward,
                                gf,
                                &u.contributors,
                                seat_count,
                            );
                            unearned_reward.add_assign(rem);
                        } else {
                            unearned_reward.add_assign(unit_share);
                        }
                    }
                }
                ObjectiveOutcome::Property { assets } => {
                    let total_val: u128 = assets.iter().map(|a| a.value_sats as u128).sum();
                    for a in assets {
                        if a.value_sats == 0 {
                            continue;
                        }
                        let asset_share =
                            Frac::new(obj_share.num * a.value_sats as u128, obj_share.den * total_val);
                        let has_contrib = a.contributors.iter().any(|(&i, &w)| i < seat_count && w > 0);
                        if a.recovered && has_contrib {
                            add_pool_fraction(
                                &mut seat_reward,
                                &mut unearned_reward,
                                asset_share,
                                &a.contributors,
                                seat_count,
                            );
                        } else if a.good_faith_eligible && has_contrib && offer.good_faith_pct > 0 {
                            let gf = Frac::new(
                                asset_share.num * offer.good_faith_pct as u128,
                                asset_share.den * 100,
                            );
                            let rem = Frac::new(
                                asset_share.num * (100 - offer.good_faith_pct as u128),
                                asset_share.den * 100,
                            );
                            add_pool_fraction(
                                &mut seat_reward,
                                &mut unearned_reward,
                                gf,
                                &a.contributors,
                                seat_count,
                            );
                            unearned_reward.add_assign(rem);
                        } else {
                            unearned_reward.add_assign(asset_share);
                        }
                    }
                }
            }
        }
        let delta_unearned_num =
            unearned_reward.num * before_unearned.den - before_unearned.num * unearned_reward.den;
        let delta_unearned = Frac::new(delta_unearned_num, unearned_reward.den * before_unearned.den);
        let r_whole = Frac::new(pkg.reward as u128, 1);
        let r_earned_num = r_whole.num * delta_unearned.den - delta_unearned.num * r_whole.den;
        per_pkg_reward_earned.insert(code, Frac::new(r_earned_num, r_whole.den * delta_unearned.den));
    }

    let mut bounty_vec = seat_bounty.clone();
    bounty_vec.push(unearned_bounty);
    let rounded_b = round_frac_slice(offer.caller_bounty, &bounty_vec);

    let mut reward_vec = seat_reward.clone();
    reward_vec.push(unearned_reward);
    let rounded_r = round_frac_slice(offer.caller_reward, &reward_vec);

    let mut per_package_earned = BTreeMap::new();
    for &code in pots.keys() {
        let bf = per_pkg_bounty_earned[&code];
        let rf = per_pkg_reward_earned[&code];
        let bs = (bf.num / bf.den) as u64;
        let rs = (rf.num / rf.den) as u64;
        per_package_earned.insert(code, (bs, rs));
    }

    let combined_fracs: Vec<Frac> = bounty_vec
        .iter()
        .zip(&reward_vec)
        .map(|(b, r)| b.add(*r))
        .collect();
    let (exact_numerators, exact_denominator) = to_common_ratio(&combined_fracs);

    let seat_bounty_sats = rounded_b[..seat_count].to_vec();
    let caller_unearned_bounty = rounded_b[seat_count];
    let seat_reward_sats = rounded_r[..seat_count].to_vec();
    let caller_unearned_reward = rounded_r[seat_count];
    let seat_total_sats: Vec<u64> = seat_bounty_sats
        .iter()
        .zip(&seat_reward_sats)
        .map(|(b, r)| b + r)
        .collect();
    let caller_unearned_total = caller_unearned_bounty + caller_unearned_reward;

    Ok(Sp1Settlement {
        seat_bounty_sats,
        seat_reward_sats,
        seat_total_sats,
        caller_unearned_bounty,
        caller_unearned_reward,
        caller_unearned_total,
        per_package_earned,
        exact_numerators,
        exact_denominator,
    })
}

/// Systematic integer fallback draw across canonical recipient order (`seat_0..seat_{k-1}, caller`)
/// seeded from `tagged("Bitaid/fallback-draw", block_hash || case_id)` (§11.11, §3.6).
pub fn disputed_bucket_draw(
    nums: &[u64],
    den: u64,
    units: u32,
    block_hash: &str,
    case_id: &str,
) -> Vec<u32> {
    if nums.is_empty() || units == 0 || den == 0 || nums.iter().all(|&w| w == 0) {
        return vec![0; nums.len()];
    }
    let den_u128 = den as u128;
    let u = units as u128;
    let mut base = Vec::with_capacity(nums.len());
    let mut rem_num = Vec::with_capacity(nums.len());
    for &w in nums {
        let num = u * w as u128;
        base.push((num / den_u128) as u32);
        rem_num.push(num % den_u128);
    }
    let sum_rem: u128 = rem_num.iter().sum();
    if sum_rem == 0 {
        return base;
    }
    let mut seed_in = hex::decode(block_hash).unwrap_or_else(|_| block_hash.as_bytes().to_vec());
    seed_in.extend_from_slice(case_id.as_bytes());
    let h = tagged("Bitaid/fallback-draw", &seed_in);
    let seed = u64::from_le_bytes(h[..8].try_into().unwrap()) as u128;
    let off = seed % den_u128;

    let mut cum: u128 = 0;
    for (i, &r) in rem_num.iter().enumerate() {
        let prev = cum;
        let next = cum + r;
        cum = next;
        if r > 0 && next > off {
            let m_start = if prev <= off {
                0
            } else {
                (prev - off).div_ceil(den_u128)
            };
            let m_end = (next - 1 - off) / den_u128;
            if m_start <= m_end {
                base[i] += (m_end - m_start + 1) as u32;
            }
        }
    }
    base
}

/// Draws `earned` across committed source balances in caller-first priority order, returning
/// unspent balances (`BitAid-whitepaper/tests/service_packages.py::settle`).
pub fn settle_source_priority(sources: &[u64], mut earned: u64) -> Result<Vec<u64>, &'static str> {
    let total: u64 = sources
        .iter()
        .try_fold(0u64, |acc, &v| acc.checked_add(v))
        .ok_or("source sum overflow")?;
    if earned > total {
        return Err("earned exceeds total committed sources");
    }
    let mut left = Vec::with_capacity(sources.len());
    for &value in sources {
        let draw = value.min(earned);
        earned -= draw;
        left.push(value - draw);
    }
    Ok(left)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn python_objective_ballot_vectors() {
        // Unnamed person & evidence grades
        let excellent = grade_documentation(&DocEvidenceFlags {
            useful: true,
            linked: true,
            distinguishing: true,
            reliable: true,
            ..Default::default()
        });
        let ordinary = grade_documentation(&DocEvidenceFlags {
            useful: true,
            linked: true,
            distinguishing: false,
            reliable: true,
            ..Default::default()
        });
        assert_eq!((excellent, ordinary), (2, 1));
        assert_eq!(
            grade_documentation(&DocEvidenceFlags {
                useful: true,
                distinguishing: true,
                reliable: true,
                ..Default::default()
            }),
            1
        );
        assert_eq!(
            grade_documentation(&DocEvidenceFlags {
                useful: true,
                duplicate: true,
                decisive: true,
                ..Default::default()
            }),
            0
        );
        assert_eq!(grade_documentation(&DocEvidenceFlags::default()), 0);

        // Best grade per bond & assessment-only empty-pool transfer + minor attempt
        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![PackageSpec {
                code: PackageCode::Medical,
                endpoint: "hosp".into(),
                split_bps: 10_000,
            }],
            caller_bounty: 70_000,
            caller_reward: 4_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 4,
            frozen: true,
        };
        let b = PackageBallot {
            code: PackageCode::Medical,
            intervention_weights: [(0, 2), (1, 2), (2, 2), (3, 1)].into(),
            documentation_grades: BTreeMap::new(),
            objectives: vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: false,
                    achieved: false,
                    good_faith_eligible: false,
                    contributors: BTreeMap::new(),
                }],
            }],
        };
        let res = settle_single_source(&offer, 4, &[b]).unwrap();
        assert_eq!(res.seat_bounty_sats, vec![20_000, 20_000, 20_000, 10_000]);
        assert_eq!(res.caller_unearned_reward, 4_000);

        // Property valuation median
        assert_eq!(property_valuation_median(&[3, 10, 4], 2), Some(4));
        assert_eq!(property_valuation_median(&[8, 2, 5, 6], 3), Some(5));
        assert_eq!(property_valuation_median(&[2], 2), None);
        assert_eq!(
            assign_indivisible_recording(&[PackageCode::FireAndHazards, PackageCode::PersonalSecurity]),
            Some(PackageCode::PersonalSecurity)
        );
    }

    #[test]
    fn python_service_packages_rounding_and_conservation() {
        let m1: BTreeMap<u8, u64> = [(7, 1), (4, 1)].into();
        assert_eq!(split_by_weights(1, &m1).unwrap(), [(4, 1), (7, 0)].into());
        let m2: BTreeMap<u8, u64> = [(1, 70), (3, 20), (6, 10)].into();
        assert_eq!(split_by_weights(2, &m2).unwrap(), [(1, 2), (3, 0), (6, 0)].into());
        let m3: BTreeMap<u8, u64> = [(1, 3), (2, 2), (4, 7)].into();
        for total in 0..=1000 {
            let s = split_by_weights(total, &m3).unwrap();
            assert_eq!(s.values().sum::<u64>(), total);
        }
        assert_eq!(settle_source_priority(&[5, 11], 0).unwrap(), vec![5, 11]);
        assert!(settle_source_priority(&[5, 11], 17).is_err());
    }

    #[test]
    fn worked_check_burning_farm_exact_sats() {
        // 1. Caller splits 100,000 sats 50/50 between Fire (04) and Animal Rescue (07).
        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::FireAndHazards,
                    endpoint: "fire-containment".into(),
                    split_bps: 5_000,
                },
                PackageSpec {
                    code: PackageCode::AnimalRescue,
                    endpoint: "barn-safe".into(),
                    split_bps: 5_000,
                },
            ],
            caller_bounty: 0,
            caller_reward: 100_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: true,
        };
        let pots = allocate_caller_pots(&offer).unwrap();
        assert_eq!(pots[&PackageCode::FireAndHazards].reward, 50_000);
        assert_eq!(pots[&PackageCode::AnimalRescue].reward, 50_000);

        // Full fire containment (responder 0), half of animals rescued (responder 1: 1 of 2 animals).
        let ballots = vec![
            PackageBallot {
                code: PackageCode::FireAndHazards,
                intervention_weights: BTreeMap::new(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![ObjectiveOutcome::Equal {
                    units: vec![UnitOutcome {
                        applicable: true,
                        achieved: true,
                        good_faith_eligible: false,
                        contributors: [(0, 2)].into(),
                    }],
                }],
            },
            PackageBallot {
                code: PackageCode::AnimalRescue,
                intervention_weights: BTreeMap::new(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![ObjectiveOutcome::Equal {
                    units: vec![
                        UnitOutcome {
                            applicable: true,
                            achieved: true,
                            good_faith_eligible: false,
                            contributors: [(1, 2)].into(),
                        },
                        UnitOutcome {
                            applicable: true,
                            achieved: false,
                            good_faith_eligible: false,
                            contributors: BTreeMap::new(),
                        },
                    ],
                }],
            },
        ];
        // Single-source caller only: Fire pays 50,000, Animal pays 25,000, caller retains 25,000.
        let single = settle_single_source(&offer, 2, &ballots).unwrap();
        assert_eq!(single.seat_total_sats, vec![50_000, 25_000]);
        assert_eq!(single.caller_unearned_total, 25_000);
        assert_eq!(single.per_package_earned[&PackageCode::FireAndHazards], (0, 50_000));
        assert_eq!(single.per_package_earned[&PackageCode::AnimalRescue], (0, 25_000));

        // Full v3 worked table with specialist layers (50k+450k Fire, 50k+150k Livestock):
        // Fire fully contained = 500,000 earned; half of animals = 100,000 earned (50k caller + 50k livestock, 100k retained).
        assert_eq!(settle_source_priority(&[50_000, 450_000], 500_000).unwrap(), vec![0, 0]);
        assert_eq!(settle_source_priority(&[50_000, 150_000], 100_000).unwrap(), vec![0, 100_000]);
    }

    #[test]
    fn worked_check_medicalized_ambulance_exact_sats() {
        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::Medical,
                    endpoint: "stabilized".into(),
                    split_bps: 5_000,
                },
                PackageSpec {
                    code: PackageCode::RescueAndTransport,
                    endpoint: "hospital-bay".into(),
                    split_bps: 5_000,
                },
            ],
            caller_bounty: 120_000,
            caller_reward: 400_000,
            intervener_pct: 100,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: true,
        };
        // Both services attempted; Care (Medical, seat 0) succeeds, Transport (seat 1) fails.
        let med_ballot = PackageBallot {
            code: PackageCode::Medical,
            intervention_weights: [(0, 2)].into(),
            documentation_grades: BTreeMap::new(),
            objectives: vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: true,
                    achieved: true,
                    good_faith_eligible: false,
                    contributors: [(0, 2)].into(),
                }],
            }],
        };
        let tr_fail = PackageBallot {
            code: PackageCode::RescueAndTransport,
            intervention_weights: [(1, 2)].into(),
            documentation_grades: BTreeMap::new(),
            objectives: vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: true,
                    achieved: false,
                    good_faith_eligible: false,
                    contributors: [(1, 2)].into(),
                }],
            }],
        };
        let res = settle_single_source(&offer, 2, &[med_ballot.clone(), tr_fail]).unwrap();
        assert_eq!(res.seat_bounty_sats, vec![60_000, 60_000]);
        assert_eq!(res.seat_reward_sats, vec![200_000, 0]);
        assert_eq!(res.seat_total_sats, vec![260_000, 60_000]);
        assert_eq!(res.caller_unearned_total, 200_000);
        assert_eq!(res.per_package_earned[&PackageCode::Medical], (60_000, 200_000));
        assert_eq!(res.per_package_earned[&PackageCode::RescueAndTransport], (60_000, 0));

        // Integrated single provider delivering both services earns all 520,000 sats.
        let both_seat0 = vec![
            med_ballot,
            PackageBallot {
                code: PackageCode::RescueAndTransport,
                intervention_weights: [(0, 2)].into(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![ObjectiveOutcome::Equal {
                    units: vec![UnitOutcome {
                        applicable: true,
                        achieved: true,
                        good_faith_eligible: false,
                        contributors: [(0, 2)].into(),
                    }],
                }],
            },
        ];
        let full = settle_single_source(&offer, 1, &both_seat0).unwrap();
        assert_eq!(full.seat_total_sats, vec![520_000]);
        assert_eq!(full.caller_unearned_total, 0);
    }

    #[test]
    fn worked_check_unexpected_fire_and_property_weighted_and_seats() {
        let cid = [0x33u8; 32];
        let mut sec_only = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![PackageSpec {
                code: PackageCode::PersonalSecurity,
                endpoint: "safe".into(),
                split_bps: 10_000,
            }],
            caller_bounty: 100_000,
            caller_reward: 200_000,
            intervener_pct: 100,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: false,
        };
        sec_only.freeze(&cid).unwrap();
        // Adding Fire after acceptance MUST fail.
        assert!(sec_only
            .try_add_package(PackageSpec {
                code: PackageCode::FireAndHazards,
                endpoint: "fire".into(),
                split_bps: 0,
            })
            .is_err());
        // A ballot claiming Fire cannot draw from a Security-only offer.
        assert!(settle_single_source(
            &sec_only,
            1,
            &[PackageBallot {
                code: PackageCode::FireAndHazards,
                intervention_weights: [(0, 2)].into(),
                documentation_grades: BTreeMap::new(),
                objectives: vec![],
            }]
        )
        .is_err());
        // Security-only budget stays intact for Security.
        let sec_ballot = PackageBallot {
            code: PackageCode::PersonalSecurity,
            intervention_weights: [(0, 2)].into(),
            documentation_grades: BTreeMap::new(),
            objectives: vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: true,
                    achieved: true,
                    good_faith_eligible: false,
                    contributors: [(0, 2)].into(),
                }],
            }],
        };
        let sec_res = settle_single_source(&sec_only, 1, &[sec_ballot]).unwrap();
        assert_eq!(sec_res.seat_total_sats, vec![300_000]);

        // Property-value weighting (asset A worth 300k recovered by seat 0, asset B worth 100k unrecovered)
        // on a 400,000 reward -> 300,000 to seat 0, 100,000 returned to caller; and a bond earning
        // intervention bounty in a package gets 0 documentation bounty in that same package.
        let prop_offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![PackageSpec {
                code: PackageCode::Property,
                endpoint: "vault".into(),
                split_bps: 10_000,
            }],
            caller_bounty: 100_000,
            caller_reward: 400_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: true,
        };
        let prop_ballot = PackageBallot {
            code: PackageCode::Property,
            intervention_weights: [(0, 2)].into(),
            // seat 0 intervened so its D2 documentation upload earns no doc bounty in this package; seat 1 takes the 30k doc pool!
            documentation_grades: [(0, 2), (1, 1)].into(),
            objectives: vec![ObjectiveOutcome::Property {
                assets: vec![
                    PropertyAsset {
                        id: "A".into(),
                        value_sats: 300_000,
                        recovered: true,
                        good_faith_eligible: false,
                        contributors: [(0, 2)].into(),
                    },
                    PropertyAsset {
                        id: "B".into(),
                        value_sats: 100_000,
                        recovered: false,
                        good_faith_eligible: false,
                        contributors: BTreeMap::new(),
                    },
                ],
            }],
        };
        let pr = settle_single_source(&prop_offer, 2, &[prop_ballot]).unwrap();
        assert_eq!(pr.seat_bounty_sats, vec![70_000, 30_000]);
        assert_eq!(pr.seat_reward_sats, vec![300_000, 0]);
        assert_eq!(pr.caller_unearned_reward, 100_000);

        // Seat reservations + systematic bucket draw
        let amb_offer = ServiceOffer::default_bare_distress(100_000, 200_000, 70, 0, 3);
        let cands = vec![
            SeatCandidate {
                bond_id: "b_sec".into(),
                rank_score: 90,
                offered_packages: vec![PackageCode::PersonalSecurity],
            },
            SeatCandidate {
                bond_id: "b_both".into(),
                rank_score: 80,
                offered_packages: vec![PackageCode::PersonalSecurity, PackageCode::Medical],
            },
            SeatCandidate {
                bond_id: "b_fire_only".into(),
                rank_score: 95,
                offered_packages: vec![PackageCode::FireAndHazards],
            },
            SeatCandidate {
                bond_id: "b_med".into(),
                rank_score: 70,
                offered_packages: vec![PackageCode::Medical],
            },
        ];
        let plan = reserve_seats(&amb_offer, &cands).unwrap();
        // b_fire_only offers neither Security nor Medical, so only b_sec, b_both, b_med are seated.
        assert_eq!(plan.primary_matches[&PackageCode::PersonalSecurity], Some("b_sec".into()));
        assert_eq!(plan.primary_matches[&PackageCode::Medical], Some("b_both".into()));
        assert_eq!(plan.seated, vec!["b_sec", "b_both", "b_med"]);
        assert!(plan.uncovered_packages.is_empty());

        let buckets = disputed_bucket_draw(&pr.exact_numerators, pr.exact_denominator, 20, &"00".repeat(32), "sp1-test");
        assert_eq!(buckets.iter().sum::<u32>(), 20);
    }
}
