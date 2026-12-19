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

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FundingRole {
    Offer,
    Liability,
    Misconduct,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum FundingPot {
    Bounty,
    Reward,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
pub enum SourceId {
    Caller,
    InsurerLayer(usize),
}

/// Distinct reserved output from an insurer layer for one `(package, pot)` under `Offer` role (§3.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct LayerReservation {
    pub outpoint: String,
    pub package: PackageCode,
    pub pot: FundingPot,
    pub amount_sats: u64,
}

/// Committed SP1 insurer backing layer (§3.6): opts into catalogue version, role, explicit packages,
/// insurer-only refund script, cap, and non-overlapping per-package/per-pot reservations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurerLayerSpec {
    pub layer_id: String,
    pub catalogue_version: u16,
    pub role: FundingRole,
    pub covered_packages: Vec<PackageCode>,
    pub refund_spk_hex: String,
    pub policy_cap_sats: u64,
    pub reservations: Vec<LayerReservation>,
}

/// Frozen or draft SP1 offer committing package codes, endpoints, caller splits, seat cap, and
/// optional multi-source insurer layers (§3.6).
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
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub insurer_layers: Vec<InsurerLayerSpec>,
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
            insurer_layers: vec![],
        }
    }

    /// Validates SP1 offer invariants (§3.6): known version, strictly increasing unique codes,
    /// non-empty endpoints, basis-point splits summing to 10,000, valid percentages, unique
    /// in-scope insurer layer reservations within cap, and enough seat capacity to cover funded packages.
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
        let mut offer_pkg_codes = BTreeSet::new();
        let mut funded_codes = BTreeSet::new();
        for p in &self.packages {
            let code_num = p.code.as_u8();
            if prev.is_some_and(|pv| code_num <= pv) {
                return Err("package codes must be strictly increasing with no duplicates".into());
            }
            prev = Some(code_num);
            offer_pkg_codes.insert(p.code);
            if p.endpoint.trim().is_empty() {
                return Err(format!("package {} has empty endpoint", code_num));
            }
            total_bps += p.split_bps as u32;
            if p.split_bps > 0 && (self.caller_bounty > 0 || self.caller_reward > 0) {
                funded_codes.insert(p.code);
            }
        }
        if total_bps != BPS_TOTAL as u32 {
            return Err(format!(
                "package split_bps sum to {total_bps}, expected {BPS_TOTAL}"
            ));
        }

        let mut seen_layer_ids = BTreeSet::new();
        let mut seen_outpoints = BTreeSet::new();
        for (idx, layer) in self.insurer_layers.iter().enumerate() {
            if layer.layer_id.trim().is_empty() || !seen_layer_ids.insert(layer.layer_id.as_str()) {
                return Err(format!(
                    "insurer layer {idx} has empty or duplicate layer_id"
                ));
            }
            if layer.refund_spk_hex.trim().is_empty() {
                return Err(format!(
                    "insurer layer {} missing refund script",
                    layer.layer_id
                ));
            }
            let mut prev_cov: Option<u8> = None;
            let mut cov_set = BTreeSet::new();
            for &c in &layer.covered_packages {
                let cn = c.as_u8();
                if prev_cov.is_some_and(|pv| cn <= pv) {
                    return Err(format!(
                        "insurer layer {} covered_packages must be strictly increasing",
                        layer.layer_id
                    ));
                }
                prev_cov = Some(cn);
                cov_set.insert(c);
            }
            if !layer.reservations.is_empty() {
                if layer.catalogue_version != SP1_CATALOGUE_VERSION {
                    return Err(format!(
                        "insurer layer {} catalogue_version {} != SP1 {SP1_CATALOGUE_VERSION}",
                        layer.layer_id, layer.catalogue_version
                    ));
                }
                if layer.role != FundingRole::Offer {
                    return Err(format!(
                        "insurer layer {} role {:?} cannot fund offer bounty/reward",
                        layer.layer_id, layer.role
                    ));
                }
                let mut layer_sum = 0u64;
                for res in &layer.reservations {
                    if res.outpoint.trim().is_empty()
                        || !seen_outpoints.insert(res.outpoint.as_str())
                    {
                        return Err(format!(
                            "insurer layer {} outpoint {:?} empty or promised twice",
                            layer.layer_id, res.outpoint
                        ));
                    }
                    if res.amount_sats == 0 {
                        return Err(format!(
                            "insurer layer {} reservation on {:?} has zero amount",
                            layer.layer_id, res.package
                        ));
                    }
                    if !cov_set.contains(&res.package) {
                        return Err(format!(
                            "insurer layer {} reservation {:?} outside covered_packages",
                            layer.layer_id, res.package
                        ));
                    }
                    if !offer_pkg_codes.contains(&res.package) {
                        return Err(format!(
                            "insurer layer {} reservation {:?} absent from offer packages",
                            layer.layer_id, res.package
                        ));
                    }
                    layer_sum = layer_sum.checked_add(res.amount_sats).ok_or_else(|| {
                        format!("insurer layer {} total overflows u64", layer.layer_id)
                    })?;
                    funded_codes.insert(res.package);
                }
                if layer_sum > layer.policy_cap_sats {
                    return Err(format!(
                        "insurer layer {} reservations ({layer_sum}) exceed policy_cap_sats ({})",
                        layer.layer_id, layer.policy_cap_sats
                    ));
                }
            }
        }

        if self.max_seats < funded_codes.len() {
            return Err(format!(
                "max_seats {} below funded package count {}",
                self.max_seats,
                funded_codes.len()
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
        if !self.insurer_layers.is_empty() {
            buf.extend_from_slice(&(self.insurer_layers.len() as u32).to_le_bytes());
            for layer in &self.insurer_layers {
                buf.extend_from_slice(&(layer.layer_id.len() as u32).to_le_bytes());
                buf.extend_from_slice(layer.layer_id.as_bytes());
                buf.extend_from_slice(&layer.catalogue_version.to_le_bytes());
                buf.push(match layer.role {
                    FundingRole::Offer => 1,
                    FundingRole::Liability => 2,
                    FundingRole::Misconduct => 3,
                });
                buf.extend_from_slice(&(layer.covered_packages.len() as u32).to_le_bytes());
                for &c in &layer.covered_packages {
                    buf.push(c.as_u8());
                }
                buf.extend_from_slice(&(layer.refund_spk_hex.len() as u32).to_le_bytes());
                buf.extend_from_slice(layer.refund_spk_hex.as_bytes());
                buf.extend_from_slice(&layer.policy_cap_sats.to_le_bytes());
                buf.extend_from_slice(&(layer.reservations.len() as u32).to_le_bytes());
                for res in &layer.reservations {
                    buf.extend_from_slice(&(res.outpoint.len() as u32).to_le_bytes());
                    buf.extend_from_slice(res.outpoint.as_bytes());
                    buf.push(res.package.as_u8());
                    buf.push(match res.pot {
                        FundingPot::Bounty => 1,
                        FundingPot::Reward => 2,
                    });
                    buf.extend_from_slice(&res.amount_sats.to_le_bytes());
                }
            }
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
            return Err(
                "offer is frozen after acceptance; request a linked supplementary offer".into(),
            );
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
pub fn allocate_caller_pots(
    offer: &ServiceOffer,
) -> Result<BTreeMap<PackageCode, PackagePots>, String> {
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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSourcePackagePots {
    pub code: PackageCode,
    pub caller_bounty: u64,
    pub caller_reward: u64,
    pub bounty_total: u64,
    pub intervention_bounty: u64,
    pub documentation_bounty: u64,
    pub reward_total: u64,
    pub bounty_sources: Vec<(SourceId, u64)>,
    pub reward_sources: Vec<(SourceId, u64)>,
    pub funded: bool,
}

/// Allocates caller split PLUS eligible insurer layer reservations per package & pot (§3.6).
/// Insurer additions never pass through the caller's basis-point split.
pub fn allocate_all_source_pots(
    offer: &ServiceOffer,
) -> Result<BTreeMap<PackageCode, MultiSourcePackagePots>, String> {
    let caller_pots = allocate_caller_pots(offer)?;
    let mut out = BTreeMap::new();
    for (&code, cp) in &caller_pots {
        let mut bounty_sources = Vec::new();
        let mut reward_sources = Vec::new();
        if cp.bounty_total > 0 {
            bounty_sources.push((SourceId::Caller, cp.bounty_total));
        }
        if cp.reward > 0 {
            reward_sources.push((SourceId::Caller, cp.reward));
        }
        let mut ins_b = 0u64;
        let mut ins_r = 0u64;
        for (li, layer) in offer.insurer_layers.iter().enumerate() {
            if layer.catalogue_version != SP1_CATALOGUE_VERSION
                || layer.role != FundingRole::Offer
                || !layer.covered_packages.contains(&code)
            {
                continue;
            }
            let lb: u64 = layer
                .reservations
                .iter()
                .filter(|r| r.package == code && r.pot == FundingPot::Bounty)
                .map(|r| r.amount_sats)
                .sum();
            let lr: u64 = layer
                .reservations
                .iter()
                .filter(|r| r.package == code && r.pot == FundingPot::Reward)
                .map(|r| r.amount_sats)
                .sum();
            if lb > 0 {
                ins_b = ins_b.checked_add(lb).ok_or("bounty sum overflows u64")?;
                bounty_sources.push((SourceId::InsurerLayer(li), lb));
            }
            if lr > 0 {
                ins_r = ins_r.checked_add(lr).ok_or("reward sum overflows u64")?;
                reward_sources.push((SourceId::InsurerLayer(li), lr));
            }
        }
        let bounty_total = cp
            .bounty_total
            .checked_add(ins_b)
            .ok_or("bounty total overflows u64")?;
        let reward_total = cp
            .reward
            .checked_add(ins_r)
            .ok_or("reward total overflows u64")?;
        let mut pool_weights = BTreeMap::new();
        pool_weights.insert(0u8, offer.intervener_pct as u64);
        pool_weights.insert(1u8, (100 - offer.intervener_pct) as u64);
        let sub = split_by_weights(bounty_total, &pool_weights).map_err(str::to_string)?;
        out.insert(
            code,
            MultiSourcePackagePots {
                code,
                caller_bounty: cp.bounty_total,
                caller_reward: cp.reward,
                bounty_total,
                intervention_bounty: sub[&0],
                documentation_bounty: sub[&1],
                reward_total,
                bounty_sources,
                reward_sources,
                funded: bounty_total > 0 || reward_total > 0,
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
    let pots = allocate_all_source_pots(offer)?;
    let funded: Vec<(PackageCode, u64)> = pots
        .values()
        .filter(|p| p.funded)
        .map(|p| (p.code, p.bounty_total + p.reward_total))
        .collect();
    if offer.max_seats < funded.len() {
        return Err("fewer max_seats than funded packages".into());
    }

    // One seat per bond (review of 4407ab8, finding 4): a bond listed twice is refused rather than
    // merged, so the caller sees the bad roster input instead of a silently reshaped one.
    let mut ids = BTreeSet::new();
    for c in candidates {
        if !ids.insert(c.bond_id.as_str()) {
            return Err(format!("bond {} offered more than once", c.bond_id));
        }
    }

    let mut ranked: Vec<SeatCandidate> = candidates.to_vec();
    ranked.sort_by(|a, b| {
        Reverse(a.rank_score)
            .cmp(&Reverse(b.rank_score))
            .then(a.bond_id.cmp(&b.bond_id))
    });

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

    // Maximum matching of packages `from..f` onto candidates not in `used` (Kuhn's augmenting
    // paths; at most 8 packages, so O(8 * edges)).
    fn max_matching(from: usize, f: usize, elig: &[Vec<usize>], used: &[bool]) -> usize {
        fn augment(
            p: usize,
            elig: &[Vec<usize>],
            used: &[bool],
            seen: &mut [bool],
            owner: &mut [usize],
        ) -> bool {
            for &c in &elig[p] {
                if used[c] || seen[c] {
                    continue;
                }
                seen[c] = true;
                if owner[c] == usize::MAX || augment(owner[c], elig, used, seen, owner) {
                    owner[c] = p;
                    return true;
                }
            }
            false
        }
        let mut owner = vec![usize::MAX; used.len()];
        let mut n = 0;
        for p in from..f {
            let mut seen = vec![false; used.len()];
            if augment(p, elig, used, &mut seen, &mut owner) {
                n += 1;
            }
        }
        n
    }

    // Maximum coverage first; among maximum matchings, the lexicographically best by rank in
    // ascending PackageCode order (unmatched last). Each package takes the best-ranked candidate
    // that still lets the remaining packages reach the maximum; this is exactly the optimum the
    // earlier exhaustive search returned, in polynomial time and independent of input order.
    let mut used = vec![false; ranked.len()];
    let target = max_matching(0, f, &elig_per_pkg, &used);
    let mut best_match = vec![usize::MAX; f];
    let mut matched = 0usize;
    for pos in 0..f {
        for &c in &elig_per_pkg[pos] {
            if used[c] {
                continue;
            }
            used[c] = true;
            if matched + 1 + max_matching(pos + 1, f, &elig_per_pkg, &used) == target {
                best_match[pos] = c;
                matched += 1;
                break;
            }
            used[c] = false;
        }
    }
    debug_assert_eq!(matched, target);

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
        let extras =
            split_by_weights(extra_slots as u64, &funding_weights).map_err(str::to_string)?;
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
                if cand
                    .offered_packages
                    .iter()
                    .any(|c| funded_codes.contains(c))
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

/// A restricted seat class within one service (§3.6 Seats, §5.2): the first `count` of `package`'s
/// seats, in seat-index order (primary first), go to units meeting the class's bars where possible.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct PackageClass {
    pub package: PackageCode,
    pub count: usize,
}

/// Seats each funded package is reserved before any candidate is known: one primary plus its
/// largest-remainder share of the remaining `max_seats` (the split `reserve_seats` uses).
pub fn nominal_package_seats(offer: &ServiceOffer) -> Result<BTreeMap<PackageCode, usize>, String> {
    let pots = allocate_all_source_pots(offer)?;
    let funded: BTreeMap<PackageCode, u64> = pots
        .values()
        .filter(|p| p.funded)
        .map(|p| (p.code, p.bounty_total + p.reward_total))
        .collect();
    if offer.max_seats < funded.len() {
        return Err("fewer max_seats than funded packages".into());
    }
    let extra = (offer.max_seats - funded.len()) as u64;
    let extras = if extra > 0 && !funded.is_empty() {
        split_by_weights(extra, &funded).map_err(str::to_string)?
    } else {
        funded.keys().map(|&c| (c, 0)).collect()
    };
    Ok(funded
        .keys()
        .map(|&c| (c, 1 + extras[&c] as usize))
        .collect())
}

/// Checks classes against an offer: each names a funded package; per package they fit its nominal
/// seats; in total they leave at least max(1, ⌊n/4⌋) of the offer's `max_seats` open (§5.2).
pub fn check_package_classes(offer: &ServiceOffer, classes: &[PackageClass]) -> Result<(), String> {
    let nominal = nominal_package_seats(offer)?;
    let mut per: BTreeMap<PackageCode, usize> = BTreeMap::new();
    for c in classes {
        if c.count == 0 {
            return Err("seat class reserves no seats".into());
        }
        if !nominal.contains_key(&c.package) {
            return Err(format!(
                "seat class names package {} that the offer does not fund",
                c.package.as_u8()
            ));
        }
        *per.entry(c.package).or_default() += c.count;
    }
    for (code, k) in &per {
        if *k > nominal[code] {
            return Err(format!(
                "package {} has {} seats but {k} are restricted",
                code.as_u8(),
                nominal[code]
            ));
        }
    }
    let n = offer.max_seats;
    let cap = n.saturating_sub((n / 4).max(1));
    let total: usize = per.values().sum();
    if total > cap {
        return Err(format!(
            "{total} restricted seats exceed the cap of {cap} for {n} seats (§5.2)"
        ));
    }
    Ok(())
}

/// `reserve_seats` with restricted seat classes per service (§3.6 Seats, PR #74/#75):
/// 1. maximize coverage of funded packages with distinct primaries;
/// 2. among maximum matches, maximize the restricted primaries whose unit meets their class
///    (`meets(bond_id, class index)`, which the node decides from bond, labor and the witnessed
///    five-second cut), relaxing a bar rather than leaving a service uncovered;
/// 3. break remaining ties lexicographically by rank in package order;
/// 4. within each package, its remaining restricted seats go first to the best-ranked qualifying
///    unit offering that package, then relax to the best-ranked unit offering it; open seats
///    follow by rank; vacancies are reassigned by global rank as in `reserve_seats`.
/// Returns the plan and the relaxed restricted seats as `(class index, seats)`.
pub fn reserve_seats_with_classes(
    offer: &ServiceOffer,
    candidates: &[SeatCandidate],
    classes: &[PackageClass],
    meets: &dyn Fn(&str, usize) -> bool,
) -> Result<(SeatReservationPlan, Vec<(usize, usize)>), String> {
    if classes.is_empty() {
        return Ok((reserve_seats(offer, candidates)?, Vec::new()));
    }
    check_package_classes(offer, classes)?;
    let pots = allocate_all_source_pots(offer)?;
    let funded: Vec<(PackageCode, u64)> = pots
        .values()
        .filter(|p| p.funded)
        .map(|p| (p.code, p.bounty_total + p.reward_total))
        .collect();
    let mut ids = BTreeSet::new();
    for c in candidates {
        if !ids.insert(c.bond_id.as_str()) {
            return Err(format!("bond {} offered more than once", c.bond_id));
        }
    }
    let mut ranked: Vec<SeatCandidate> = candidates.to_vec();
    ranked.sort_by(|a, b| {
        Reverse(a.rank_score)
            .cmp(&Reverse(b.rank_score))
            .then(a.bond_id.cmp(&b.bond_id))
    });
    let f = funded.len();
    let elig: Vec<Vec<usize>> = funded
        .iter()
        .map(|&(code, _)| {
            (0..ranked.len())
                .filter(|&i| ranked[i].offered_packages.contains(&code))
                .collect()
        })
        .collect();
    // restricted seats of each package in seat-index order, as class indices
    let seq: Vec<Vec<usize>> = funded
        .iter()
        .map(|&(code, _)| {
            classes
                .iter()
                .enumerate()
                .filter(|(_, c)| c.package == code)
                .flat_map(|(k, c)| std::iter::repeat(k).take(c.count))
                .collect()
        })
        .collect();
    let ok = |c: usize, k: usize| meets(&ranked[c].bond_id, k);
    // weight of seating candidate c as package p's primary: coverage dominates (16 > 8 packages),
    // then a restricted primary that meets its class
    let w = |p: usize, c: usize| -> u32 { 16 + seq[p].first().map_or(0, |&k| ok(c, k) as u32) };

    // Exact best total weight for packages `from..f` over unused candidates (subset DP; f <= 8).
    let best = |from: usize, used: &[bool]| -> u32 {
        let m = f - from;
        let mut dp: Vec<Option<u32>> = vec![None; 1 << m];
        dp[0] = Some(0);
        for c in 0..ranked.len() {
            if used[c] {
                continue;
            }
            let ps: Vec<usize> = (from..f)
                .filter(|&p| elig[p].binary_search(&c).is_ok())
                .collect();
            if ps.is_empty() {
                continue;
            }
            let prev = dp.clone();
            for (mask, v) in prev.iter().enumerate() {
                let Some(v) = v else { continue };
                for &p in &ps {
                    let bit = 1 << (p - from);
                    if mask & bit == 0 {
                        let nv = v + w(p, c);
                        let slot = &mut dp[mask | bit];
                        if slot.map_or(true, |o| nv > o) {
                            *slot = Some(nv);
                        }
                    }
                }
            }
        }
        dp.into_iter().flatten().max().unwrap_or(0)
    };

    let mut used = vec![false; ranked.len()];
    let target = best(0, &used);
    let mut primary = vec![usize::MAX; f];
    let mut acc = 0u32;
    for pos in 0..f {
        for &c in &elig[pos] {
            if used[c] {
                continue;
            }
            used[c] = true;
            if acc + w(pos, c) + best(pos + 1, &used) == target {
                primary[pos] = c;
                acc += w(pos, c);
                break;
            }
            used[c] = false;
        }
    }

    let mut relaxed: BTreeMap<usize, usize> = BTreeMap::new();
    let mut seated: BTreeSet<usize> = BTreeSet::new();
    let mut primary_matches = BTreeMap::new();
    let mut uncovered_packages = Vec::new();
    let mut reserved_counts: BTreeMap<PackageCode, usize> = BTreeMap::new();
    for (p, &(code, _)) in funded.iter().enumerate() {
        let m = primary[p];
        if m == usize::MAX {
            primary_matches.insert(code, None);
            uncovered_packages.push(code);
            reserved_counts.insert(code, 0);
            for &k in &seq[p] {
                *relaxed.entry(k).or_default() += 1;
            }
            continue;
        }
        seated.insert(m);
        primary_matches.insert(code, Some(ranked[m].bond_id.clone()));
        reserved_counts.insert(code, 1);
        if let Some(&k) = seq[p].first() {
            if !ok(m, k) {
                *relaxed.entry(k).or_default() += 1;
            }
        }
    }

    let extra_slots = offer.max_seats.saturating_sub(seated.len());
    if extra_slots > 0 && f > 0 {
        let weights: BTreeMap<PackageCode, u64> = funded.iter().copied().collect();
        let extras = split_by_weights(extra_slots as u64, &weights).map_err(str::to_string)?;
        let mut vacant = 0usize;
        for (p, &(code, _)) in funded.iter().enumerate() {
            let want = extras[&code] as usize;
            let mut filled = 0usize;
            // remaining restricted seats of this package (an uncovered package has none to fill)
            let restricted_left: &[usize] = if primary[p] == usize::MAX {
                &[]
            } else {
                seq[p].get(1..).unwrap_or(&[])
            };
            for &k in restricted_left.iter().take(want) {
                let pick = elig[p]
                    .iter()
                    .copied()
                    .find(|&c| !seated.contains(&c) && ok(c, k));
                let pick = pick.or_else(|| {
                    *relaxed.entry(k).or_default() += 1;
                    elig[p].iter().copied().find(|&c| !seated.contains(&c))
                });
                if let Some(c) = pick {
                    seated.insert(c);
                    filled += 1;
                    *reserved_counts.entry(code).or_insert(0) += 1;
                }
            }
            for &c in &elig[p] {
                if filled == want {
                    break;
                }
                if seated.insert(c) {
                    filled += 1;
                    *reserved_counts.entry(code).or_insert(0) += 1;
                }
            }
            vacant += want - filled;
        }
        if vacant > 0 {
            let codes: BTreeSet<PackageCode> = funded.iter().map(|&(c, _)| c).collect();
            for (c, cand) in ranked.iter().enumerate() {
                if vacant == 0 {
                    break;
                }
                if cand.offered_packages.iter().any(|x| codes.contains(x)) && seated.insert(c) {
                    vacant -= 1;
                }
            }
        }
    }
    let plan = SeatReservationPlan {
        seated: seated
            .into_iter()
            .map(|i| ranked[i].bond_id.clone())
            .collect(),
        primary_matches,
        reserved_counts,
        uncovered_packages,
    };
    Ok((plan, relaxed.into_iter().collect()))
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

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct UnitOutcome {
    pub applicable: bool,
    pub achieved: bool,
    pub good_faith_eligible: bool,
    /// Seat index -> contribution weight (`2` essential, `1` useful, `0` none).
    pub contributors: BTreeMap<usize, u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PropertyAsset {
    pub id: String,
    pub value_sats: u64,
    pub recovered: bool,
    pub good_faith_eligible: bool,
    /// Seat index -> contribution weight (`2` essential, `1` useful, `0` none).
    pub contributors: BTreeMap<usize, u8>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum ObjectiveOutcome {
    Equal { units: Vec<UnitOutcome> },
    Property { assets: Vec<PropertyAsset> },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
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
    /// Disputed-path draw ratios per pot, `([seat_0, ..., seat_{k-1}, caller_unearned], pot)`,
    /// numerators summing exactly to the denominator. Bounty and reward are never combined.
    pub bounty_ratio: (Vec<u64>, u64),
    pub reward_ratio: (Vec<u64>, u64),
}

/// Exact non-negative rational with u128 parts. Every operation is checked: a schedule whose exact
/// shares do not fit is rejected, never wrapped or silently floored (review of 4407ab8, finding 2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
struct Frac {
    num: u128,
    den: u128,
}

const OVERFLOW: &str =
    "SP1 settlement arithmetic exceeds exact u128 range; schedule not representable";

fn gcd_u128(mut a: u128, mut b: u128) -> u128 {
    while b != 0 {
        let t = a % b;
        a = b;
        b = t;
    }
    a.max(1)
}

fn mul(a: u128, b: u128) -> Result<u128, String> {
    a.checked_mul(b).ok_or_else(|| OVERFLOW.to_string())
}

impl Frac {
    const ZERO: Frac = Frac { num: 0, den: 1 };

    fn new(num: u128, den: u128) -> Result<Self, String> {
        if den == 0 {
            return Err("zero denominator".into());
        }
        if num == 0 {
            return Ok(Frac::ZERO);
        }
        let g = gcd_u128(num, den);
        Ok(Frac {
            num: num / g,
            den: den / g,
        })
    }

    fn int(v: u64) -> Self {
        Frac {
            num: v as u128,
            den: 1,
        }
    }

    /// `self * n / d`, reduced before multiplying to keep intermediates small.
    fn scale(self, n: u128, d: u128) -> Result<Self, String> {
        if self.num == 0 || n == 0 {
            return Ok(Frac::ZERO);
        }
        let g1 = gcd_u128(self.num, d);
        let g2 = gcd_u128(n, self.den);
        Frac::new(mul(self.num / g1, n / g2)?, mul(self.den / g2, d / g1)?)
    }

    fn add(self, rhs: Self) -> Result<Self, String> {
        if self.num == 0 {
            return Ok(rhs);
        }
        if rhs.num == 0 {
            return Ok(self);
        }
        let g = gcd_u128(self.den, rhs.den);
        let num = mul(self.num, rhs.den / g)?
            .checked_add(mul(rhs.num, self.den / g)?)
            .ok_or_else(|| OVERFLOW.to_string())?;
        Frac::new(num, mul(self.den / g, rhs.den)?)
    }

    fn add_assign(&mut self, rhs: Self) -> Result<(), String> {
        *self = self.add(rhs)?;
        Ok(())
    }

    /// `self / rhs` by exact reduced fraction multiplication.
    fn div(self, rhs: Self) -> Result<Self, String> {
        if rhs.num == 0 {
            return Err("division by zero fraction".into());
        }
        self.scale(rhs.den, rhs.num)
    }

    fn sub(self, rhs: Self) -> Result<Self, String> {
        let diff = mul(self.num, rhs.den)?
            .checked_sub(mul(rhs.num, self.den)?)
            .ok_or_else(|| "negative fraction difference".to_string())?;
        Frac::new(diff, mul(self.den, rhs.den)?)
    }

    /// `self < rhs` by exact cross-multiplication.
    fn less(self, rhs: Self) -> Result<bool, String> {
        Ok(mul(self.num, rhs.den)? < mul(rhs.num, self.den)?)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SourceSettlement {
    pub source: SourceId,
    pub layer_id: Option<String>,
    pub refund_spk_hex: Option<String>,
    pub bounty_total: u64,
    pub reward_total: u64,
    pub seat_bounty_sats: Vec<u64>,
    pub seat_reward_sats: Vec<u64>,
    pub unearned_bounty: u64,
    pub unearned_reward: u64,
    /// Per-source disputed draw ratio for bounty: `([seat_0..seat_{k-1}, source_refund], bounty_total)`.
    pub bounty_ratio: (Vec<u64>, u64),
    /// Per-source disputed draw ratio for reward: `([seat_0..seat_{k-1}, source_refund], reward_total)`.
    pub reward_ratio: (Vec<u64>, u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct MultiSourceSp1Settlement {
    pub sources: Vec<SourceSettlement>,
    pub seat_bounty_sats: Vec<u64>,
    pub seat_reward_sats: Vec<u64>,
    pub seat_total_sats: Vec<u64>,
    pub caller_unearned_bounty: u64,
    pub caller_unearned_reward: u64,
    pub caller_unearned_total: u64,
    pub per_package_earned: BTreeMap<PackageCode, (u64, u64)>,
}

fn add_pool_fraction(
    target_seats: &mut [Frac],
    unearned: &mut Frac,
    pool_frac: Frac,
    weights: &BTreeMap<usize, u8>,
) -> Result<(), String> {
    if pool_frac.num == 0 {
        return Ok(());
    }
    let total_w: u128 = weights.values().map(|&w| w as u128).sum();
    if total_w == 0 {
        return unearned.add_assign(pool_frac);
    }
    for (&idx, &w) in weights {
        if w > 0 {
            target_seats[idx].add_assign(pool_frac.scale(w as u128, total_w)?)?;
        }
    }
    Ok(())
}

/// Rounds non-negative `fracs` (last slot = `caller_unearned`) to whole satoshis summing exactly to
/// `total_sats`, by largest remainder, ties by canonical slot order (`0..seat_count`, caller last).
fn round_frac_slice(total_sats: u64, fracs: &[Frac]) -> Result<Vec<u64>, String> {
    let mut floors: Vec<u64> = Vec::with_capacity(fracs.len());
    let mut rems: Vec<Frac> = Vec::with_capacity(fracs.len());
    let mut sum_floor: u128 = 0;
    for &f in fracs {
        let q = f.num / f.den;
        sum_floor += q;
        floors.push(u64::try_from(q).map_err(|_| OVERFLOW.to_string())?);
        rems.push(Frac::new(f.num % f.den, f.den)?);
    }
    if sum_floor > total_sats as u128 {
        return Err("SP1 shares exceed the pot".into());
    }
    let mut rem_sats = total_sats - sum_floor as u64;
    let mut order: Vec<usize> = (0..fracs.len()).collect();
    // insertion sort with checked comparisons (at most k + 1 slots)
    for i in 1..order.len() {
        let mut j = i;
        while j > 0 {
            let (a, b) = (order[j - 1], order[j]);
            // b goes first if its remainder is larger, or equal with a lower index
            let b_first = rems[a].less(rems[b])? || (!rems[b].less(rems[a])? && b < a);
            if !b_first {
                break;
            }
            order.swap(j - 1, j);
            j -= 1;
        }
    }
    for idx in order {
        if rem_sats == 0 {
            break;
        }
        if fracs[idx].num > 0 {
            floors[idx] += 1;
            rem_sats -= 1;
        }
    }
    if rem_sats != 0 {
        return Err("SP1 shares do not account for the whole pot".into());
    }
    Ok(floors)
}

/// Rejects a ballot set that is not a complete, well-formed answer for the accepted offer before any
/// money is computed (review of 4407ab8, finding 3): every funded package has exactly one ballot (an
/// explicitly unanswered package is a ballot with no weights, grades or objectives); every seat is
/// inside the roster; every weight and grade is 0, 1 or 2; property assets have unique, non-empty
/// IDs; no ballot names a package outside the offer.
pub fn validate_ballots(
    offer: &ServiceOffer,
    seat_count: usize,
    ballots: &[PackageBallot],
) -> Result<(), String> {
    let pots = allocate_all_source_pots(offer)?;
    let mut seen = BTreeSet::new();
    let check = |what: &str, m: &BTreeMap<usize, u8>| -> Result<(), String> {
        for (&i, &w) in m {
            if i >= seat_count {
                return Err(format!(
                    "{what}: seat {i} is outside the {seat_count}-seat roster"
                ));
            }
            if w > 2 {
                return Err(format!("{what}: seat {i} weight {w} is not 0, 1 or 2"));
            }
        }
        Ok(())
    };
    for b in ballots {
        if !pots.contains_key(&b.code) {
            return Err(format!(
                "ballot references package {} not present in accepted offer",
                b.code.as_u8()
            ));
        }
        if !seen.insert(b.code) {
            return Err(format!("duplicate ballot for package {}", b.code.as_u8()));
        }
        check("intervention", &b.intervention_weights)?;
        check("documentation", &b.documentation_grades)?;
        for o in &b.objectives {
            match o {
                ObjectiveOutcome::Equal { units } => {
                    for u in units {
                        check("unit contributor", &u.contributors)?;
                    }
                }
                ObjectiveOutcome::Property { assets } => {
                    let mut ids = BTreeSet::new();
                    for a in assets {
                        if a.id.is_empty() || !ids.insert(a.id.as_str()) {
                            return Err(format!("property asset id {:?} empty or repeated", a.id));
                        }
                        check("asset contributor", &a.contributors)?;
                    }
                }
            }
        }
    }
    for (code, p) in &pots {
        if p.funded && !seen.contains(code) {
            return Err(format!(
                "no ballot for funded package {} (an unanswered package needs an explicit empty ballot)",
                code.as_u8()
            ));
        }
    }
    Ok(())
}

fn compute_package_shares(
    pkg: &MultiSourcePackagePots,
    b: &PackageBallot,
    seat_count: usize,
    good_faith_pct: u8,
) -> Result<(Vec<Frac>, Frac, Vec<Frac>, Frac, Frac, Frac), String> {
    let mut seat_bounty = vec![Frac::ZERO; seat_count];
    let mut unearned_bounty = Frac::ZERO;
    let mut seat_reward = vec![Frac::ZERO; seat_count];
    let mut unearned_reward = Frac::ZERO;

    let int_w: BTreeMap<usize, u8> = b
        .intervention_weights
        .iter()
        .filter(|(_, &w)| w > 0)
        .map(|(&i, &w)| (i, w))
        .collect();
    let doc_w: BTreeMap<usize, u8> = b
        .documentation_grades
        .iter()
        .filter(|(i, &g)| g > 0 && !int_w.contains_key(i))
        .map(|(&i, &g)| (i, g))
        .collect();
    let earned_b = match (!int_w.is_empty(), !doc_w.is_empty()) {
        (true, true) => {
            let (ib, db) = (
                Frac::int(pkg.intervention_bounty),
                Frac::int(pkg.documentation_bounty),
            );
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, ib, &int_w)?;
            add_pool_fraction(&mut seat_bounty, &mut unearned_bounty, db, &doc_w)?;
            Frac::int(pkg.bounty_total)
        }
        (true, false) => {
            add_pool_fraction(
                &mut seat_bounty,
                &mut unearned_bounty,
                Frac::int(pkg.bounty_total),
                &int_w,
            )?;
            Frac::int(pkg.bounty_total)
        }
        (false, true) => {
            add_pool_fraction(
                &mut seat_bounty,
                &mut unearned_bounty,
                Frac::int(pkg.bounty_total),
                &doc_w,
            )?;
            Frac::int(pkg.bounty_total)
        }
        (false, false) => {
            unearned_bounty.add_assign(Frac::int(pkg.bounty_total))?;
            Frac::ZERO
        }
    };

    let gf = good_faith_pct as u128;
    let applicable: Vec<&ObjectiveOutcome> = b
        .objectives
        .iter()
        .filter(|o| match o {
            ObjectiveOutcome::Equal { units } => units.iter().any(|u| u.applicable),
            ObjectiveOutcome::Property { assets } => assets.iter().any(|a| a.value_sats > 0),
        })
        .collect();
    let mut pkg_r_earned = Frac::ZERO;
    if applicable.is_empty() || pkg.reward_total == 0 {
        unearned_reward.add_assign(Frac::int(pkg.reward_total))?;
    } else {
        let obj_share = Frac::new(pkg.reward_total as u128, applicable.len() as u128)?;
        let settle_unit = |share: Frac,
                           achieved: bool,
                           gf_ok: bool,
                           contrib: &BTreeMap<usize, u8>,
                           seat_reward: &mut [Frac],
                           unearned: &mut Frac,
                           earned: &mut Frac|
         -> Result<(), String> {
            let has = contrib.values().any(|&w| w > 0);
            let paid = if achieved && has {
                share
            } else if gf_ok && has && gf > 0 {
                share.scale(gf, 100)?
            } else {
                Frac::ZERO
            };
            add_pool_fraction(seat_reward, unearned, paid, contrib)?;
            earned.add_assign(paid)?;
            let rest = share.sub(paid)?;
            unearned.add_assign(rest)
        };
        for obj in applicable {
            match obj {
                ObjectiveOutcome::Equal { units } => {
                    let app: Vec<&UnitOutcome> = units.iter().filter(|u| u.applicable).collect();
                    let unit_share = obj_share.scale(1, app.len() as u128)?;
                    for u in app {
                        settle_unit(
                            unit_share,
                            u.achieved,
                            u.good_faith_eligible,
                            &u.contributors,
                            &mut seat_reward,
                            &mut unearned_reward,
                            &mut pkg_r_earned,
                        )?;
                    }
                }
                ObjectiveOutcome::Property { assets } => {
                    let total_val: u128 = assets.iter().map(|a| a.value_sats as u128).sum();
                    for a in assets.iter().filter(|a| a.value_sats > 0) {
                        let share = obj_share.scale(a.value_sats as u128, total_val)?;
                        settle_unit(
                            share,
                            a.recovered,
                            a.good_faith_eligible,
                            &a.contributors,
                            &mut seat_reward,
                            &mut unearned_reward,
                            &mut pkg_r_earned,
                        )?;
                    }
                }
            }
        }
    }

    Ok((
        seat_bounty,
        unearned_bounty,
        seat_reward,
        unearned_reward,
        earned_b,
        pkg_r_earned,
    ))
}

fn allocate_pot_to_sources(
    ordered_sources: &[(SourceId, u64)],
    seat_shares: &[Frac],
    src_seats: &mut BTreeMap<SourceId, Vec<Frac>>,
    src_refund: &mut BTreeMap<SourceId, Frac>,
) -> Result<Frac, String> {
    let mut net_earned = Frac::ZERO;
    for &s in seat_shares {
        net_earned.add_assign(s)?;
    }
    let mut rem = net_earned;
    for &(src, cap_u64) in ordered_sources {
        let cap = Frac::int(cap_u64);
        let drawn = if rem.less(cap)? { rem } else { cap };
        rem = rem.sub(drawn)?;
        let left = cap.sub(drawn)?;
        if left.num > 0 {
            src_refund
                .entry(src)
                .or_insert(Frac::ZERO)
                .add_assign(left)?;
        }
        if drawn.num > 0 && net_earned.num > 0 {
            let entry = src_seats
                .entry(src)
                .or_insert_with(|| vec![Frac::ZERO; seat_shares.len()]);
            for (i, &sh) in seat_shares.iter().enumerate() {
                if sh.num > 0 {
                    let w = sh.div(net_earned)?;
                    entry[i].add_assign(drawn.scale(w.num, w.den)?)?;
                }
            }
        }
    }
    if rem.num != 0 {
        return Err("SP1 net earned amount exceeds committed sources".into());
    }
    Ok(net_earned)
}

/// Settles a single-source SP1 offer under §3.6 & §11.4.1 with exact, checked rational arithmetic.
/// Bounty and reward are settled and rounded as separate pots.
pub fn settle_single_source(
    offer: &ServiceOffer,
    seat_count: usize,
    ballots: &[PackageBallot],
) -> Result<Sp1Settlement, String> {
    if !offer.insurer_layers.is_empty() {
        return Err("multi-source offer with insurer_layers requires settle_multi_source".into());
    }
    validate_ballots(offer, seat_count, ballots)?;
    let pots = allocate_all_source_pots(offer)?;
    let ballot_map: BTreeMap<PackageCode, &PackageBallot> =
        ballots.iter().map(|b| (b.code, b)).collect();

    let mut seat_bounty = vec![Frac::ZERO; seat_count];
    let mut unearned_bounty = Frac::ZERO;
    let mut seat_reward = vec![Frac::ZERO; seat_count];
    let mut unearned_reward = Frac::ZERO;
    let mut per_pkg_bounty_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();
    let mut per_pkg_reward_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();

    for (&code, pkg) in &pots {
        per_pkg_bounty_earned.insert(code, Frac::ZERO);
        per_pkg_reward_earned.insert(code, Frac::ZERO);
        if !pkg.funded {
            continue;
        }
        let (sb, ub, sr, ur, eb, er) =
            compute_package_shares(pkg, ballot_map[&code], seat_count, offer.good_faith_pct)?;
        for i in 0..seat_count {
            seat_bounty[i].add_assign(sb[i])?;
            seat_reward[i].add_assign(sr[i])?;
        }
        unearned_bounty.add_assign(ub)?;
        unearned_reward.add_assign(ur)?;
        per_pkg_bounty_earned.insert(code, eb);
        per_pkg_reward_earned.insert(code, er);
    }

    let mut bounty_vec = seat_bounty;
    bounty_vec.push(unearned_bounty);
    let rounded_b = round_frac_slice(offer.caller_bounty, &bounty_vec)?;
    let mut reward_vec = seat_reward;
    reward_vec.push(unearned_reward);
    let rounded_r = round_frac_slice(offer.caller_reward, &reward_vec)?;

    let per_package_earned = pots
        .keys()
        .map(|&code| {
            let (bf, rf) = (per_pkg_bounty_earned[&code], per_pkg_reward_earned[&code]);
            (code, ((bf.num / bf.den) as u64, (rf.num / rf.den) as u64))
        })
        .collect();

    let seat_bounty_sats = rounded_b[..seat_count].to_vec();
    let seat_reward_sats = rounded_r[..seat_count].to_vec();
    let seat_total_sats = seat_bounty_sats
        .iter()
        .zip(&seat_reward_sats)
        .map(|(b, r)| b + r)
        .collect();
    Ok(Sp1Settlement {
        seat_bounty_sats,
        seat_reward_sats,
        seat_total_sats,
        caller_unearned_bounty: rounded_b[seat_count],
        caller_unearned_reward: rounded_r[seat_count],
        caller_unearned_total: rounded_b[seat_count] + rounded_r[seat_count],
        per_package_earned,
        bounty_ratio: (rounded_b, offer.caller_bounty),
        reward_ratio: (rounded_r, offer.caller_reward),
    })
}

/// Settles an SP1 single- or multi-source offer (§3.6) with caller-first priority draw per
/// `(package, pot)`, Q4/Q6 fault shares refunded without boosting teammates, and independent
/// per-source rounding & ratios (never sending insurer funds to the caller).
pub fn settle_multi_source(
    offer: &ServiceOffer,
    seat_count: usize,
    ballots: &[PackageBallot],
    q4_and_q6: &[usize],
) -> Result<MultiSourceSp1Settlement, String> {
    validate_ballots(offer, seat_count, ballots)?;
    let pots = allocate_all_source_pots(offer)?;
    let ballot_map: BTreeMap<PackageCode, &PackageBallot> =
        ballots.iter().map(|b| (b.code, b)).collect();

    let mut ordered_sources: Vec<(SourceId, Option<String>, Option<String>, u64, u64)> = vec![(
        SourceId::Caller,
        None,
        None,
        offer.caller_bounty,
        offer.caller_reward,
    )];
    for (li, layer) in offer.insurer_layers.iter().enumerate() {
        let lb: u64 = layer
            .reservations
            .iter()
            .filter(|r| r.pot == FundingPot::Bounty)
            .map(|r| r.amount_sats)
            .sum();
        let lr: u64 = layer
            .reservations
            .iter()
            .filter(|r| r.pot == FundingPot::Reward)
            .map(|r| r.amount_sats)
            .sum();
        if lb > 0 || lr > 0 {
            ordered_sources.push((
                SourceId::InsurerLayer(li),
                Some(layer.layer_id.clone()),
                Some(layer.refund_spk_hex.clone()),
                lb,
                lr,
            ));
        }
    }

    let mut src_b_seats: BTreeMap<SourceId, Vec<Frac>> = BTreeMap::new();
    let mut src_b_refund: BTreeMap<SourceId, Frac> = BTreeMap::new();
    let mut src_r_seats: BTreeMap<SourceId, Vec<Frac>> = BTreeMap::new();
    let mut src_r_refund: BTreeMap<SourceId, Frac> = BTreeMap::new();
    let mut per_pkg_bounty_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();
    let mut per_pkg_reward_earned: BTreeMap<PackageCode, Frac> = BTreeMap::new();

    for (&code, pkg) in &pots {
        per_pkg_bounty_earned.insert(code, Frac::ZERO);
        per_pkg_reward_earned.insert(code, Frac::ZERO);
        if !pkg.funded {
            continue;
        }
        let (mut sb, _ub, mut sr, _ur, _eb, _er) =
            compute_package_shares(pkg, ballot_map[&code], seat_count, offer.good_faith_pct)?;
        for &s in q4_and_q6 {
            if s < seat_count {
                sb[s] = Frac::ZERO;
                sr[s] = Frac::ZERO;
            }
        }
        let net_b = allocate_pot_to_sources(
            &pkg.bounty_sources,
            &sb,
            &mut src_b_seats,
            &mut src_b_refund,
        )?;
        let net_r = allocate_pot_to_sources(
            &pkg.reward_sources,
            &sr,
            &mut src_r_seats,
            &mut src_r_refund,
        )?;
        per_pkg_bounty_earned.insert(code, net_b);
        per_pkg_reward_earned.insert(code, net_r);
    }

    let mut sources = Vec::with_capacity(ordered_sources.len());
    let mut agg_bounty = vec![0u64; seat_count];
    let mut agg_reward = vec![0u64; seat_count];

    for (src, layer_id, refund_spk_hex, b_tot, r_tot) in ordered_sources {
        let mut b_vec = src_b_seats
            .get(&src)
            .cloned()
            .unwrap_or_else(|| vec![Frac::ZERO; seat_count]);
        b_vec.push(*src_b_refund.get(&src).unwrap_or(&Frac::ZERO));
        let rb = round_frac_slice(b_tot, &b_vec)?;

        let mut r_vec = src_r_seats
            .get(&src)
            .cloned()
            .unwrap_or_else(|| vec![Frac::ZERO; seat_count]);
        r_vec.push(*src_r_refund.get(&src).unwrap_or(&Frac::ZERO));
        let rr = round_frac_slice(r_tot, &r_vec)?;

        for i in 0..seat_count {
            agg_bounty[i] += rb[i];
            agg_reward[i] += rr[i];
        }
        debug_assert_eq!(rb.iter().sum::<u64>(), b_tot);
        debug_assert_eq!(rr.iter().sum::<u64>(), r_tot);
        sources.push(SourceSettlement {
            source: src,
            layer_id,
            refund_spk_hex,
            bounty_total: b_tot,
            reward_total: r_tot,
            seat_bounty_sats: rb[..seat_count].to_vec(),
            seat_reward_sats: rr[..seat_count].to_vec(),
            unearned_bounty: rb[seat_count],
            unearned_reward: rr[seat_count],
            bounty_ratio: (rb, b_tot),
            reward_ratio: (rr, r_tot),
        });
    }

    let seat_total_sats = agg_bounty
        .iter()
        .zip(&agg_reward)
        .map(|(b, r)| b + r)
        .collect();
    let per_package_earned = pots
        .keys()
        .map(|&code| {
            let (bf, rf) = (per_pkg_bounty_earned[&code], per_pkg_reward_earned[&code]);
            (code, ((bf.num / bf.den) as u64, (rf.num / rf.den) as u64))
        })
        .collect();
    let caller = &sources[0];
    Ok(MultiSourceSp1Settlement {
        caller_unearned_bounty: caller.unearned_bounty,
        caller_unearned_reward: caller.unearned_reward,
        caller_unearned_total: caller.unearned_bounty + caller.unearned_reward,
        sources,
        seat_bounty_sats: agg_bounty,
        seat_reward_sats: agg_reward,
        seat_total_sats,
        per_package_earned,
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
            insurer_layers: vec![],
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
            assign_indivisible_recording(&[
                PackageCode::FireAndHazards,
                PackageCode::PersonalSecurity
            ]),
            Some(PackageCode::PersonalSecurity)
        );
    }

    #[test]
    fn python_service_packages_rounding_and_conservation() {
        let m1: BTreeMap<u8, u64> = [(7, 1), (4, 1)].into();
        assert_eq!(split_by_weights(1, &m1).unwrap(), [(4, 1), (7, 0)].into());
        let m2: BTreeMap<u8, u64> = [(1, 70), (3, 20), (6, 10)].into();
        assert_eq!(
            split_by_weights(2, &m2).unwrap(),
            [(1, 2), (3, 0), (6, 0)].into()
        );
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
            insurer_layers: vec![],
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
        assert_eq!(
            single.per_package_earned[&PackageCode::FireAndHazards],
            (0, 50_000)
        );
        assert_eq!(
            single.per_package_earned[&PackageCode::AnimalRescue],
            (0, 25_000)
        );

        // Full v3 worked table with specialist layers (50k+450k Fire, 50k+150k Livestock):
        // Fire fully contained = 500,000 earned; half of animals = 100,000 earned (50k caller + 50k livestock, 100k retained).
        assert_eq!(
            settle_source_priority(&[50_000, 450_000], 500_000).unwrap(),
            vec![0, 0]
        );
        assert_eq!(
            settle_source_priority(&[50_000, 150_000], 100_000).unwrap(),
            vec![0, 100_000]
        );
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
            insurer_layers: vec![],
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
        assert_eq!(
            res.per_package_earned[&PackageCode::Medical],
            (60_000, 200_000)
        );
        assert_eq!(
            res.per_package_earned[&PackageCode::RescueAndTransport],
            (60_000, 0)
        );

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
            insurer_layers: vec![],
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
            insurer_layers: vec![],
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
        assert_eq!(
            plan.primary_matches[&PackageCode::PersonalSecurity],
            Some("b_sec".into())
        );
        assert_eq!(
            plan.primary_matches[&PackageCode::Medical],
            Some("b_both".into())
        );
        assert_eq!(plan.seated, vec!["b_sec", "b_both", "b_med"]);
        assert!(plan.uncovered_packages.is_empty());

        for (nums, den) in [&pr.bounty_ratio, &pr.reward_ratio] {
            assert_eq!(nums.iter().sum::<u64>(), *den);
            let buckets = disputed_bucket_draw(nums, *den, 20, &"00".repeat(32), "sp1-test");
            assert_eq!(buckets.iter().sum::<u32>(), 20);
        }
    }

    #[test]
    fn multi_source_burning_farm_caps_scopes_q4_and_per_source_ratios() {
        let spk_fire =
            "51201111111111111111111111111111111111111111111111111111111111111111".to_string();
        let spk_live =
            "51202222222222222222222222222222222222222222222222222222222222222222".to_string();
        let spk_sec =
            "51203333333333333333333333333333333333333333333333333333333333333333".to_string();

        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::FireAndHazards,
                    endpoint: "fire-ep".into(),
                    split_bps: 5_000,
                },
                PackageSpec {
                    code: PackageCode::AnimalRescue,
                    endpoint: "barn-ep".into(),
                    split_bps: 5_000,
                },
            ],
            caller_bounty: 0,
            caller_reward: 100_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: true,
            insurer_layers: vec![
                InsurerLayerSpec {
                    layer_id: "fire-specialist".into(),
                    catalogue_version: SP1_CATALOGUE_VERSION,
                    role: FundingRole::Offer,
                    covered_packages: vec![PackageCode::FireAndHazards],
                    refund_spk_hex: spk_fire,
                    policy_cap_sats: 450_000,
                    reservations: vec![LayerReservation {
                        outpoint: "aa".repeat(32) + ":0",
                        package: PackageCode::FireAndHazards,
                        pot: FundingPot::Reward,
                        amount_sats: 450_000,
                    }],
                },
                InsurerLayerSpec {
                    layer_id: "livestock-insurer".into(),
                    catalogue_version: SP1_CATALOGUE_VERSION,
                    role: FundingRole::Offer,
                    covered_packages: vec![PackageCode::AnimalRescue],
                    refund_spk_hex: spk_live.clone(),
                    policy_cap_sats: 150_000,
                    reservations: vec![LayerReservation {
                        outpoint: "bb".repeat(32) + ":0",
                        package: PackageCode::AnimalRescue,
                        pot: FundingPot::Reward,
                        amount_sats: 150_000,
                    }],
                },
                // Security-only policy with 0 reservations on Fire/Animal contributes 0
                InsurerLayerSpec {
                    layer_id: "security-only".into(),
                    catalogue_version: SP1_CATALOGUE_VERSION,
                    role: FundingRole::Offer,
                    covered_packages: vec![PackageCode::PersonalSecurity],
                    refund_spk_hex: spk_sec,
                    policy_cap_sats: 500_000,
                    reservations: vec![],
                },
            ],
        };
        offer
            .validate()
            .expect("valid multi-source Burning Farm offer");
        assert!(
            settle_single_source(&offer, 2, &[]).is_err(),
            "single-source must refuse multi-source offer"
        );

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

        // Full Fire (500,000 -> seat 0) + half Animal (100,000 -> seat 1); Livestock retains 100,000; caller pays all 100,000.
        let ms = settle_multi_source(&offer, 2, &ballots, &[]).unwrap();
        assert_eq!(ms.seat_total_sats, vec![500_000, 100_000]);
        assert_eq!(ms.caller_unearned_total, 0);
        assert_eq!(ms.sources.len(), 3);
        // Caller: 50k Fire -> seat 0, 50k Animal -> seat 1
        assert_eq!(ms.sources[0].seat_reward_sats, vec![50_000, 50_000]);
        assert_eq!(ms.sources[0].unearned_reward, 0);
        // Fire specialist: 450k -> seat 0
        assert_eq!(ms.sources[1].seat_reward_sats, vec![450_000, 0]);
        assert_eq!(ms.sources[1].unearned_reward, 0);
        // Livestock insurer: 50k -> seat 1, 100k -> Livestock refund (never caller!)
        assert_eq!(ms.sources[2].seat_reward_sats, vec![0, 50_000]);
        assert_eq!(ms.sources[2].unearned_reward, 100_000);
        assert_eq!(
            ms.sources[2].refund_spk_hex.as_deref(),
            Some(spk_live.as_str())
        );
        for src in &ms.sources {
            assert_eq!(src.bounty_ratio.0.iter().sum::<u64>(), src.bounty_ratio.1);
            assert_eq!(src.reward_ratio.0.iter().sum::<u64>(), src.reward_ratio.1);
            let draw = disputed_bucket_draw(
                &src.reward_ratio.0,
                src.reward_ratio.1,
                20,
                &"11".repeat(32),
                "bf",
            );
            assert_eq!(
                draw.iter().sum::<u32>(),
                if src.reward_total > 0 { 20 } else { 0 }
            );
        }

        // Q4 on seat 1 (Livestock): caller 50k + Livestock 150k untouched because priority draw only draws net_earned = 0!
        let ms_q4 = settle_multi_source(&offer, 2, &ballots, &[1]).unwrap();
        assert_eq!(ms_q4.seat_total_sats, vec![500_000, 0]);
        assert_eq!(ms_q4.caller_unearned_reward, 50_000);
        assert_eq!(ms_q4.sources[2].unearned_reward, 150_000);

        // Pre-partitioned 300k layer: 150k/150k ok, duplicate outpoint refused, wrong role / out-of-scope refused
        let mut bad_dup = offer.clone();
        bad_dup.insurer_layers[1].reservations[0].outpoint =
            bad_dup.insurer_layers[0].reservations[0].outpoint.clone();
        assert!(bad_dup.validate().is_err());

        let mut bad_role = offer.clone();
        bad_role.insurer_layers[0].role = FundingRole::Liability;
        assert!(bad_role.validate().is_err());

        let mut bad_scope = offer.clone();
        bad_scope.insurer_layers[0].covered_packages = vec![PackageCode::Medical];
        assert!(bad_scope.validate().is_err());

        let mut bad_cap = offer.clone();
        bad_cap.insurer_layers[0].policy_cap_sats = 449_999;
        assert!(bad_cap.validate().is_err());
    }
}
