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
/// Maximum Package 01 apprehension/capture share of the package reward (50%).
pub const MAX_CAPTURE_SHARE_BPS: u16 = 5_000;
/// Default Package 01 apprehension/capture share (50%, provisional).
pub const DEFAULT_CAPTURE_SHARE_BPS: u16 = 5_000;
/// Maximum recorded monitoring wait for the 100% transfer tier (6 hours in seconds).
pub const MAX_MONITORING_WAIT_SECS: u64 = 6 * 3600;

fn default_max_capture_share_bps() -> u16 {
    MAX_CAPTURE_SHARE_BPS
}

fn default_max_good_faith_pct() -> u8 {
    100
}

fn default_true_bool() -> bool {
    true
}

fn is_false(b: &bool) -> bool {
    !*b
}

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
    WitnessAndDeterrence = 9,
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
            9 => Some(PackageCode::WitnessAndDeterrence),
            _ => None,
        }
    }

    pub fn as_u8(self) -> u8 {
        self as u8
    }
}

/// Checks SP1 package codes: strictly increasing unique codes, and `09 WitnessAndDeterrence`
/// never combined with `01 PersonalSecurity` or `02 Property` for the same offer.
pub fn check_package_codes(codes: &[PackageCode]) -> Result<(), String> {
    let mut prev: Option<u8> = None;
    let mut has_09 = false;
    let mut has_01_or_02 = false;
    for &c in codes {
        let cn = c.as_u8();
        if prev.is_some_and(|pv| cn <= pv) {
            return Err("package codes must be strictly increasing with no duplicates".into());
        }
        prev = Some(cn);
        if c == PackageCode::WitnessAndDeterrence {
            has_09 = true;
        }
        if matches!(c, PackageCode::PersonalSecurity | PackageCode::Property) {
            has_01_or_02 = true;
        }
    }
    if has_09 && has_01_or_02 {
        return Err("package 09 cannot be combined with package 01 or 02 in one offer".into());
    }
    Ok(())
}

/// Checks that `capture_share_bps` is within `0..=5_000` and only non-zero when Package 01 is present.
pub fn check_capture_share(codes: &[PackageCode], capture_share_bps: u16) -> Result<(), String> {
    if capture_share_bps > MAX_CAPTURE_SHARE_BPS {
        return Err(format!(
            "capture_share_bps {capture_share_bps} exceeds maximum {MAX_CAPTURE_SHARE_BPS}"
        ));
    }
    if capture_share_bps > 0 && !codes.contains(&PackageCode::PersonalSecurity) {
        return Err("capture_share_bps must be 0 when package 01 is not in the offer".into());
    }
    Ok(())
}

/// Whether an insurer layer's limits cover an offer's `capture_share_bps` and `good_faith_pct`.
pub fn layer_covers(
    capture_share_bps: u16,
    good_faith_pct: u8,
    max_capture_share_bps: u16,
    max_good_faith_pct: u8,
) -> bool {
    capture_share_bps <= max_capture_share_bps && good_faith_pct <= max_good_faith_pct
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
/// insurer-only refund script, cap, capture/good-faith limits, and non-overlapping per-package/per-pot
/// reservations.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurerLayerSpec {
    pub layer_id: String,
    pub catalogue_version: u16,
    pub role: FundingRole,
    pub covered_packages: Vec<PackageCode>,
    pub refund_spk_hex: String,
    pub policy_cap_sats: u64,
    pub reservations: Vec<LayerReservation>,
    /// Highest Package 01 capture share (bps) this layer accepts (default 5,000).
    #[serde(default = "default_max_capture_share_bps")]
    pub max_capture_share_bps: u16,
    /// Highest good-faith percentage (0..=100) this layer accepts (default 100).
    #[serde(default = "default_max_good_faith_pct")]
    pub max_good_faith_pct: u8,
}

impl InsurerLayerSpec {
    pub fn covers_offer(&self, offer: &ServiceOffer) -> bool {
        layer_covers(
            offer.capture_share_bps,
            offer.good_faith_pct,
            self.max_capture_share_bps,
            self.max_good_faith_pct,
        )
    }
}

/// Frozen or draft SP1 offer committing package codes, endpoints, caller splits, seat cap,
/// Package 01 capture share, and optional multi-source insurer layers (§3.6).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServiceOffer {
    pub catalogue_version: u16,
    pub packages: Vec<PackageSpec>,
    pub caller_bounty: u64,
    pub caller_reward: u64,
    pub intervener_pct: u8,
    pub good_faith_pct: u8,
    /// Part of Package 01's reward offered for apprehension (`0..=5_000` bps; default `5_000` on
    /// offers with Package 01, must be `0` without Package 01).
    #[serde(default)]
    pub capture_share_bps: u16,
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
            capture_share_bps: DEFAULT_CAPTURE_SHARE_BPS,
            max_seats,
            frozen: false,
            insurer_layers: vec![],
        }
    }

    /// Validates SP1 offer invariants (§3.6): known version, strictly increasing unique codes,
    /// 09 excluded with 01/02, capture share bounds & Package 01 requirement, non-empty endpoints,
    /// basis-point splits summing to 10,000, valid percentages, unique in-scope insurer layer
    /// reservations within cap and insurer limits, and enough seat capacity to cover funded packages.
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
        let codes: Vec<PackageCode> = self.packages.iter().map(|p| p.code).collect();
        check_package_codes(&codes)?;
        check_capture_share(&codes, self.capture_share_bps)?;
        let mut total_bps = 0u32;
        let mut offer_pkg_codes = BTreeSet::new();
        let mut funded_codes = BTreeSet::new();
        for p in &self.packages {
            let code_num = p.code.as_u8();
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
                return Err(format!("insurer layer {idx} has empty or duplicate layer_id"));
            }
            if layer.refund_spk_hex.trim().is_empty() {
                return Err(format!("insurer layer {} missing refund script", layer.layer_id));
            }
            if layer.max_capture_share_bps > MAX_CAPTURE_SHARE_BPS {
                return Err(format!(
                    "insurer layer {} max_capture_share_bps {} exceeds {MAX_CAPTURE_SHARE_BPS}",
                    layer.layer_id, layer.max_capture_share_bps
                ));
            }
            if layer.max_good_faith_pct > 100 {
                return Err(format!(
                    "insurer layer {} max_good_faith_pct {} exceeds 100",
                    layer.layer_id, layer.max_good_faith_pct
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
                if !layer.covers_offer(self) {
                    return Err(format!(
                        "insurer layer {} does not cover offer capture_share_bps {} / good_faith_pct {}",
                        layer.layer_id, self.capture_share_bps, self.good_faith_pct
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
                    layer_sum = layer_sum
                        .checked_add(res.amount_sats)
                        .ok_or_else(|| format!("insurer layer {} total overflows u64", layer.layer_id))?;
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
        buf.extend_from_slice(&self.capture_share_bps.to_le_bytes());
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
                buf.extend_from_slice(&layer.max_capture_share_bps.to_le_bytes());
                buf.push(layer.max_good_faith_pct);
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
                || !layer.covers_offer(offer)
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
    ranked.sort_by(|a, b| Reverse(a.rank_score).cmp(&Reverse(b.rank_score)).then(a.bond_id.cmp(&b.bond_id)));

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
        fn augment(p: usize, elig: &[Vec<usize>], used: &[bool], seen: &mut [bool], owner: &mut [usize]) -> bool {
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
    Ok(funded.keys().map(|&c| (c, 1 + extras[&c] as usize)).collect())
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
            return Err(format!("seat class names package {} that the offer does not fund", c.package.as_u8()));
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
        return Err(format!("{total} restricted seats exceed the cap of {cap} for {n} seats (§5.2)"));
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
    ranked.sort_by(|a, b| Reverse(a.rank_score).cmp(&Reverse(b.rank_score)).then(a.bond_id.cmp(&b.bond_id)));
    let f = funded.len();
    let elig: Vec<Vec<usize>> = funded
        .iter()
        .map(|&(code, _)| {
            (0..ranked.len()).filter(|&i| ranked[i].offered_packages.contains(&code)).collect()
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
            let ps: Vec<usize> = (from..f).filter(|&p| elig[p].binary_search(&c).is_ok()).collect();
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
            let restricted_left: &[usize] = if primary[p] == usize::MAX { &[] } else { seq[p].get(1..).unwrap_or(&[]) };
            for &k in restricted_left.iter().take(want) {
                let pick = elig[p].iter().copied().find(|&c| !seated.contains(&c) && ok(c, k));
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
        seated: seated.into_iter().map(|i| ranked[i].bond_id.clone()).collect(),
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

/// Whether the incident had a proven aggressor, evidenced absence of one, or uncertain status.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AggressorState {
    Proven,
    None,
    Uncertain,
}

/// Highest tier reached for one proven aggressor in Package 01 (§11.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum ApprehensionTier {
    None,
    Identification,
    Restraint,
    Transfer,
}

/// Who recorded a signed clip referenced during Package 01 monitoring (§11.4.1).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum ClipSource {
    Seat(usize),
    DeclaredSystem,
    UndeclaredSystem,
}

/// Signed clip interval metadata derived from `Msg::Evidence` records on the case log.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct SignedClip {
    pub clip_id: String,
    pub source: ClipSource,
    /// Recording stream identifier (device + camera + session). Empty strings cannot bridge a gap.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stream: String,
    /// True when the recorder rolled automatically to this file from the previous segment on the
    /// same stream (as opposed to starting fresh or resuming after a deliberate pause).
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_rollover: bool,
    pub start_secs: u64,
    pub end_secs: u64,
}

/// One paid bond's continuous recording view during a monitoring interval.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoringView {
    pub restrained: bool,
    pub began_secs: u64,
}

/// One contiguous interval of the recorded wait between restraint and police transfer.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct MonitoringInterval {
    pub duration_secs: u64,
    pub views: BTreeMap<usize, MonitoringView>,
    pub declared_system: bool,
    pub undeclared_system: bool,
    /// True for an uncovered automatic file-rollover pause (<= `CLIP_JOIN_SECS`) on a named stream.
    /// Pays nobody, counts toward total wait and toward the 1/10 uncovered rollover cap (§11.4.1).
    #[serde(default, skip_serializing_if = "is_false")]
    pub rollover_pause: bool,
}

/// The longest pause between two clips of one recording stream that is still an automatic file
/// rollover (provisional, §11.4.1).
pub const CLIP_JOIN_SECS: u64 = 10;

/// Uncovered automatic rollover pauses may total at most `wait / MAX_UNCOVERED_ROLLOVER_DEN` (§11.4.1).
pub const MAX_UNCOVERED_ROLLOVER_DEN: u64 = 10;

/// Allowed difference (seconds) between a clip's stated length and its MP4 container duration.
pub const CLIP_DURATION_TOLERANCE_SECS: u64 = 5;

/// Allowed skew (seconds) between a clip's stated end and the block time anchoring it (Bitcoin 2h rule).
pub const CLIP_ANCHOR_SKEW_SECS: u64 = 7_200;

/// Derives contiguous monitoring intervals from signed clip timestamps and the restrainer set.
///
/// Arbitrators only select which signed clips are valid and belong to the transfer wait; the node
/// computes exact interval lengths, unbroken run starts, uncovered automatic rollover pauses, and
/// overlaps from the signed clip times so two honest arbitrators cannot disagree by a second (§11.4.1).
pub fn derive_monitoring_intervals(
    clips: &[SignedClip],
    restrainers: &BTreeSet<usize>,
) -> Result<Vec<MonitoringInterval>, String> {
    if clips.is_empty() {
        return Err("no valid monitoring clips selected for transfer".into());
    }
    for c in clips {
        if c.end_secs < c.start_secs {
            return Err(format!(
                "clip {} has end_secs {} < start_secs {}",
                c.clip_id, c.end_secs, c.start_secs
            ));
        }
    }
    let min_start = clips.iter().map(|c| c.start_secs).min().unwrap();
    let max_end = clips.iter().map(|c| c.end_secs).max().unwrap();

    if min_start == max_end {
        let mut views = BTreeMap::new();
        let mut declared_system = false;
        let mut undeclared_system = false;
        for c in clips {
            match c.source {
                ClipSource::Seat(s) => {
                    views.insert(
                        s,
                        MonitoringView {
                            restrained: restrainers.contains(&s),
                            began_secs: min_start,
                        },
                    );
                }
                ClipSource::DeclaredSystem => declared_system = true,
                ClipSource::UndeclaredSystem => undeclared_system = true,
            }
        }
        return Ok(vec![MonitoringInterval {
            duration_secs: 0,
            views,
            declared_system,
            undeclared_system,
            rollover_pause: false,
        }]);
    }

    let span = max_end
        .checked_sub(min_start)
        .ok_or_else(|| "monitoring span underflow".to_string())?;
    if span > MAX_MONITORING_WAIT_SECS {
        return Err(format!(
            "monitoring wait {span}s exceeds maximum {MAX_MONITORING_WAIT_SECS}s"
        ));
    }

    // Group positive-duration clips by recording stream. Clips without a stream ID are isolated
    // so they can never bridge a positive gap (even from the same seat).
    type StreamKey = (ClipSource, Option<String>, usize);
    let mut groups: BTreeMap<StreamKey, Vec<&SignedClip>> = BTreeMap::new();
    let mut pts: BTreeSet<u64> = BTreeSet::new();
    pts.insert(min_start);
    pts.insert(max_end);
    for (idx, c) in clips.iter().enumerate() {
        pts.insert(c.start_secs);
        pts.insert(c.end_secs);
        if c.end_secs > c.start_secs {
            let key = if !c.stream.is_empty() {
                (c.source, Some(c.stream.clone()), 0)
            } else {
                (c.source, None, idx)
            };
            groups.entry(key).or_default().push(c);
        }
    }

    // Build active filmed segments `(start, end, run_began)` and rollover bridges `(gap_start, gap_end)`.
    // Rollover bridges never extend a clip's active filmed coverage: seconds nobody filmed stay empty.
    let mut seat_active: BTreeMap<usize, Vec<(u64, u64, u64)>> = BTreeMap::new();
    let mut sys_declared: Vec<(u64, u64)> = Vec::new();
    let mut sys_undeclared: Vec<(u64, u64)> = Vec::new();
    let mut rollover_bridges: Vec<(u64, u64)> = Vec::new();

    for ((source, stream_name, _), mut segs) in groups {
        let named = stream_name.is_some();
        segs.sort_by(|a, b| (a.start_secs, a.end_secs, &a.clip_id).cmp(&(b.start_secs, b.end_secs, &b.clip_id)));
        let mut run_began = segs[0].start_secs;
        let mut cur_end = segs[0].end_secs;
        let mut active: Vec<(u64, u64, u64)> = vec![(segs[0].start_secs, segs[0].end_secs, run_began)];
        for c in segs.into_iter().skip(1) {
            if c.start_secs <= cur_end {
                cur_end = cur_end.max(c.end_secs);
            } else if named && c.auto_rollover && c.start_secs - cur_end <= CLIP_JOIN_SECS {
                rollover_bridges.push((cur_end, c.start_secs));
                cur_end = c.end_secs;
            } else {
                run_began = c.start_secs;
                cur_end = c.end_secs;
            }
            active.push((c.start_secs, c.end_secs, run_began));
        }
        match source {
            ClipSource::Seat(s) => seat_active.entry(s).or_default().extend(active),
            ClipSource::DeclaredSystem => {
                sys_declared.extend(active.into_iter().map(|(s, e, _)| (s, e)));
            }
            ClipSource::UndeclaredSystem => {
                sys_undeclared.extend(active.into_iter().map(|(s, e, _)| (s, e)));
            }
        }
    }

    let sorted_pts: Vec<u64> = pts.into_iter().collect();
    let mut out: Vec<MonitoringInterval> = Vec::new();
    let mut prev_seat_began: BTreeMap<usize, u64> = BTreeMap::new();
    let mut uncovered_rollover_secs = 0u64;

    for w in sorted_pts.windows(2) {
        let (t0, t1) = (w[0], w[1]);
        if t1 <= t0 {
            continue;
        }
        let duration_secs = t1 - t0;
        let mut views = BTreeMap::new();
        let mut next_seat_began: BTreeMap<usize, u64> = BTreeMap::new();
        for (&seat, segs) in &seat_active {
            if let Some(min_rb) = segs
                .iter()
                .filter(|&&(s, e, _)| s <= t0 && t1 <= e)
                .map(|&(_, _, rb)| rb)
                .min()
            {
                let began = prev_seat_began
                    .get(&seat)
                    .map_or(min_rb, |&pb| pb.min(min_rb));
                next_seat_began.insert(seat, began);
                views.insert(
                    seat,
                    MonitoringView {
                        restrained: restrainers.contains(&seat),
                        began_secs: began,
                    },
                );
            }
        }
        prev_seat_began = next_seat_began;

        let declared_system = sys_declared.iter().any(|&(s, e)| s <= t0 && t1 <= e);
        let undeclared_system = sys_undeclared.iter().any(|&(s, e)| s <= t0 && t1 <= e);
        let mut rollover_pause = false;
        if views.is_empty() && !declared_system && !undeclared_system {
            if rollover_bridges.iter().any(|&(s, e)| s <= t0 && t1 <= e) {
                rollover_pause = true;
                uncovered_rollover_secs = uncovered_rollover_secs.saturating_add(duration_secs);
            } else {
                return Err(format!("monitoring gap between {t0} and {t1}"));
            }
        }
        if let Some(last) = out.last_mut() {
            let same = last.views == views
                && last.declared_system == declared_system
                && last.undeclared_system == undeclared_system
                && last.rollover_pause == rollover_pause;
            if let (true, Some(sum)) = (same, last.duration_secs.checked_add(duration_secs)) {
                last.duration_secs = sum;
                continue;
            }
        }
        out.push(MonitoringInterval {
            duration_secs,
            views,
            declared_system,
            undeclared_system,
            rollover_pause,
        });
    }
    if uncovered_rollover_secs.saturating_mul(MAX_UNCOVERED_ROLLOVER_DEN) > span {
        return Err(format!(
            "uncovered rollover pauses ({uncovered_rollover_secs}s) exceed 1/{MAX_UNCOVERED_ROLLOVER_DEN} of wait ({span}s)"
        ));
    }
    Ok(out)
}

/// Reads an ISO BMFF (`.mp4` / `.mov`) container's duration in seconds (rounded to nearest second).
/// Checks `moov -> mvhd` (v0 and v1), falling back to the longest `moov -> trak -> mdia -> mdhd`
/// duration when `mvhd.duration == 0`. Returns `None` on non-MP4 or truncated/malformed input.
pub fn mp4_duration_secs(bytes: &[u8]) -> Option<u64> {
    fn iter_boxes(buf: &[u8], mut f: impl FnMut([u8; 4], &[u8])) {
        let mut pos = 0usize;
        while pos + 8 <= buf.len() {
            let size32 = u32::from_be_bytes([buf[pos], buf[pos + 1], buf[pos + 2], buf[pos + 3]]) as u64;
            let kind = [buf[pos + 4], buf[pos + 5], buf[pos + 6], buf[pos + 7]];
            let (hdr, total) = if size32 == 1 {
                if pos + 16 > buf.len() {
                    break;
                }
                let ext = u64::from_be_bytes([
                    buf[pos + 8],
                    buf[pos + 9],
                    buf[pos + 10],
                    buf[pos + 11],
                    buf[pos + 12],
                    buf[pos + 13],
                    buf[pos + 14],
                    buf[pos + 15],
                ]);
                (16usize, ext)
            } else if size32 == 0 {
                (8usize, (buf.len() - pos) as u64)
            } else {
                (8usize, size32)
            };
            if total < hdr as u64 {
                break;
            }
            let Some(end_u64) = (pos as u64).checked_add(total) else { break };
            let Ok(end) = usize::try_from(end_u64) else { break };
            if end > buf.len() {
                break;
            }
            f(kind, &buf[pos + hdr..end]);
            pos = end;
        }
    }

    fn parse_header_secs(payload: &[u8]) -> Option<u64> {
        let version = *payload.first()?;
        let (timescale, duration): (u64, u64) = match version {
            0 if payload.len() >= 20 => {
                let ts = u32::from_be_bytes([payload[12], payload[13], payload[14], payload[15]]) as u64;
                let dur = u32::from_be_bytes([payload[16], payload[17], payload[18], payload[19]]) as u64;
                (ts, dur)
            }
            1 if payload.len() >= 32 => {
                let ts = u32::from_be_bytes([payload[20], payload[21], payload[22], payload[23]]) as u64;
                let dur = u64::from_be_bytes([
                    payload[24],
                    payload[25],
                    payload[26],
                    payload[27],
                    payload[28],
                    payload[29],
                    payload[30],
                    payload[31],
                ]);
                (ts, dur)
            }
            _ => return None,
        };
        if timescale == 0 || duration == 0 {
            return None;
        }
        let rounded = ((duration as u128).saturating_add((timescale as u128) / 2)) / (timescale as u128);
        u64::try_from(rounded).ok()
    }

    let mut mvhd_secs: Option<u64> = None;
    let mut mdhd_max: Option<u64> = None;
    iter_boxes(bytes, |kind, payload| {
        if &kind == b"moov" {
            iter_boxes(payload, |mk, mp| match &mk {
                b"mvhd" => {
                    if mvhd_secs.is_none() {
                        mvhd_secs = parse_header_secs(mp);
                    }
                }
                b"trak" => {
                    iter_boxes(mp, |tk, tp| {
                        if &tk == b"mdia" {
                            iter_boxes(tp, |dk, dp| {
                                if &dk == b"mdhd" {
                                    if let Some(secs) = parse_header_secs(dp) {
                                        mdhd_max = Some(mdhd_max.map_or(secs, |m| m.max(secs)));
                                    }
                                }
                            });
                        }
                    });
                }
                _ => {}
            });
        }
    });
    mvhd_secs.or(mdhd_max)
}

/// Checks that a clip's stated length `(end_secs - start_secs)` matches the video's container
/// duration within `CLIP_DURATION_TOLERANCE_SECS`.
pub fn check_clip_duration(start_secs: u64, end_secs: u64, video_secs: u64) -> Result<(), String> {
    if end_secs < start_secs {
        return Err(format!("clip end_secs {end_secs} < start_secs {start_secs}"));
    }
    let stated = end_secs - start_secs;
    if stated.abs_diff(video_secs) > CLIP_DURATION_TOLERANCE_SECS {
        return Err(format!(
            "stated clip duration {stated}s disagrees with video duration {video_secs}s (tolerance {CLIP_DURATION_TOLERANCE_SECS}s)"
        ));
    }
    Ok(())
}

/// Parses `bytes` as MP4 and checks that `end_secs - start_secs` matches its container duration.
pub fn verify_clip_bytes(bytes: &[u8], start_secs: u64, end_secs: u64) -> Result<u64, String> {
    let video_secs = mp4_duration_secs(bytes)
        .ok_or_else(|| "could not read MP4 duration from clip bytes".to_string())?;
    check_clip_duration(start_secs, end_secs, video_secs)?;
    Ok(video_secs)
}

/// Checks that a clip's stated end is not impossibly after the block time that anchored it.
pub fn check_clip_anchor_end(end_secs: u64, anchor_block_time_secs: u64) -> Result<(), String> {
    let limit = anchor_block_time_secs.saturating_add(CLIP_ANCHOR_SKEW_SECS);
    if end_secs > limit {
        return Err(format!(
            "clip end_secs {end_secs} exceeds anchor block time {anchor_block_time_secs} + {CLIP_ANCHOR_SKEW_SECS}s skew"
        ));
    }
    Ok(())
}

/// Per-aggressor outcome inside Package 01's apprehension ballot (§11.4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AggressorOutcome {
    pub tier: ApprehensionTier,
    pub attempt: bool,
    pub killed: bool,
    pub released: bool,
    #[serde(default = "default_true_bool")]
    pub signed: bool,
    /// Seat index -> contribution weight (`2` / `1` / `0`) for the 10% identification tier.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub identifiers: BTreeMap<usize, u8>,
    /// Seat index -> contribution weight (`2` / `1` / `0`) for restraint / transfer (67%) / attempt.
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub apprehenders: BTreeMap<usize, u8>,
    /// Continuous monitoring intervals covering restraint to transfer (required when `tier == Transfer`).
    /// When `monitoring_clips` is non-empty, nodes derive this field deterministically from signed clips.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub monitoring_intervals: Vec<MonitoringInterval>,
    /// The signed clips the arbitrator found valid for the wait, each with the times its recorder signed.
    /// The ballot carries them so that what a recorder signs later cannot change what was judged.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub monitoring_clips: Vec<SignedClip>,
}

impl AggressorOutcome {
    /// Resolves `monitoring_clips` against the case's signed clip catalog into `monitoring_intervals`.
    /// Rejects missing clips or hand-typed `monitoring_intervals` that disagree with the derived set.
    pub fn resolve_monitoring_clips(
        &mut self,
        catalog: &BTreeSet<SignedClip>,
    ) -> Result<(), String> {
        if self.tier != ApprehensionTier::Transfer || self.monitoring_clips.is_empty() {
            return Ok(());
        }
        let mut resolved = self.monitoring_clips.clone();
        resolved.sort();
        resolved.dedup();
        for (k, c) in resolved.iter().enumerate() {
            if !catalog.contains(c) {
                return Err(format!("monitoring clip {} ({:?}) is not in the signed evidence with these times", c.clip_id, c.source));
            }
            // one file counts once, whoever lists it
            if resolved[..k].iter().any(|x| x.clip_id == c.clip_id) {
                return Err(format!("monitoring clip {} named twice, as two listings of one file", c.clip_id));
            }
        }
        let restrainers: BTreeSet<usize> = self
            .apprehenders
            .iter()
            .filter(|(_, &w)| w > 0)
            .map(|(&s, _)| s)
            .collect();
        let derived = derive_monitoring_intervals(&resolved, &restrainers)?;
        if self.monitoring_intervals.is_empty() {
            self.monitoring_intervals = derived;
        } else {
            let mut probe = self.clone();
            probe.canonicalize();
            if probe.monitoring_intervals != derived {
                return Err("hand-typed monitoring_intervals disagree with signed clips".into());
            }
        }
        Ok(())
    }

    /// Takes the pay of the seats in `zero` out of this outcome. The moments a faulted seat
    /// recorded still happened and still prove the wait, so they stay in it: the next view of the
    /// same moment is paid, and if there is none that time goes back to the sources (§11.4.1).
    pub fn strip_seats(&mut self, zero: &[usize]) {
        for s in zero {
            self.identifiers.remove(s);
            self.apprehenders.remove(s);
        }
        for iv in &mut self.monitoring_intervals {
            let had = !iv.views.is_empty();
            iv.views.retain(|b, _| !zero.contains(b));
            if had && iv.views.is_empty() {
                iv.undeclared_system = true; // recorded, by nobody who is paid
            }
        }
        // (the clips were already read into the intervals, which are what is paid)
        self.monitoring_clips.clear();
    }

    /// The same finding written one way, so that equal findings make equal votes: no zero weights,
    /// no wait on a tier that has none, and touching intervals with the same views in one piece.
    /// It never changes what anyone is paid.
    pub fn canonicalize(&mut self) {
        self.identifiers.retain(|_, w| *w > 0);
        self.apprehenders.retain(|_, w| *w > 0);
        if self.tier != ApprehensionTier::Transfer {
            self.monitoring_intervals.clear();
            self.monitoring_clips.clear();
            return;
        }
        if !self.monitoring_clips.is_empty() {
            self.monitoring_clips.sort();
            self.monitoring_clips.dedup();
        }
        // a wait of no length is split by the number of intervals: leave it as it is. An interval
        // nobody recorded stays too, so that it is still refused.
        if self.monitoring_intervals.iter().all(|x| x.duration_secs == 0) {
            return;
        }
        let mut out: Vec<MonitoringInterval> = Vec::new();
        for iv in std::mem::take(&mut self.monitoring_intervals) {
            let recorded = !iv.views.is_empty()
                || iv.declared_system
                || iv.undeclared_system
                || iv.rollover_pause;
            if iv.duration_secs == 0 && recorded {
                continue;
            }
            if let Some(last) = out.last_mut() {
                let same = last.views == iv.views
                    && last.declared_system == iv.declared_system
                    && last.undeclared_system == iv.undeclared_system
                    && last.rollover_pause == iv.rollover_pause;
                if let (true, Some(sum)) = (same, last.duration_secs.checked_add(iv.duration_secs)) {
                    last.duration_secs = sum;
                    continue;
                }
            }
            out.push(iv);
        }
        self.monitoring_intervals = out;
    }
}

/// Package 01 apprehension findings (`objective_ballot.py`).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ApprehensionBallot {
    pub aggressor: AggressorState,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub aggressors: Vec<AggressorOutcome>,
}

/// Which alert pays an act when transitioning from Package 09 to a linked Package 01 alert.
/// The change happens at the earliest valid acceptance timestamp, never waiting for block confirmation.
/// If no acceptance exists, or all views together cannot settle `began_secs`, Package 09 applies.
pub fn package_of_change(began_secs: Option<u64>, accepted_secs: &[u64]) -> PackageCode {
    let Some(&first) = accepted_secs.iter().min() else {
        return PackageCode::WitnessAndDeterrence;
    };
    match began_secs {
        Some(b) if b > first => PackageCode::PersonalSecurity,
        _ => PackageCode::WitnessAndDeterrence,
    }
}

/// Exact rational `(num, den)` monitoring shares per paid seat across `intervals`.
/// Enforces continuity (no completely unrecorded interval) and the 6-hour recording limit.
/// Per moment: restrainer's own views take priority, else oldest unbroken view(s).
pub fn monitoring_shares(
    intervals: &[MonitoringInterval],
) -> Result<BTreeMap<usize, (u128, u128)>, String> {
    let map = compute_monitoring_shares(intervals)?;
    Ok(map.into_iter().map(|(k, f)| (k, (f.num, f.den))).collect())
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct PackageBallot {
    pub code: PackageCode,
    /// Seat index -> best intervention material contribution weight (`2` / `1` / `0`).
    pub intervention_weights: BTreeMap<usize, u8>,
    /// Seat index -> best documentation grade (`D2 = 2` / `D1 = 1` / `D0 = 0`).
    pub documentation_grades: BTreeMap<usize, u8>,
    pub objectives: Vec<ObjectiveOutcome>,
    /// Optional Package 01 apprehension findings (`None` on non-01 packages or legacy ballots).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub apprehension: Option<ApprehensionBallot>,
}

impl PackageBallot {
    /// Resolves any clip-referenced monitoring waits in this ballot against `catalog`.
    pub fn resolve_monitoring_clips(
        &mut self,
        catalog: &BTreeSet<SignedClip>,
    ) -> Result<(), String> {
        if let Some(ref mut app) = self.apprehension {
            for ag in &mut app.aggressors {
                ag.resolve_monitoring_clips(catalog)?;
            }
        }
        Ok(())
    }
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

const OVERFLOW: &str = "SP1 settlement arithmetic exceeds exact u128 range; schedule not representable";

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
        Ok(Frac { num: num / g, den: den / g })
    }

    fn int(v: u64) -> Self {
        Frac { num: v as u128, den: 1 }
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

fn compute_monitoring_shares(
    intervals: &[MonitoringInterval],
) -> Result<BTreeMap<usize, Frac>, String> {
    if intervals.is_empty()
        || intervals.iter().any(|x| {
            if x.rollover_pause {
                !x.views.is_empty() || x.declared_system || x.undeclared_system
            } else {
                x.views.is_empty() && !x.declared_system && !x.undeclared_system
            }
        })
    {
        return Err("monitoring wait is not continuous".into());
    }
    let mut total = 0u64;
    let mut rollover_secs = 0u64;
    for x in intervals {
        total = total
            .checked_add(x.duration_secs)
            .ok_or_else(|| "monitoring wait duration overflows u64".to_string())?;
        if x.rollover_pause {
            rollover_secs = rollover_secs
                .checked_add(x.duration_secs)
                .ok_or_else(|| "rollover pause duration overflows u64".to_string())?;
        }
    }
    if total > MAX_MONITORING_WAIT_SECS {
        return Err(format!(
            "monitoring wait {total}s exceeds maximum {MAX_MONITORING_WAIT_SECS}s"
        ));
    }
    if rollover_secs.saturating_mul(MAX_UNCOVERED_ROLLOVER_DEN) > total {
        return Err(format!(
            "uncovered rollover pauses ({rollover_secs}s) exceed 1/{MAX_UNCOVERED_ROLLOVER_DEN} of wait ({total}s)"
        ));
    }
    let mut out: BTreeMap<usize, Frac> = BTreeMap::new();
    for x in intervals {
        if x.declared_system || x.views.is_empty() {
            continue;
        }
        let mut paid: Vec<usize> = x
            .views
            .iter()
            .filter(|(_, v)| v.restrained)
            .map(|(&b, _)| b)
            .collect();
        if paid.is_empty() {
            let oldest = x.views.values().map(|v| v.began_secs).min().unwrap();
            paid = x
                .views
                .iter()
                .filter(|(_, v)| v.began_secs == oldest)
                .map(|(&b, _)| b)
                .collect();
        }
        let part = if total > 0 {
            Frac::new(x.duration_secs as u128, total as u128)?
        } else {
            Frac::new(1, intervals.len() as u128)?
        };
        let each = part.scale(1, paid.len() as u128)?;
        for bond in paid {
            let entry = out.entry(bond).or_insert(Frac::ZERO);
            entry.add_assign(each)?;
        }
    }
    Ok(out)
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
                return Err(format!("{what}: seat {i} is outside the {seat_count}-seat roster"));
            }
            if w > 2 {
                return Err(format!("{what}: seat {i} weight {w} is not 0, 1 or 2"));
            }
        }
        Ok(())
    };
    for b in ballots {
        if !pots.contains_key(&b.code) {
            return Err(format!("ballot references package {} not present in accepted offer", b.code.as_u8()));
        }
        if !seen.insert(b.code) {
            return Err(format!("duplicate ballot for package {}", b.code.as_u8()));
        }
        check("intervention", &b.intervention_weights)?;
        check("documentation", &b.documentation_grades)?;
        if let Some(ref app) = b.apprehension {
            if b.code != PackageCode::PersonalSecurity {
                return Err("apprehension findings are only valid on package 01".into());
            }
            if app.aggressor != AggressorState::Proven && !app.aggressors.is_empty() {
                return Err("non-proven aggressor state cannot carry aggressor outcomes".into());
            }
            if app.aggressor == AggressorState::Proven && app.aggressors.is_empty() {
                return Err("proven aggressor state requires at least one aggressor outcome".into());
            }
            for ag in &app.aggressors {
                if (ag.killed || ag.released)
                    && !matches!(ag.tier, ApprehensionTier::None | ApprehensionTier::Identification)
                {
                    return Err("killed or released aggressor cannot exceed identification tier".into());
                }
                check("identifier", &ag.identifiers)?;
                check("apprehender", &ag.apprehenders)?;
                for iv in &ag.monitoring_intervals {
                    for &seat in iv.views.keys() {
                        if seat >= seat_count {
                            return Err(format!(
                                "monitoring: seat {seat} is outside the {seat_count}-seat roster"
                            ));
                        }
                    }
                }
                if ag.tier == ApprehensionTier::Transfer {
                    compute_monitoring_shares(&ag.monitoring_intervals)?;
                }
            }
        }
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
    capture_share_bps: u16,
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
    let use_capture =
        pkg.code == PackageCode::PersonalSecurity && capture_share_bps > 0 && pkg.reward_total > 0;
    let (prot_pot, app_pot, agg_state) = if use_capture {
        let state = b
            .apprehension
            .as_ref()
            .map(|a| a.aggressor)
            .unwrap_or(AggressorState::Uncertain);
        if state == AggressorState::None {
            (Frac::int(pkg.reward_total), Frac::ZERO, state)
        } else {
            let a = Frac::int(pkg.reward_total).scale(capture_share_bps as u128, BPS_TOTAL as u128)?;
            let p = Frac::int(pkg.reward_total).sub(a)?;
            (p, a, state)
        }
    } else {
        (Frac::int(pkg.reward_total), Frac::ZERO, AggressorState::None)
    };

    let applicable: Vec<&ObjectiveOutcome> = b
        .objectives
        .iter()
        .filter(|o| match o {
            ObjectiveOutcome::Equal { units } => units.iter().any(|u| u.applicable),
            ObjectiveOutcome::Property { assets } => assets.iter().any(|a| a.value_sats > 0),
        })
        .collect();
    let mut pkg_r_earned = Frac::ZERO;
    if applicable.is_empty() || prot_pot.num == 0 {
        unearned_reward.add_assign(prot_pot)?;
    } else {
        let obj_share = prot_pot.scale(1, applicable.len() as u128)?;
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

    if app_pot.num > 0 {
        if agg_state != AggressorState::Proven {
            unearned_reward.add_assign(app_pot)?;
        } else {
            let ags = &b.apprehension.as_ref().unwrap().aggressors;
            let per_agg = app_pot.scale(1, ags.len() as u128)?;
            for ag in ags {
                let mut ident = Frac::ZERO;
                let mut caught = Frac::ZERO;
                let mut monitors_total = Frac::ZERO;
                match ag.tier {
                    ApprehensionTier::Transfer => {
                        caught = per_agg.scale(67, 100)?;
                        let mon_pool = per_agg.scale(33, 100)?;
                        let mon_shares = compute_monitoring_shares(&ag.monitoring_intervals)?;
                        for (seat, frac) in mon_shares {
                            let amt = mon_pool.scale(frac.num, frac.den)?;
                            seat_reward[seat].add_assign(amt)?;
                            monitors_total.add_assign(amt)?;
                            pkg_r_earned.add_assign(amt)?;
                        }
                    }
                    ApprehensionTier::Restraint => {
                        caught = per_agg.scale(1, 2)?;
                    }
                    ApprehensionTier::Identification => {
                        ident = per_agg.scale(1, 10)?;
                        if ag.attempt && ag.signed && !ag.killed && !ag.released && gf > 0 {
                            caught = per_agg.scale(4, 10)?.scale(gf, 100)?;
                        }
                    }
                    ApprehensionTier::None => {
                        if ag.attempt && ag.signed && !ag.killed && !ag.released && gf > 0 {
                            caught = per_agg.scale(1, 2)?.scale(gf, 100)?;
                        }
                    }
                }
                let ret = per_agg.sub(ident)?.sub(caught)?.sub(monitors_total)?;
                unearned_reward.add_assign(ret)?;
                if ident.num > 0 {
                    if ag.identifiers.values().any(|&w| w > 0) {
                        pkg_r_earned.add_assign(ident)?;
                    }
                    add_pool_fraction(&mut seat_reward, &mut unearned_reward, ident, &ag.identifiers)?;
                }
                if caught.num > 0 {
                    if ag.apprehenders.values().any(|&w| w > 0) {
                        pkg_r_earned.add_assign(caught)?;
                    }
                    add_pool_fraction(&mut seat_reward, &mut unearned_reward, caught, &ag.apprehenders)?;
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
        let (sb, ub, sr, ur, eb, er) = compute_package_shares(
            pkg,
            ballot_map[&code],
            seat_count,
            offer.good_faith_pct,
            offer.capture_share_bps,
        )?;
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
        let (mut sb, _ub, mut sr, _ur, _eb, _er) = compute_package_shares(
            pkg,
            ballot_map[&code],
            seat_count,
            offer.good_faith_pct,
            offer.capture_share_bps,
        )?;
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
            capture_share_bps: 0,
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
            apprehension: None,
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
            capture_share_bps: 0,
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
                apprehension: None,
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
                apprehension: None,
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
            capture_share_bps: 0,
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
            apprehension: None,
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
            apprehension: None,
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
                apprehension: None,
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
            capture_share_bps: 0,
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
                apprehension: None,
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
            apprehension: None,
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
            capture_share_bps: 0,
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
            apprehension: None,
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

        for (nums, den) in [&pr.bounty_ratio, &pr.reward_ratio] {
            assert_eq!(nums.iter().sum::<u64>(), *den);
            let buckets = disputed_bucket_draw(nums, *den, 20, &"00".repeat(32), "sp1-test");
            assert_eq!(buckets.iter().sum::<u32>(), 20);
        }
    }

    #[test]
    fn multi_source_burning_farm_caps_scopes_q4_and_per_source_ratios() {
        let spk_fire = "51201111111111111111111111111111111111111111111111111111111111111111".to_string();
        let spk_live = "51202222222222222222222222222222222222222222222222222222222222222222".to_string();
        let spk_sec = "51203333333333333333333333333333333333333333333333333333333333333333".to_string();

        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec { code: PackageCode::FireAndHazards, endpoint: "fire-ep".into(), split_bps: 5_000 },
                PackageSpec { code: PackageCode::AnimalRescue, endpoint: "barn-ep".into(), split_bps: 5_000 },
            ],
            caller_bounty: 0,
            caller_reward: 100_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            capture_share_bps: 0,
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
                    max_capture_share_bps: MAX_CAPTURE_SHARE_BPS,
                    max_good_faith_pct: 100,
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
                    max_capture_share_bps: MAX_CAPTURE_SHARE_BPS,
                    max_good_faith_pct: 100,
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
                    max_capture_share_bps: MAX_CAPTURE_SHARE_BPS,
                    max_good_faith_pct: 100,
                },
            ],
        };
        offer.validate().expect("valid multi-source Burning Farm offer");
        assert!(settle_single_source(&offer, 2, &[]).is_err(), "single-source must refuse multi-source offer");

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
                apprehension: None,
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
                apprehension: None,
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
        assert_eq!(ms.sources[2].refund_spk_hex.as_deref(), Some(spk_live.as_str()));
        for src in &ms.sources {
            assert_eq!(src.bounty_ratio.0.iter().sum::<u64>(), src.bounty_ratio.1);
            assert_eq!(src.reward_ratio.0.iter().sum::<u64>(), src.reward_ratio.1);
            let draw = disputed_bucket_draw(&src.reward_ratio.0, src.reward_ratio.1, 20, &"11".repeat(32), "bf");
            assert_eq!(draw.iter().sum::<u32>(), if src.reward_total > 0 { 20 } else { 0 });
        }

        // Q4 on seat 1 (Livestock): caller 50k + Livestock 150k untouched because priority draw only draws net_earned = 0!
        let ms_q4 = settle_multi_source(&offer, 2, &ballots, &[1]).unwrap();
        assert_eq!(ms_q4.seat_total_sats, vec![500_000, 0]);
        assert_eq!(ms_q4.caller_unearned_reward, 50_000);
        assert_eq!(ms_q4.sources[2].unearned_reward, 150_000);

        // Pre-partitioned 300k layer: 150k/150k ok, duplicate outpoint refused, wrong role / out-of-scope refused
        let mut bad_dup = offer.clone();
        bad_dup.insurer_layers[1].reservations[0].outpoint = bad_dup.insurer_layers[0].reservations[0].outpoint.clone();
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

    #[test]
    fn whitepaper_pr85_service_packages_vectors() {
        use PackageCode::*;
        // test_witness_package
        assert!(check_package_codes(&[Medical, WitnessAndDeterrence]).is_ok());
        assert!(check_package_codes(&[PersonalSecurity, Property, Medical]).is_ok());
        for bad in [
            vec![PersonalSecurity, WitnessAndDeterrence],
            vec![Property, WitnessAndDeterrence],
            vec![PersonalSecurity, Medical, WitnessAndDeterrence],
            vec![Medical, Medical],
            vec![WitnessAndDeterrence, Medical],
        ] {
            assert!(check_package_codes(&bad).is_err(), "should reject {bad:?}");
        }
        assert!(PackageCode::from_u8(10).is_none());
        assert_eq!(PackageCode::from_u8(9), Some(WitnessAndDeterrence));

        // test_share_needs_package_01
        assert!(check_capture_share(&[PersonalSecurity, Medical], 5_000).is_ok());
        assert!(check_capture_share(&[Medical, WitnessAndDeterrence], 0).is_ok());
        assert!(check_capture_share(&[WitnessAndDeterrence], 1).is_err());
        assert!(check_capture_share(&[Medical], 5_000).is_err());
        assert!(check_capture_share(&[PersonalSecurity], 5_001).is_err());

        // test_insurer_limits
        assert!(layer_covers(2_500, 0, 2_500, 0));
        assert!(!layer_covers(5_000, 0, 0, 100));
        assert!(!layer_covers(0, 50, 5_000, 25));

        // Enforce insurer limits on ServiceOffer::validate()
        let spk = "51201111111111111111111111111111111111111111111111111111111111111111".to_string();
        let make_sec_offer = |share_bps: u16, gf: u8, max_share: u16, max_gf: u8| ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![PackageSpec {
                code: PersonalSecurity,
                endpoint: "safe".into(),
                split_bps: 10_000,
            }],
            caller_bounty: 0,
            caller_reward: 300_000,
            intervener_pct: 70,
            good_faith_pct: gf,
            capture_share_bps: share_bps,
            max_seats: 2,
            frozen: true,
            insurer_layers: vec![InsurerLayerSpec {
                layer_id: "sec-layer".into(),
                catalogue_version: SP1_CATALOGUE_VERSION,
                role: FundingRole::Offer,
                covered_packages: vec![PersonalSecurity],
                refund_spk_hex: spk.clone(),
                policy_cap_sats: 300_000,
                reservations: vec![LayerReservation {
                    outpoint: "cc".repeat(32) + ":0",
                    package: PersonalSecurity,
                    pot: FundingPot::Reward,
                    amount_sats: 300_000,
                }],
                max_capture_share_bps: max_share,
                max_good_faith_pct: max_gf,
            }],
        };
        assert!(make_sec_offer(2_500, 0, 2_500, 0).validate().is_ok());
        assert!(make_sec_offer(5_000, 0, 0, 100).validate().is_err());
        assert!(make_sec_offer(0, 50, 5_000, 25).validate().is_err());
        // Uncovered layer without validation contributes 0 in allocate_all_source_pots.
        let mut uncov = make_sec_offer(5_000, 0, 0, 100);
        uncov.insurer_layers[0].reservations.clear();
        assert_eq!(
            allocate_all_source_pots(&uncov).unwrap()[&PersonalSecurity].reward_total,
            300_000
        );
    }

    #[test]
    fn whitepaper_pr85_objective_ballot_capture_vectors() {
        let prot_ok = || {
            vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: true,
                    achieved: true,
                    good_faith_eligible: false,
                    contributors: [(0, 2)].into(),
                }],
            }]
        };
        let offer_p01 = |share_bps: u16, gf: u8| ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![PackageSpec {
                code: PackageCode::PersonalSecurity,
                endpoint: "safe".into(),
                split_bps: 10_000,
            }],
            caller_bounty: 0,
            caller_reward: 600_000,
            intervener_pct: 100,
            good_faith_pct: gf,
            capture_share_bps: share_bps,
            max_seats: 4,
            frozen: true,
            insurer_layers: vec![],
        };
        let settle_p01 = |offer: &ServiceOffer, app: Option<ApprehensionBallot>| {
            settle_single_source(
                offer,
                4,
                &[PackageBallot {
                    code: PackageCode::PersonalSecurity,
                    intervention_weights: BTreeMap::new(),
                    documentation_grades: BTreeMap::new(),
                    objectives: prot_ok(),
                    apprehension: app,
                }],
            )
        };

        // test_apprehension_share: "none" gives whole 600,000 to protection (seat 0).
        let r_none = settle_p01(
            &offer_p01(5_000, 50),
            Some(ApprehensionBallot {
                aggressor: AggressorState::None,
                aggressors: vec![],
            }),
        )
        .unwrap();
        assert_eq!(r_none.seat_reward_sats, vec![600_000, 0, 0, 0]);
        assert_eq!(r_none.caller_unearned_reward, 0);

        // share_bps == 0 gives whole 600,000 to protection.
        let r_zero = settle_p01(&offer_p01(0, 50), None).unwrap();
        assert_eq!(r_zero.seat_reward_sats, vec![600_000, 0, 0, 0]);

        // share_bps == 5001 rejected.
        assert!(offer_p01(5_001, 50).validate().is_err());

        // test_uncertain_aggressor_moves_nothing (and missing apprehension defaults to Uncertain).
        let r_unc = settle_p01(&offer_p01(5_000, 50), None).unwrap();
        assert_eq!(r_unc.seat_reward_sats, vec![300_000, 0, 0, 0]);
        assert_eq!(r_unc.caller_unearned_reward, 300_000);

        // test_apprehension_example_table (a = 300,000, protection = 300,000 on seat 0, gf = 50%):
        let base_o = offer_p01(5_000, 50);
        // 1. Gone before anyone arrived: 0 / 300,000 returned.
        let r_gone = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::None,
                    attempt: false,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: BTreeMap::new(),
                    monitoring_intervals: vec![],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_gone.seat_reward_sats, vec![300_000, 0, 0, 0]);
        assert_eq!(r_gone.caller_unearned_reward, 300_000);

        // 2. Genuine attempt, escapes unidentified: 75,000 / 225,000 returned.
        let r_att = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::None,
                    attempt: true,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_att.seat_reward_sats, vec![300_000, 75_000, 0, 0]);
        assert_eq!(r_att.caller_unearned_reward, 225_000);

        // Unsigned case pays no failed attempt.
        let r_uns = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::None,
                    attempt: true,
                    killed: false,
                    released: false,
                    signed: false,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_uns.seat_reward_sats, vec![300_000, 0, 0, 0]);
        assert_eq!(r_uns.caller_unearned_reward, 300_000);

        // 3. Identified on camera, no attempt (and even if released): 30,000 / 270,000 returned.
        let r_id = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::Identification,
                    attempt: false,
                    killed: false,
                    released: true,
                    signed: true,
                    identifiers: [(2, 2)].into(),
                    apprehenders: BTreeMap::new(),
                    monitoring_intervals: vec![],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_id.seat_reward_sats, vec![300_000, 0, 30_000, 0]);
        assert_eq!(r_id.caller_unearned_reward, 270_000);

        // 4. Restrained, notice received, responders leave: 150,000 / 150,000 returned.
        let r_res = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::Restraint,
                    attempt: false,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_res.seat_reward_sats, vec![300_000, 150_000, 0, 0]);
        assert_eq!(r_res.caller_unearned_reward, 150_000);

        // 5. Transfer recorded, half by declared home system: 201,000 + 49,500 / 49,500 returned.
        let r_t_half = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::Transfer,
                    attempt: false,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![
                        MonitoringInterval {
                            duration_secs: 600,
                            views: [(2, MonitoringView { restrained: false, began_secs: 0 })].into(),
                            declared_system: true,
                            undeclared_system: false,
                            rollover_pause: false,
                        },
                        MonitoringInterval {
                            duration_secs: 600,
                            views: [(2, MonitoringView { restrained: false, began_secs: 0 })].into(),
                            declared_system: false,
                            undeclared_system: false,
                            rollover_pause: false,
                        },
                    ],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_t_half.seat_reward_sats, vec![300_000, 201_000, 49_500, 0]);
        assert_eq!(r_t_half.caller_unearned_reward, 49_500);

        // 6. Transfer recorded by responders with late camera: 201,000 + 99,000 / 0 returned; late gets 0.
        let r_t_full = settle_p01(
            &base_o,
            Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::Transfer,
                    attempt: false,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![
                        MonitoringInterval {
                            duration_secs: 600,
                            views: [(1, MonitoringView { restrained: true, began_secs: 0 })].into(),
                            declared_system: false,
                            undeclared_system: false,
                            rollover_pause: false,
                        },
                        MonitoringInterval {
                            duration_secs: 600,
                            views: [
                                (1, MonitoringView { restrained: true, began_secs: 0 }),
                                (3, MonitoringView { restrained: false, began_secs: 600 }),
                            ]
                            .into(),
                            declared_system: false,
                            undeclared_system: false,
                            rollover_pause: false,
                        },
                    ],
                    monitoring_clips: vec![],
                }],
            }),
        )
        .unwrap();
        assert_eq!(r_t_full.seat_reward_sats, vec![300_000, 300_000, 0, 0]);
        assert_eq!(r_t_full.caller_unearned_reward, 0);

        // test_contradictory_states_are_refused
        for (tier, killed, released) in [
            (ApprehensionTier::Restraint, false, true),
            (ApprehensionTier::Transfer, false, true),
            (ApprehensionTier::Restraint, true, false),
        ] {
            assert!(settle_p01(
                &base_o,
                Some(ApprehensionBallot {
                    aggressor: AggressorState::Proven,
                    aggressors: vec![AggressorOutcome {
                        tier,
                        attempt: false,
                        killed,
                        released,
                        signed: true,
                        identifiers: BTreeMap::new(),
                        apprehenders: [(1, 2)].into(),
                        monitoring_intervals: vec![],
                        monitoring_clips: vec![],
                    }],
                }),
            )
            .is_err());
        }

        // test_a_late_camera_takes_nothing & handoff when restrainer camera dies
        let handoff = monitoring_shares(&[
            MonitoringInterval {
                duration_secs: 600,
                views: [
                    (1, MonitoringView { restrained: true, began_secs: 0 }),
                    (2, MonitoringView { restrained: false, began_secs: 600 }),
                ]
                .into(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: false,
            },
            MonitoringInterval {
                duration_secs: 600,
                views: [(2, MonitoringView { restrained: false, began_secs: 600 })].into(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: false,
            },
        ])
        .unwrap();
        assert_eq!(handoff[&1], (1, 2));
        assert_eq!(handoff[&2], (1, 2));

        // Without restrainer view, oldest unbroken view wins.
        let oldest = monitoring_shares(&[MonitoringInterval {
            duration_secs: 9,
            views: [
                (0, MonitoringView { restrained: false, began_secs: 5 }),
                (1, MonitoringView { restrained: false, began_secs: 3 }),
            ]
            .into(),
            declared_system: false,
            undeclared_system: false,
            rollover_pause: false,
        }])
        .unwrap();
        assert_eq!(oldest.len(), 1);
        assert_eq!(oldest[&1], (1, 1));

        // Instant 0-second transfer counts as whole.
        let instant = monitoring_shares(&[MonitoringInterval {
            duration_secs: 0,
            views: [
                (0, MonitoringView { restrained: false, began_secs: 0 }),
                (1, MonitoringView { restrained: false, began_secs: 0 }),
            ]
            .into(),
            declared_system: false,
            undeclared_system: false,
            rollover_pause: false,
        }])
        .unwrap();
        assert_eq!(instant[&0], (1, 2));
        assert_eq!(instant[&1], (1, 2));

        // Undeclared camera never lowers pay and alone pays nobody.
        let undecl = monitoring_shares(&[MonitoringInterval {
            duration_secs: 5,
            views: [(0, MonitoringView { restrained: false, began_secs: 0 })].into(),
            declared_system: false,
            undeclared_system: true,
            rollover_pause: false,
        }])
        .unwrap();
        assert_eq!(undecl[&0], (1, 1));
        assert!(monitoring_shares(&[MonitoringInterval {
            duration_secs: 5,
            views: BTreeMap::new(),
            declared_system: false,
            undeclared_system: true,
            rollover_pause: false,
        }])
        .unwrap()
        .is_empty());

        // test_the_wait_is_measured_by_the_recording (6h ok, 6h+1 err)
        assert!(monitoring_shares(&[MonitoringInterval {
            duration_secs: MAX_MONITORING_WAIT_SECS,
            views: [(0, MonitoringView { restrained: true, began_secs: 0 })].into(),
            declared_system: false,
            undeclared_system: false,
            rollover_pause: false,
        }])
        .is_ok());
        assert!(monitoring_shares(&[MonitoringInterval {
            duration_secs: MAX_MONITORING_WAIT_SECS + 1,
            views: [(0, MonitoringView { restrained: true, began_secs: 0 })].into(),
            declared_system: false,
            undeclared_system: false,
            rollover_pause: false,
        }])
        .is_err());

        // test_a_gap_is_no_transfer
        assert!(monitoring_shares(&[
            MonitoringInterval {
                duration_secs: 1,
                views: [(0, MonitoringView { restrained: true, began_secs: 0 })].into(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: false,
            },
            MonitoringInterval {
                duration_secs: 1,
                views: BTreeMap::new(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: false,
            },
        ])
        .is_err());

        // test_change_of_alert
        assert_eq!(package_of_change(Some(5), &[]), PackageCode::WitnessAndDeterrence);
        assert_eq!(package_of_change(Some(5), &[7, 9]), PackageCode::WitnessAndDeterrence);
        assert_eq!(package_of_change(Some(8), &[9, 7]), PackageCode::PersonalSecurity);
        assert_eq!(package_of_change(None, &[7]), PackageCode::WitnessAndDeterrence);

        // test_trying_never_beats_succeeding
        for gf in 0..=100u8 {
            let o = offer_p01(5_000, gf);
            for tier in [ApprehensionTier::None, ApprehensionTier::Identification] {
                let r = settle_p01(
                    &o,
                    Some(ApprehensionBallot {
                        aggressor: AggressorState::Proven,
                        aggressors: vec![AggressorOutcome {
                            tier,
                            attempt: true,
                            killed: false,
                            released: false,
                            signed: true,
                            identifiers: [(2, 2)].into(),
                            apprehenders: [(1, 2)].into(),
                            monitoring_intervals: vec![],
                            monitoring_clips: vec![],
                        }],
                    }),
                )
                .unwrap();
                let app_paid = 300_000 - r.caller_unearned_reward;
                assert!(app_paid <= 150_000, "gf={gf}, tier={tier:?}, app_paid={app_paid}");
            }
        }
        // Released or killed attempt pays nothing.
        for (killed, released) in [(false, true), (true, false)] {
            let r = settle_p01(
                &offer_p01(5_000, 100),
                Some(ApprehensionBallot {
                    aggressor: AggressorState::Proven,
                    aggressors: vec![AggressorOutcome {
                        tier: ApprehensionTier::None,
                        attempt: true,
                        killed,
                        released,
                        signed: true,
                        identifiers: BTreeMap::new(),
                        apprehenders: [(1, 2)].into(),
                        monitoring_intervals: vec![],
                        monitoring_clips: vec![],
                    }],
                }),
            )
            .unwrap();
            assert_eq!(r.caller_unearned_reward, 300_000);
        }
    }

    #[test]
    fn clip_derived_monitoring_intervals() {
        let clip = |id: &str, source: ClipSource, start_secs: u64, end_secs: u64| SignedClip {
            clip_id: id.into(),
            source,
            stream: format!("{source:?}:cam"),
            auto_rollover: false,
            start_secs,
            end_secs,
        };
        let auto = |id: &str, source: ClipSource, stream: &str, start_secs: u64, end_secs: u64| SignedClip {
            clip_id: id.into(),
            source,
            stream: stream.into(),
            auto_rollover: true,
            start_secs,
            end_secs,
        };
        let rest: BTreeSet<usize> = [1usize].into_iter().collect();

        // Touching 60s segments merge into one unbroken run; late camera earns 0.
        let clips = vec![
            clip("r2a", ClipSource::Seat(2), 1000, 1060),
            clip("r2b", ClipSource::Seat(2), 1060, 1120),
            clip("late", ClipSource::Seat(3), 1030, 1120),
        ];
        let ivs = derive_monitoring_intervals(&clips, &rest).unwrap();
        assert_eq!(ivs.len(), 2);
        assert_eq!(ivs[0].duration_secs, 30);
        assert_eq!(ivs[1].duration_secs, 90);
        assert_eq!(ivs[1].views[&2].began_secs, 1000);
        assert_eq!(ivs[1].views[&3].began_secs, 1030);
        let shares = monitoring_shares(&ivs).unwrap();
        assert_eq!(shares, [(2, (1, 1))].into_iter().collect());

        // Restrainer takes priority over earlier non-restrainer; on break, non-restrainer takes over,
        // and when restrainer resumes its unbroken run starts at the resume timestamp (still restrainer wins!).
        let prio_clips = vec![
            clip("r1_a", ClipSource::Seat(1), 100, 200),
            clip("r2_full", ClipSource::Seat(2), 100, 400),
            clip("r1_b", ClipSource::Seat(1), 300, 400),
        ];
        let prio_ivs = derive_monitoring_intervals(&prio_clips, &rest).unwrap();
        let prio_shares = monitoring_shares(&prio_ivs).unwrap();
        assert_eq!(prio_shares[&1], (2, 3));
        assert_eq!(prio_shares[&2], (1, 3));

        // Non-restrainer break resets began_secs so the uninterrupted camera wins after resumption.
        let break_clips = vec![
            clip("a1", ClipSource::Seat(0), 0, 100),
            clip("a2", ClipSource::Seat(0), 200, 300),
            clip("b", ClipSource::Seat(2), 100, 300),
        ];
        let break_ivs = derive_monitoring_intervals(&break_clips, &BTreeSet::new()).unwrap();
        assert_eq!(break_ivs[2].views[&0].began_secs, 200);
        assert_eq!(break_ivs[2].views[&2].began_secs, 100);
        let break_shares = monitoring_shares(&break_ivs).unwrap();
        assert_eq!(break_shares[&0], (1, 3));
        assert_eq!(break_shares[&2], (2, 3));

        // Declared system halves paid wait; undeclared system does not lower responder pay.
        let sys_clips = vec![
            clip("r2", ClipSource::Seat(2), 1000, 2200),
            clip("decl", ClipSource::DeclaredSystem, 1000, 1600),
            clip("undec", ClipSource::UndeclaredSystem, 1600, 2200),
        ];
        let sys_ivs = derive_monitoring_intervals(&sys_clips, &rest).unwrap();
        let sys_shares = monitoring_shares(&sys_ivs).unwrap();
        assert_eq!(sys_shares, [(2, (1, 2))].into_iter().collect());

        // Instant 0-second transfer splits evenly among simultaneous recorders.
        let inst = derive_monitoring_intervals(
            &[
                clip("i0", ClipSource::Seat(0), 500, 500),
                clip("i1", ClipSource::Seat(2), 500, 500),
            ],
            &BTreeSet::new(),
        )
        .unwrap();
        assert_eq!(inst.len(), 1);
        assert_eq!(inst[0].duration_secs, 0);
        assert_eq!(
            monitoring_shares(&inst).unwrap(),
            [(0, (1, 2)), (2, (1, 2))].into_iter().collect()
        );

        // Zero-duration clip alongside a positive-duration wait must not fabricate coverage.
        assert!(derive_monitoring_intervals(
            &[
                clip("z", ClipSource::Seat(0), 100, 100),
                clip("p", ClipSource::Seat(2), 200, 300),
            ],
            &BTreeSet::new(),
        )
        .is_err());

        // Gap of 11s on same auto-rollover stream is rejected; 9s and 10s keep priority while unpaid.
        assert!(derive_monitoring_intervals(
            &[
                clip("g1", ClipSource::Seat(0), 100, 200),
                auto("g2", ClipSource::Seat(0), "Seat(0):cam", 211, 300),
            ],
            &BTreeSet::new(),
        )
        .is_err());
        let minute = [
            clip("m1", ClipSource::Seat(0), 100, 160),
            auto("m2", ClipSource::Seat(0), "Seat(0):cam", 163, 223),
            auto("m3", ClipSource::Seat(0), "Seat(0):cam", 224, 284),
        ];
        let one = derive_monitoring_intervals(&minute, &BTreeSet::new()).unwrap();
        assert_eq!(one.len(), 5, "3 filmed segments + 2 unpaid rollover pauses");
        assert_eq!((one[0].duration_secs, one[0].rollover_pause), (60, false));
        assert_eq!((one[1].duration_secs, one[1].rollover_pause), (3, true));
        assert_eq!(one[2].views[&0].began_secs, 100, "rollover preserves run start");
        assert_eq!((one[3].duration_secs, one[3].rollover_pause), (1, true));
        assert_eq!(one[4].views[&0].began_secs, 100);
        // Uncovered rollover seconds pay nobody: 180 of 184 seconds paid.
        assert_eq!(monitoring_shares(&one).unwrap()[&0], (45, 46));
        let mut two = minute.clone();
        two[1].source = ClipSource::Seat(1);
        assert!(derive_monitoring_intervals(&two, &BTreeSet::new()).is_err());

        // Wait exceeding 6 hours is rejected.
        assert!(derive_monitoring_intervals(
            &[clip("long", ClipSource::Seat(0), 0, MAX_MONITORING_WAIT_SECS + 1)],
            &BTreeSet::new(),
        )
        .is_err());

        // Empty clip list and inverted timestamps rejected.
        assert!(derive_monitoring_intervals(&[], &BTreeSet::new()).is_err());
        assert!(derive_monitoring_intervals(&[clip("bad", ClipSource::Seat(0), 10, 9)], &BTreeSet::new()).is_err());

        // Resolution rejects missing clip and mismatched hand-typed intervals.
        let c1 = clip("r1", ClipSource::Seat(1), 1000, 1600);
        // (its recorder signed other times for the same clip as well: only the ones judged count)
        let c1b = clip("r1", ClipSource::Seat(1), 1000, 9000);
        let catalog: BTreeSet<SignedClip> = [c1.clone(), c1b.clone()].into();

        let mut missing = AggressorOutcome {
            tier: ApprehensionTier::Transfer,
            attempt: false,
            killed: false,
            released: false,
            signed: true,
            identifiers: BTreeMap::new(),
            apprehenders: [(1, 2)].into(),
            monitoring_intervals: vec![],
            monitoring_clips: vec![clip("unknown", ClipSource::Seat(1), 1000, 1600)],
        };
        assert!(missing.resolve_monitoring_clips(&catalog).is_err());
        missing.monitoring_clips = vec![clip("r1", ClipSource::Seat(1), 1000, 1700)];
        assert!(missing.resolve_monitoring_clips(&catalog).is_err(), "times nobody signed");
        missing.monitoring_clips = vec![c1.clone(), c1b];
        assert!(missing.resolve_monitoring_clips(&catalog).is_err(), "one clip, two times");

        let mut ok_ag = AggressorOutcome {
            tier: ApprehensionTier::Transfer,
            attempt: false,
            killed: false,
            released: false,
            signed: true,
            identifiers: BTreeMap::new(),
            apprehenders: [(1, 2)].into(),
            monitoring_intervals: vec![],
            monitoring_clips: vec![c1.clone()],
        };
        ok_ag.resolve_monitoring_clips(&catalog).unwrap();
        assert_eq!(ok_ag.monitoring_intervals.len(), 1);
        assert_eq!(ok_ag.monitoring_intervals[0].duration_secs, 600);
        assert!(ok_ag.monitoring_intervals[0].views[&1].restrained);
        // Re-resolving is idempotent.
        ok_ag.resolve_monitoring_clips(&catalog).unwrap();

        let mut spoof = ok_ag.clone();
        spoof.monitoring_intervals[0].duration_secs = 601;
        assert!(spoof.resolve_monitoring_clips(&catalog).is_err());

        // a faulted recorder's view stays as proof and is paid to nobody
        ok_ag.strip_seats(&[1]);
        assert!(ok_ag.monitoring_clips.is_empty());
        assert!(ok_ag.monitoring_intervals[0].undeclared_system);
        assert!(ok_ag.monitoring_intervals[0].views.is_empty());
    }

    #[test]
    fn rollover_rules_gaps_devices_tenth_cap_and_six_hours() {
        let mk = |id: &str, src: ClipSource, stream: &str, auto: bool, s: u64, e: u64| SignedClip {
            clip_id: id.into(),
            source: src,
            stream: stream.into(),
            auto_rollover: auto,
            start_secs: s,
            end_secs: e,
        };
        let none = BTreeSet::new();

        // 1. Gaps of 9, 10, and 11 seconds on the same stream with auto_rollover = true.
        for (gap, should_ok) in [(9u64, true), (10, true), (11, false)] {
            let clips = [
                mk("c1", ClipSource::Seat(0), "dev0:back:s1", false, 1000, 1100),
                mk("c2", ClipSource::Seat(0), "dev0:back:s1", true, 1100 + gap, 1200 + gap),
            ];
            let res = derive_monitoring_intervals(&clips, &none);
            assert_eq!(res.is_ok(), should_ok, "uncovered gap={gap}");
            if let Ok(ivs) = res {
                let total = 200 + gap;
                let pause: u64 = ivs.iter().filter(|x| x.rollover_pause).map(|x| x.duration_secs).sum();
                assert_eq!(pause, gap, "uncovered rollover seconds must stay unpaid");
                let (num, den) = monitoring_shares(&ivs).unwrap()[&0];
                assert_eq!(num * (total as u128), 200 * den, "seat 0 paid only for 200 filmed seconds");
            }
        }
        // Covered 11s gap breaks priority; covered 10s gap keeps priority.
        for (gap, keep_prio) in [(10u64, true), (11, false)] {
            let clips = [
                mk("s0a", ClipSource::Seat(0), "dev0:back:s1", false, 0, 100),
                mk("s0b", ClipSource::Seat(0), "dev0:back:s1", true, 100 + gap, 200 + gap),
                mk("s2", ClipSource::Seat(2), "dev2:back:s1", false, 50, 200 + gap),
            ];
            let ivs = derive_monitoring_intervals(&clips, &none).unwrap();
            let last = ivs.last().unwrap();
            if keep_prio {
                assert_eq!(last.views[&0].began_secs, 0, "10s auto-rollover keeps run start");
                let shares = monitoring_shares(&ivs).unwrap();
                // Seat 0 gets [0,100] + [100+gap, 200+gap] = 200; Seat 2 gets [100, 100+gap] = gap.
                let total = (200 + gap) as u128;
                assert_eq!(shares[&0].0 * total, 200 * shares[&0].1);
                assert_eq!(shares[&2].0 * total, (gap as u128) * shares[&2].1);
            } else {
                assert_eq!(last.views[&0].began_secs, 100 + gap, "11s gap resets run start");
                let shares = monitoring_shares(&ivs).unwrap();
                // Seat 0 gets [0,100] = 100; Seat 2 gets [100, 200+gap] = 100+gap.
                let total = (200 + gap) as u128;
                assert_eq!(shares[&0].0 * total, 100 * shares[&0].1);
                assert_eq!(shares[&2].0 * total, ((100 + gap) as u128) * shares[&2].1);
            }
        }

        // 2. Two devices / cameras on one seat cannot bridge a 5s gap even with auto_rollover = true.
        let two_devs = [
            mk("d1", ClipSource::Seat(0), "devA:back:s1", false, 0, 100),
            mk("d2", ClipSource::Seat(0), "devB:back:s1", true, 105, 200),
        ];
        assert!(derive_monitoring_intervals(&two_devs, &none).is_err());
        // If covered by Seat 2 (starting at 50), Seat 0's run broke and Seat 2 wins after 100.
        let two_devs_cov = [
            mk("d1", ClipSource::Seat(0), "devA:back:s1", false, 0, 100),
            mk("d2", ClipSource::Seat(0), "devB:back:s1", true, 105, 200),
            mk("s2", ClipSource::Seat(2), "dev2:back:s1", false, 50, 200),
        ];
        let ivs = derive_monitoring_intervals(&two_devs_cov, &none).unwrap();
        assert_eq!(ivs.last().unwrap().views[&0].began_secs, 105);
        assert_eq!(monitoring_shares(&ivs).unwrap()[&0], (1, 2));
        assert_eq!(monitoring_shares(&ivs).unwrap()[&2], (1, 2));

        // Unnamed stream cannot bridge a gap either.
        let unnamed = [
            mk("u1", ClipSource::Seat(0), "", false, 0, 100),
            mk("u2", ClipSource::Seat(0), "", true, 102, 200),
        ];
        assert!(derive_monitoring_intervals(&unnamed, &none).is_err());

        // 3. Many short gaps: exactly 1/10 uncovered succeeds (10 * 10 = 100s in 1000s); 101s fails.
        let mut at_tenth = Vec::new();
        let mut t = 0u64;
        for i in 0..10 {
            at_tenth.push(mk(&format!("t{i}"), ClipSource::Seat(0), "dev:back:s", i > 0, t, t + 80));
            t += 90;
        }
        at_tenth.push(mk("t10", ClipSource::Seat(0), "dev:back:s", true, 900, 1000));
        let ivs_tenth = derive_monitoring_intervals(&at_tenth, &none).unwrap();
        let pause_tenth: u64 = ivs_tenth.iter().filter(|x| x.rollover_pause).map(|x| x.duration_secs).sum();
        assert_eq!(pause_tenth, 100);
        assert_eq!(monitoring_shares(&ivs_tenth).unwrap()[&0], (9, 10));

        // 101s uncovered in 1000s fails (10 gaps of 10s + 1 gap of 1s = 101s; 101 * 10 = 1010 > 1000).
        let mut over_tenth = Vec::new();
        t = 0;
        for i in 0..10 {
            over_tenth.push(mk(&format!("o{i}"), ClipSource::Seat(0), "dev:back:s", i > 0, t, t + 80));
            t += 90;
        }
        over_tenth.push(mk("o10", ClipSource::Seat(0), "dev:back:s", true, 900, 998));
        over_tenth.push(mk("o11", ClipSource::Seat(0), "dev:back:s", true, 999, 1000));
        assert!(derive_monitoring_intervals(&over_tenth, &none).is_err(), "101s in 1000s exceeds 1/10");
        // Direct check in compute_monitoring_shares too.
        assert!(monitoring_shares(&[
            MonitoringInterval {
                duration_secs: 899,
                views: [(0, MonitoringView { restrained: true, began_secs: 0 })].into(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: false,
            },
            MonitoringInterval {
                duration_secs: 101,
                views: BTreeMap::new(),
                declared_system: false,
                undeclared_system: false,
                rollover_pause: true,
            },
        ])
        .is_err());

        // 4. Covered rollover pauses do NOT count against the 1/10 uncovered cap.
        let mut cov_many = Vec::new();
        t = 0;
        for i in 0..15 {
            cov_many.push(mk(&format!("c{i}"), ClipSource::Seat(0), "dev0:back:s", i > 0, t, t + 50));
            cov_many.push(mk(&format!("b{i}"), ClipSource::Seat(2), "dev2:back:s", false, t + 50, t + 60));
            t += 60;
        }
        let ivs_cov = derive_monitoring_intervals(&cov_many, &none).unwrap();
        assert!(ivs_cov.iter().all(|x| !x.rollover_pause));
        let cov_shares = monitoring_shares(&ivs_cov).unwrap();
        assert_eq!(cov_shares[&0], (5, 6));
        assert_eq!(cov_shares[&2], (1, 6));

        // 5. Deliberate pause (auto_rollover = false) of 3s breaks transfer when uncovered and breaks priority when covered.
        let pause_uncov = [
            mk("p1", ClipSource::Seat(0), "dev0:back:s1", false, 0, 100),
            mk("p2", ClipSource::Seat(0), "dev0:back:s1", false, 103, 200),
        ];
        assert!(derive_monitoring_intervals(&pause_uncov, &none).is_err());
        let pause_cov = [
            mk("p1", ClipSource::Seat(0), "dev0:back:s1", false, 0, 100),
            mk("p2", ClipSource::Seat(0), "dev0:back:s1", false, 103, 200),
            mk("s2", ClipSource::Seat(2), "dev2:back:s1", false, 50, 200),
        ];
        let ivs_pause = derive_monitoring_intervals(&pause_cov, &none).unwrap();
        assert_eq!(ivs_pause.last().unwrap().views[&0].began_secs, 103);
        let ps = monitoring_shares(&ivs_pause).unwrap();
        assert_eq!(ps[&0], (1, 2));
        assert_eq!(ps[&2], (1, 2));

        // 6. Six-hour limit with multi-clip rollovers: 21,600s ok, 21,601s rejected.
        let ok_6h = [
            mk("h1", ClipSource::Seat(0), "dev0:back:s1", false, 0, 10_800),
            mk("h2", ClipSource::Seat(0), "dev0:back:s1", true, 10_805, MAX_MONITORING_WAIT_SECS),
        ];
        assert!(derive_monitoring_intervals(&ok_6h, &none).is_ok());
        let over_6h = [
            mk("h1", ClipSource::Seat(0), "dev0:back:s1", false, 0, 10_800),
            mk("h2", ClipSource::Seat(0), "dev0:back:s1", true, 10_805, MAX_MONITORING_WAIT_SECS + 1),
        ];
        assert!(derive_monitoring_intervals(&over_6h, &none).is_err());
    }

    #[test]
    fn mp4_duration_and_anchor_checks() {
        fn make_box(kind: &[u8; 4], payload: &[u8]) -> Vec<u8> {
            let mut v = ((8 + payload.len()) as u32).to_be_bytes().to_vec();
            v.extend_from_slice(kind);
            v.extend_from_slice(payload);
            v
        }
        fn make_mvhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
            let mut p = vec![0u8; 20];
            p[12..16].copy_from_slice(&timescale.to_be_bytes());
            p[16..20].copy_from_slice(&duration.to_be_bytes());
            make_box(b"mvhd", &p)
        }
        fn make_mvhd_v1(timescale: u32, duration: u64) -> Vec<u8> {
            let mut p = vec![0u8; 32];
            p[0] = 1;
            p[20..24].copy_from_slice(&timescale.to_be_bytes());
            p[24..32].copy_from_slice(&duration.to_be_bytes());
            make_box(b"mvhd", &p)
        }
        fn make_mdhd_v0(timescale: u32, duration: u32) -> Vec<u8> {
            let mut p = vec![0u8; 20];
            p[12..16].copy_from_slice(&timescale.to_be_bytes());
            p[16..20].copy_from_slice(&duration.to_be_bytes());
            make_box(b"mdhd", &p)
        }

        // v0 mvhd (59.8s rounds to 60s)
        let v0 = make_box(b"moov", &make_mvhd_v0(1000, 59_800));
        assert_eq!(mp4_duration_secs(&v0), Some(60));
        assert_eq!(verify_clip_bytes(&v0, 1000, 1060), Ok(60));
        assert!(verify_clip_bytes(&v0, 1000, 1065).is_ok(), "within tolerance");
        assert!(verify_clip_bytes(&v0, 1000, 1066).is_err(), "exceeds tolerance");

        // v1 mvhd
        let v1 = make_box(b"moov", &make_mvhd_v1(1000, 120_000));
        assert_eq!(mp4_duration_secs(&v1), Some(120));

        // mdhd fallback when mvhd duration == 0
        let mut moov_body = make_mvhd_v0(1000, 0);
        let mdia = make_box(b"mdia", &make_mdhd_v0(90_000, 90_000 * 45));
        moov_body.extend(make_box(b"trak", &mdia));
        let fb = make_box(b"moov", &moov_body);
        assert_eq!(mp4_duration_secs(&fb), Some(45));

        // Truncated / corrupt input returns None safely.
        assert_eq!(mp4_duration_secs(b""), None);
        assert_eq!(mp4_duration_secs(b"\x00\x00\x00\x04moov"), None);
        assert_eq!(mp4_duration_secs(b"\xff\xff\xff\xffmoov"), None);
        assert_eq!(mp4_duration_secs(b"\x00\x00\x00\x01moov\xff\xff"), None);

        // Anchor end check.
        assert!(check_clip_anchor_end(10_000 + CLIP_ANCHOR_SKEW_SECS, 10_000).is_ok());
        assert!(check_clip_anchor_end(10_000 + CLIP_ANCHOR_SKEW_SECS + 1, 10_000).is_err());
    }
}
