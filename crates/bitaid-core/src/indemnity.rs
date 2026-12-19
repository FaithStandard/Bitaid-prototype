//! Contractual indemnity, per-seat panel authority, cover-then-bond funding, and responder
//! cover pots / opt-in life cover (Specification §4, §11.7.1).
//!
//! All monetary calculations run in integer satoshis (`u64` / `u128` intermediates). Awards are
//! assessed before selecting spends; shared cover layers retire upon a confirmed spend; punitive
//! forfeitures reach only `punitive_eligible` layers and personal bond; routine unpaid fees draw
//! strictly from personal bond residual.

use bitcoin::{OutPoint, ScriptBuf};
use std::collections::{BTreeMap, HashSet};

pub const BTC: u64 = 100_000_000;

/// Default §11.7.1 personal injury schedule in satoshis:
/// `0.2 / 1.5 / 5 / 20 / 60 / 100 BTC`.
pub const DEFAULT_INJURY_SCHEDULE: [u64; 6] = [
    BTC / 5,     // Minor injury: 0.2 BTC
    150_000_000, // Temporary incapacity: 1.5 BTC (policy-only)
    5 * BTC,     // Serious injury: 5 BTC
    20 * BTC,    // Permanent partial disability: 20 BTC (policy-only)
    60 * BTC,    // Permanent severe disability: 60 BTC (policy-only)
    100 * BTC,   // Death: 100 BTC
];

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum InjuryClass {
    Minor = 0,
    TemporaryIncapacity = 1,
    Serious = 2,
    PermanentPartialDisability = 3,
    PermanentSevereDisability = 4,
    Death = 5,
}

impl InjuryClass {
    pub const ALL: [InjuryClass; 6] = [
        InjuryClass::Minor,
        InjuryClass::TemporaryIncapacity,
        InjuryClass::Serious,
        InjuryClass::PermanentPartialDisability,
        InjuryClass::PermanentSevereDisability,
        InjuryClass::Death,
    ];

    /// Without a committed policy, only footage-established classes (`Minor`, `Serious`, `Death`)
    /// are payable (§11.7.1). Temporary and permanent classes require a committed policy.
    pub fn requires_policy(self) -> bool {
        matches!(
            self,
            InjuryClass::TemporaryIncapacity
                | InjuryClass::PermanentPartialDisability
                | InjuryClass::PermanentSevereDisability
        )
    }

    pub fn default_award(self) -> u64 {
        DEFAULT_INJURY_SCHEDULE[self as usize]
    }
}

/// A committed personal-injury policy schedule and evidence deadline (§11.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct InjuryPolicy {
    pub policy_hash: [u8; 32],
    pub schedule: [u64; 6],
    pub evidence_deadline_blocks: u32,
}

/// Property valuation median of at least three valid integer-satoshi estimates, flooring the even
/// midpoint (§11.7.1). Missing estimates must not be passed as zero.
pub fn property_median(estimates: &[u64]) -> Result<u64, &'static str> {
    if estimates.len() < 3 {
        return Err("property valuation requires at least three valid estimates");
    }
    let mut s = estimates.to_vec();
    s.sort_unstable();
    let n = s.len();
    if n % 2 == 1 {
        Ok(s[n / 2])
    } else {
        Ok(((s[n / 2 - 1] as u128 + s[n / 2] as u128) / 2) as u64)
    }
}

/// Assesses the incremental award owed for the highest established [`InjuryClass`]: one inclusive
/// amount per harmed responder per incident, paying only the difference over `already_paid`.
pub fn assess_injury(
    class: InjuryClass,
    policy: Option<&InjuryPolicy>,
    already_paid: u64,
) -> Result<u64, &'static str> {
    if class.requires_policy() && policy.is_none() {
        return Err("temporary and permanent disability classes require a committed policy");
    }
    let gross = match policy {
        Some(p) => p.schedule[class as usize],
        None => class.default_award(),
    };
    Ok(gross.saturating_sub(already_paid))
}

/// Per-seat exposure authorization check (§10.2 / §11.7.1): every seat must lock at least
/// `max(2 * exposure, minimum)`.
pub fn panel_authorized(units: &[u64], exposure: u64, minimum: u64) -> bool {
    let Some(&min_unit) = units.iter().min() else {
        return false;
    };
    let req = exposure.saturating_mul(2).max(minimum);
    min_unit >= req
}

/// Maximum exposure authorized by a panel whose seats lock `units` under `minimum` floor.
pub fn max_authorized_exposure(units: &[u64], minimum: u64) -> u64 {
    let Some(&min_unit) = units.iter().min() else {
        return 0;
    };
    if min_unit < minimum {
        return 0;
    }
    min_unit / 2
}

/// Arbitrator seat capital row for supplement/sponsor validation (`indemnity_vectors.py::seat_capital`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatCapital {
    pub personal: u64,
    pub supplement: u64,
    pub sponsor_group: Option<String>,
    pub dedicated_outpoint: Option<String>,
}

/// Validates seat personal stakes, minimum personal percentage (`1..=100`), sponsor conflict set,
/// and dedicated supplement outpoint uniqueness (`indemnity_vectors.py::seat_capital`).
pub fn seat_capital_valid(
    seats: &[SeatCapital],
    exposure: u64,
    penalty: u64,
    personal_pct: u8,
    conflicts: &[String],
    held_outpoints: &[String],
) -> bool {
    if seats.is_empty() || !(1..=100).contains(&personal_pct) {
        return false;
    }
    let required = exposure.saturating_mul(2).max(penalty);
    let pct_floor = ((personal_pct as u128 * required as u128 + 99) / 100) as u64;
    let floor = penalty.max(pct_floor);
    let mut groups: HashSet<&str> = conflicts.iter().map(String::as_str).collect();
    let mut used: HashSet<&str> = held_outpoints.iter().map(String::as_str).collect();
    for s in seats {
        if s.personal < floor || s.personal.saturating_add(s.supplement) < required {
            return false;
        }
        if s.supplement > 0 {
            let (Some(sp), Some(op)) = (&s.sponsor_group, &s.dedicated_outpoint) else {
                return false;
            };
            if sp.is_empty()
                || op.is_empty()
                || !groups.insert(sp.as_str())
                || !used.insert(op.as_str())
            {
                return false;
            }
        }
    }
    true
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PanelAuthorization {
    Authorized {
        cap: u64,
    },
    EscalateDamagesPanel {
        ordinary_cap: u64,
        requested_exposure: u64,
        hold_required: bool,
    },
}

/// Checks whether the ordinary panel covers `requested_exposure`, or whether disputed backing must
/// be reserved under a claim hold for a separate damages panel (§11.7.1).
pub fn check_panel_authority(
    ordinary_units: &[u64],
    requested_exposure: u64,
    penalty_floor: u64,
) -> PanelAuthorization {
    let cap = max_authorized_exposure(ordinary_units, penalty_floor);
    if panel_authorized(ordinary_units, requested_exposure, penalty_floor) {
        PanelAuthorization::Authorized { cap }
    } else {
        PanelAuthorization::EscalateDamagesPanel {
            ordinary_cap: cap,
            requested_exposure,
            hold_required: true,
        }
    }
}

/// A failed/lapsed appeal never reduces an already-seated award (§11.7.1).
pub fn appeal_floor(seated_award: u64, appeal_panel_filled: bool, appeal_award: u64) -> u64 {
    if appeal_panel_filled {
        appeal_award
    } else {
        seated_award
    }
}

/// Allocates up to `available` sats across `claims` (keyed by canonical claimant index) in exact
/// `u128` arithmetic using largest remainder with ties broken by smallest claimant key
/// (`indemnity_vectors.py::allocate`).
pub fn allocate_pro_rata(available: u64, claims: &BTreeMap<usize, u64>) -> BTreeMap<usize, u64> {
    let total: u128 = claims.values().map(|&v| v as u128).sum();
    if total == 0 {
        return claims.keys().map(|&k| (k, 0)).collect();
    }
    let budget = (available as u128).min(total);
    let mut rows: Vec<(usize, u64, u128)> = Vec::with_capacity(claims.len());
    let mut base_sum = 0u64;
    for (&k, &v) in claims {
        let num = budget * (v as u128);
        let q = (num / total) as u64;
        let rem = num % total;
        base_sum += q;
        rows.push((k, q, rem));
    }
    let mut leftover = (budget as u64).saturating_sub(base_sum);
    let mut order: Vec<usize> = (0..rows.len()).collect();
    order.sort_by(|&a, &b| rows[b].2.cmp(&rows[a].2).then(rows[a].0.cmp(&rows[b].0)));
    for idx in order {
        if leftover == 0 {
            break;
        }
        rows[idx].1 += 1;
        leftover -= 1;
    }
    rows.into_iter().map(|(k, q, _)| (k, q)).collect()
}

/// An insurer backing layer behind a participant in committed layer order (§4, §11.7.1).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BackingLayer {
    pub outpoint: String,
    pub balance: u64,
    /// Case-specific share cap fixed at acceptance (never the shared outpoint's entire face value).
    pub case_cap: u64,
    pub shared: bool,
    pub retired: bool,
    pub punitive_eligible: bool,
}

impl BackingLayer {
    pub fn eligible_cap(&self) -> u64 {
        if self.retired {
            0
        } else {
            self.balance.min(self.case_cap)
        }
    }
}

/// Selects the first live eligible layer (`punitive` freezes eligibility at layer 0 only;
/// `indemnity_vectors.py::eligible`).
pub fn eligible_layer_index(layers: &[BackingLayer], punitive: bool) -> Option<usize> {
    if layers.is_empty() {
        return None;
    }
    let limit = if punitive { 1 } else { layers.len() };
    (0..limit).find(|&i| !layers[i].retired)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct LayerDraw {
    pub layer_idx: usize,
    pub outpoint: String,
    pub drawn: u64,
    pub remaining_change: u64,
    pub retired: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct IndemnityAccount {
    pub lost_outcome_paid: BTreeMap<usize, u64>,
    pub indemnity_paid: BTreeMap<usize, u64>,
    pub layer_draws: Vec<LayerDraw>,
    pub bond_used: u64,
    pub seizure_residual: u64,
    pub bond_remaining: u64,
    pub uncovered_lost_outcome: u64,
    pub uncovered_indemnity: u64,
}

/// Settles §11.7.1 contractual indemnity and §12 forfeiture from `layers` (eligible liability cover
/// first in committed order) then `personal_bond`:
/// - `lost_outcome_claims` have priority ahead of `indemnity_claims` (pro-rata within each tier);
/// - `awards` draw from live cover in committed layer order, then `personal_bond`;
/// - overlapping `seizure` credits ONLY awards drawn from `punitive_eligible` cover and
///   `personal_bond` (`§11.7.1` same-backing rule);
/// - `punitive_excess = seizure - credited_overlap` draws ONLY from remaining `punitive_eligible`
///   layers and remaining `personal_bond` (never from non-punitive shared cover!);
/// - `unpaid_fees` draw strictly from remaining `personal_bond`, never from cover layers;
/// - any confirmed spend retires that layer (`layer.retired = true`).
pub fn settle_indemnity_and_forfeiture(
    layers: &mut [BackingLayer],
    personal_bond: u64,
    lost_outcome_claims: &BTreeMap<usize, u64>,
    indemnity_claims: &BTreeMap<usize, u64>,
    seizure: u64,
    unpaid_fees: u64,
) -> IndemnityAccount {
    let mut rem_cap: Vec<u64> = layers.iter().map(BackingLayer::eligible_cap).collect();
    let eligible_cover: u64 = rem_cap.iter().fold(0u64, |acc, &c| acc.saturating_add(c));
    let available = eligible_cover.saturating_add(personal_bond);

    // Priority: lost outcome first, then contractual indemnity pro-rata on remaining capacity.
    let lost_outcome_paid = allocate_pro_rata(available, lost_outcome_claims);
    let lost_sum: u64 = lost_outcome_paid.values().sum();
    let rem_for_indemnity = available.saturating_sub(lost_sum);
    let indemnity_paid = allocate_pro_rata(rem_for_indemnity, indemnity_claims);
    let ind_sum: u64 = indemnity_paid.values().sum();
    let awards = lost_sum.saturating_add(ind_sum);

    let mut drawn_per_layer = vec![0u64; layers.len()];
    let mut need_awards_cover = awards;
    let mut from_cover_awards = 0u64;
    let mut credited_punitive_cover = 0u64;
    for (idx, layer) in layers.iter().enumerate() {
        if need_awards_cover == 0 {
            break;
        }
        let draw = need_awards_cover.min(rem_cap[idx]);
        if draw == 0 {
            continue;
        }
        rem_cap[idx] -= draw;
        drawn_per_layer[idx] += draw;
        from_cover_awards += draw;
        need_awards_cover -= draw;
        if layer.punitive_eligible {
            credited_punitive_cover += draw;
        }
    }

    let bond_for_awards = personal_bond.min(awards.saturating_sub(from_cover_awards));
    let mut bond_rem = personal_bond - bond_for_awards;

    // One accounting per source: credit only overlap against punitive-eligible backing.
    let credited_overlap = credited_punitive_cover.saturating_add(bond_for_awards);
    let mut need_punitive = seizure.saturating_sub(credited_overlap);
    let mut from_cover_punitive = 0u64;
    for (idx, layer) in layers.iter().enumerate() {
        if need_punitive == 0 {
            break;
        }
        if !layer.punitive_eligible {
            continue;
        }
        let draw = need_punitive.min(rem_cap[idx]);
        if draw == 0 {
            continue;
        }
        rem_cap[idx] -= draw;
        drawn_per_layer[idx] += draw;
        from_cover_punitive += draw;
        need_punitive -= draw;
    }

    let bond_for_punitive = bond_rem.min(need_punitive);
    bond_rem -= bond_for_punitive;

    let bond_for_fees = bond_rem.min(unpaid_fees);
    bond_rem -= bond_for_fees;

    let mut layer_draws = Vec::new();
    for (idx, layer) in layers.iter_mut().enumerate() {
        let d = drawn_per_layer[idx];
        if d > 0 {
            layer.balance -= d;
            layer.retired = true;
            layer_draws.push(LayerDraw {
                layer_idx: idx,
                outpoint: layer.outpoint.clone(),
                drawn: d,
                remaining_change: layer.balance,
                retired: layer.retired,
            });
        }
    }

    let bond_used = bond_for_awards + bond_for_punitive + bond_for_fees;
    let total_drawn = from_cover_awards
        .saturating_add(from_cover_punitive)
        .saturating_add(bond_used);

    let lost_req: u64 = lost_outcome_claims.values().sum();
    let ind_req: u64 = indemnity_claims.values().sum();

    IndemnityAccount {
        lost_outcome_paid,
        indemnity_paid,
        layer_draws,
        bond_used,
        seizure_residual: total_drawn.saturating_sub(awards),
        bond_remaining: bond_rem,
        uncovered_lost_outcome: lost_req.saturating_sub(lost_sum),
        uncovered_indemnity: ind_req.saturating_sub(ind_sum),
    }
}

/// Optional responder-side cover pot (§4, independent of case liability cover).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CoverPotKind {
    Equipment,
    Disability,
    Life,
}

/// Escrowed cover pot paying strictly its named responder or beneficiary (§4).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ResponderCoverPot {
    pub kind: CoverPotKind,
    pub responder: String,
    pub insurer: String,
    pub policy_hash: [u8; 32],
    pub escrow_outpoint: OutPoint,
    pub escrow_value: u64,
    pub beneficiary_spk: ScriptBuf,
    pub representative: Option<String>,
    pub expiry_height: u32,
}

/// Separated arbitration questions for opt-in life cover (§4).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct LifeClaimBallot {
    pub event_covered: bool,
    pub evidence_suffices: bool,
    pub exclusion_applies: bool,
    pub affirmative_intent_evidence: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum LifeClaimDecision {
    PayBeneficiary {
        amount: u64,
        beneficiary_spk: ScriptBuf,
    },
    Unresolved,
    DeniedByExclusion,
    UntimelyExpired,
}

/// Evaluates an opt-in life cover claim strictly from its own `ResponderCoverPot` (§4):
/// - Claimant may be the named representative (or beneficiary destination hex) without insured devices;
/// - Timely claims (`filed_height <= expiry_height`) survive policy expiry;
/// - Missing evidence resolves to `Unresolved`, never fraud;
/// - An exclusion for a manufactured claim requires `affirmative_intent_evidence == true`;
/// - Panel authority must cover `pot.escrow_value` under §10.2.
pub fn evaluate_life_claim(
    pot: &ResponderCoverPot,
    claimant: &str,
    filed_height: u32,
    ballot: &LifeClaimBallot,
    panel_seat_units: &[u64],
    penalty_floor: u64,
) -> Result<LifeClaimDecision, &'static str> {
    if pot.kind != CoverPotKind::Life {
        return Err("cover pot is not a life policy");
    }
    let allowed_rep = pot
        .representative
        .as_deref()
        .is_some_and(|rep| rep == claimant);
    let ben_hex = hex::encode(pot.beneficiary_spk.as_bytes());
    if !allowed_rep && claimant != ben_hex {
        return Err("claimant is neither the named representative nor beneficiary");
    }
    if filed_height > pot.expiry_height {
        return Ok(LifeClaimDecision::UntimelyExpired);
    }
    if !panel_authorized(panel_seat_units, pot.escrow_value, penalty_floor) {
        return Err("panel lacks §10.2 authority for life cover pot value");
    }
    if ballot.exclusion_applies && !ballot.affirmative_intent_evidence {
        return Err("manufactured-claim exclusion requires affirmative evidence of intent");
    }
    if ballot.exclusion_applies {
        return Ok(LifeClaimDecision::DeniedByExclusion);
    }
    if !ballot.event_covered || !ballot.evidence_suffices {
        return Ok(LifeClaimDecision::Unresolved);
    }
    Ok(LifeClaimDecision::PayBeneficiary {
        amount: pot.escrow_value,
        beneficiary_spk: pot.beneficiary_spk.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;
    use bitcoin::Txid;

    fn single_layer(balance: u64, cap: u64) -> Vec<BackingLayer> {
        if balance == 0 && cap == 0 {
            vec![]
        } else {
            vec![BackingLayer {
                outpoint: "buf0:0".into(),
                balance,
                case_cap: cap,
                shared: true,
                retired: false,
                punitive_eligible: true,
            }]
        }
    }

    fn settle_one(
        buf: u64,
        cap: u64,
        bond: u64,
        claims: &BTreeMap<usize, u64>,
        seizure: u64,
        fees: u64,
    ) -> IndemnityAccount {
        let mut layers = single_layer(buf, cap);
        let empty = BTreeMap::new();
        settle_indemnity_and_forfeiture(&mut layers, bond, &empty, claims, seizure, fees)
    }

    #[test]
    fn python_indemnity_vectors_sub_step_shared_buffer_and_overlap() {
        // test_sub_step_award
        let amount = BTC / 5;
        let mut c1 = BTreeMap::new();
        c1.insert(1, amount);
        let r = settle_one(0, 0, 10 * BTC, &c1, 0, 0);
        assert_eq!(r.indemnity_paid[&1], amount);
        assert_eq!(r.seizure_residual, 0);
        assert_eq!(r.bond_remaining, 10 * BTC - amount);
        assert_eq!(r.uncovered_indemnity, 0);

        // test_shared_buffer
        let mut c_btc = BTreeMap::new();
        c_btc.insert(1, BTC);
        let r = settle_one(100 * BTC, BTC, 0, &c_btc, 0, 0);
        assert_eq!(r.indemnity_paid[&1], BTC);
        assert_eq!(r.layer_draws[0].drawn, BTC);
        assert_eq!(r.layer_draws[0].remaining_change, 99 * BTC);
        assert!(r.layer_draws[0].retired);

        // test_large_forfeiture
        let mut c2 = BTreeMap::new();
        c2.insert(2, amount);
        let r = settle_one(0, 0, 10 * BTC, &c2, 5 * BTC, 0);
        assert_eq!(r.indemnity_paid[&2], amount);
        assert_eq!(r.seizure_residual, 5 * BTC - amount);
        assert_eq!(r.bond_remaining, 5 * BTC);
        assert_eq!(r.uncovered_indemnity, 0);

        // test_buffer_first
        let mut c35 = BTreeMap::new();
        c35.insert(1, 35);
        for (buf, bond, exp_buf_rem, exp_bond_rem, exp_uncov) in [
            (0, 10, 0, 0, 25),
            (20, 10, 0, 0, 5),
            (20, 20, 0, 5, 0),
            (30, 10, 0, 5, 0),
            (50, 10, 15, 10, 0),
        ] {
            let mut layers = single_layer(buf, buf);
            let r =
                settle_indemnity_and_forfeiture(&mut layers, bond, &BTreeMap::new(), &c35, 0, 0);
            let buf_rem = layers.first().map(|l| l.balance).unwrap_or(0);
            assert_eq!(
                (buf_rem, r.bond_remaining, r.uncovered_indemnity),
                (exp_buf_rem, exp_bond_rem, exp_uncov)
            );
        }
    }

    #[test]
    fn python_indemnity_vectors_pro_rata_and_routine_debits() {
        // test_multiple_claimants
        let mut mc = BTreeMap::new();
        mc.insert(1, 4);
        mc.insert(2, 4);
        mc.insert(3, 2);
        let alloc = allocate_pro_rata(6, &mc);
        assert_eq!(alloc[&1], 3);
        assert_eq!(alloc[&2], 2);
        assert_eq!(alloc[&3], 1);

        // PR #68 removed the flat Q4 bond fine (Q4 shares return to payer); keep routine unpaid_fees
        // check drawing strictly from personal bond residual and preserving shared buffer.
        let mut c5k = BTreeMap::new();
        c5k.insert(1, 5_000);
        let r2 = settle_one(0, 0, BTC, &c5k, 0, 500);
        assert_eq!(r2.indemnity_paid[&1], 5_000);
        assert_eq!(r2.seizure_residual, 500);
        assert_eq!(r2.bond_remaining, BTC - 5_500);

        let mut layers = single_layer(10 * BTC, BTC);
        let r3 = settle_indemnity_and_forfeiture(
            &mut layers,
            8_000,
            &BTreeMap::new(),
            &BTreeMap::new(),
            0,
            6_000,
        );
        assert_eq!(r3.seizure_residual, 6_000);
        assert_eq!(layers[0].balance, 10 * BTC);
        assert!(!layers[0].retired);
        assert_eq!(r3.bond_remaining, 2_000);
    }

    #[test]
    fn punitive_seizure_never_draws_non_punitive_shared_cover() {
        // Claude Batch 2 Fix 2 probe: L0 10,000 (punitive_eligible), L1 100,000 (!punitive_eligible),
        // no claims, seizure = 50,000 -> L1 must stay untouched at 100,000!
        for (bond, exp_bond_used, exp_res) in [(40_000, 40_000, 50_000), (10_000, 10_000, 20_000)] {
            let mut layers = vec![
                BackingLayer {
                    outpoint: "L0:0".into(),
                    balance: 10_000,
                    case_cap: 10_000,
                    shared: false,
                    retired: false,
                    punitive_eligible: true,
                },
                BackingLayer {
                    outpoint: "L1:0".into(),
                    balance: 100_000,
                    case_cap: 100_000,
                    shared: true,
                    retired: false,
                    punitive_eligible: false,
                },
            ];
            let r = settle_indemnity_and_forfeiture(
                &mut layers,
                bond,
                &BTreeMap::new(),
                &BTreeMap::new(),
                50_000,
                0,
            );
            assert_eq!(layers[0].balance, 0);
            assert!(layers[0].retired);
            assert_eq!(layers[1].balance, 100_000);
            assert!(!layers[1].retired);
            assert_eq!(r.layer_draws.len(), 1);
            assert_eq!(r.layer_draws[0].outpoint, "L0:0");
            assert_eq!(r.layer_draws[0].drawn, 10_000);
            assert_eq!(r.bond_used, exp_bond_used);
            assert_eq!(r.seizure_residual, exp_res);
        }

        // Also test overlap credit under same-backing rule when awards draw from L1 (non-punitive)
        // while seizure reaches L0 (punitive_eligible) + personal_bond.
        let mut layers2 = vec![
            BackingLayer {
                outpoint: "L1_non_pun:0".into(),
                balance: 20_000,
                case_cap: 20_000,
                shared: true,
                retired: false,
                punitive_eligible: false,
            },
            BackingLayer {
                outpoint: "L0_pun:0".into(),
                balance: 15_000,
                case_cap: 15_000,
                shared: false,
                retired: false,
                punitive_eligible: true,
            },
        ];
        let mut claims = BTreeMap::new();
        claims.insert(1, 20_000);
        let r2 = settle_indemnity_and_forfeiture(
            &mut layers2,
            10_000,
            &BTreeMap::new(),
            &claims,
            20_000,
            0,
        );
        assert_eq!(r2.indemnity_paid[&1], 20_000);
        assert_eq!(layers2[0].balance, 0);
        assert_eq!(layers2[1].balance, 0);
        assert_eq!(r2.bond_used, 5_000);
        assert_eq!(r2.seizure_residual, 20_000);
    }

    #[test]
    fn exposure_sponsors_and_successor_non_punitive() {
        // test_exposure
        assert!(!panel_authorized(&[10, 10, 10], 30, 1));
        assert!(!panel_authorized(&[60, 59, 61], 30, 1));
        assert!(panel_authorized(&[60, 60, 60], 30, 1));
        assert!(!panel_authorized(&[60, 60, 60], 30, 61));

        // test_successor_is_not_punitive
        let l0 = BackingLayer {
            outpoint: "u0".into(),
            balance: 100,
            case_cap: 100,
            shared: true,
            retired: true,
            punitive_eligible: true,
        };
        let l1 = BackingLayer {
            outpoint: "u1".into(),
            balance: 100,
            case_cap: 100,
            shared: false,
            retired: false,
            punitive_eligible: false,
        };
        assert_eq!(
            eligible_layer_index(&[l0.clone(), l1.clone()], false),
            Some(1)
        );
        assert_eq!(eligible_layer_index(&[l0, l1], true), None);

        // test_sponsors
        let sc = |p, s, g: Option<&str>, o: Option<&str>| SeatCapital {
            personal: p,
            supplement: s,
            sponsor_group: g.map(str::to_string),
            dedicated_outpoint: o.map(str::to_string),
        };
        let panel = vec![
            sc(10, 10, Some("X"), Some("a")),
            sc(10, 10, Some("Y"), Some("b")),
            sc(20, 0, None, None),
        ];
        assert!(seat_capital_valid(&panel, 10, 5, 50, &[], &[]));
        assert!(!seat_capital_valid(&panel, 10, 5, 100, &[], &[]));
        assert!(!seat_capital_valid(&panel, 10, 11, 50, &[], &[]));
        assert!(!seat_capital_valid(&panel, 10, 5, 50, &["X".into()], &[]));
        assert!(!seat_capital_valid(&panel, 10, 5, 50, &[], &["a".into()]));
    }

    #[test]
    fn conservation_seeded_1000_trials() {
        // Deterministic LCG matching indemnity_vectors.py::test_conservation invariants
        let mut s: u64 = 66_666_667;
        let mut next = || -> u64 {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 32) % 1_000_000_000
        };
        for _ in 0..1000 {
            let (buf, cap, bond, seizure, fees) = (next(), next(), next(), next(), next());
            let mut claims = BTreeMap::new();
            for k in 0..5 {
                claims.insert(k, next());
            }
            let mut layers = single_layer(buf, cap);
            let r = settle_indemnity_and_forfeiture(
                &mut layers,
                bond,
                &BTreeMap::new(),
                &claims,
                seizure,
                fees,
            );
            let paid_sum: u64 = r.indemnity_paid.values().sum();
            let b_rem = layers.first().map(|l| l.balance).unwrap_or(0);
            let claim_sum: u64 = claims.values().sum();
            assert!(buf - b_rem <= paid_sum.max(seizure));
            assert_eq!(
                paid_sum + r.seizure_residual + b_rem + r.bond_remaining,
                buf + bond
            );
            assert_eq!(paid_sum, claim_sum.min(buf.min(cap) + bond));
            assert_eq!(paid_sum + r.uncovered_indemnity, claim_sum);
            assert!(claims.iter().all(|(k, &req)| r.indemnity_paid[k] <= req));
        }
    }

    #[test]
    fn property_median_injury_policy_lost_outcome_first_and_life_cover() {
        assert!(property_median(&[100, 200]).is_err());
        assert_eq!(property_median(&[300, 100, 200]).unwrap(), 200);
        // Even count: floored midpoint of middle two (201 + 300) / 2 = 250
        assert_eq!(property_median(&[100, 201, 300, 900]).unwrap(), 250);

        // Policy gate on temporary/permanent injury classes
        assert_eq!(assess_injury(InjuryClass::Minor, None, 0).unwrap(), BTC / 5);
        assert_eq!(
            assess_injury(InjuryClass::Serious, None, BTC / 5).unwrap(),
            5 * BTC - BTC / 5
        );
        assert!(assess_injury(InjuryClass::TemporaryIncapacity, None, 0).is_err());
        let pol = InjuryPolicy {
            policy_hash: [7u8; 32],
            schedule: DEFAULT_INJURY_SCHEDULE,
            evidence_deadline_blocks: 1440,
        };
        assert_eq!(
            assess_injury(InjuryClass::PermanentPartialDisability, Some(&pol), 5 * BTC).unwrap(),
            15 * BTC
        );

        // Small-case shortfall observation: 5 BTC serious injury on 200k buf + 500k bond
        let mut lost = BTreeMap::new();
        lost.insert(0, 100_000);
        let mut ind = BTreeMap::new();
        ind.insert(1, DEFAULT_INJURY_SCHEDULE[InjuryClass::Serious as usize]); // 500_000_000 sats
        let mut layers = single_layer(200_000, 200_000);
        let res = settle_indemnity_and_forfeiture(&mut layers, 500_000, &lost, &ind, 0, 0);
        assert_eq!(res.lost_outcome_paid[&0], 100_000); // Lost outcome satisfied in full FIRST
        assert_eq!(res.indemnity_paid[&1], 600_000);
        assert_eq!(res.uncovered_indemnity, 5 * BTC - 600_000);

        // Opt-in life cover pot
        let ben_spk = ScriptBuf::from_bytes([0x51, 0x20].into_iter().chain([88u8; 32]).collect());
        let pot = ResponderCoverPot {
            kind: CoverPotKind::Life,
            responder: "resp1".into(),
            insurer: "ins1".into(),
            policy_hash: [5u8; 32],
            escrow_outpoint: OutPoint {
                txid: Txid::all_zeros(),
                vout: 0,
            },
            escrow_value: 2 * BTC,
            beneficiary_spk: ben_spk.clone(),
            representative: Some("spouse_rep".into()),
            expiry_height: 1_000,
        };
        // Claims filed in time survive expiry & settle via representative without responder devices
        let dec = evaluate_life_claim(
            &pot,
            "spouse_rep",
            1_000,
            &LifeClaimBallot {
                event_covered: true,
                evidence_suffices: true,
                exclusion_applies: false,
                affirmative_intent_evidence: false,
            },
            &[4 * BTC, 4 * BTC, 4 * BTC],
            100_000,
        )
        .unwrap();
        assert_eq!(
            dec,
            LifeClaimDecision::PayBeneficiary {
                amount: 2 * BTC,
                beneficiary_spk: ben_spk
            }
        );
        // Exclusion without affirmative intent fails validation
        assert!(evaluate_life_claim(
            &pot,
            "spouse_rep",
            900,
            &LifeClaimBallot {
                event_covered: true,
                evidence_suffices: true,
                exclusion_applies: true,
                affirmative_intent_evidence: false,
            },
            &[4 * BTC; 3],
            100_000
        )
        .is_err());
        // Missing evidence -> Unresolved
        assert_eq!(
            evaluate_life_claim(
                &pot,
                "spouse_rep",
                900,
                &LifeClaimBallot {
                    event_covered: true,
                    evidence_suffices: false,
                    exclusion_applies: false,
                    affirmative_intent_evidence: false,
                },
                &[4 * BTC; 3],
                100_000
            )
            .unwrap(),
            LifeClaimDecision::Unresolved
        );
    }
}
