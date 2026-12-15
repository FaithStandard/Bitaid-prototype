//! Settlement by the attending vote (Specification §9), read deterministically from the revealed
//! ballots, so the oracle and every party compute the same outcome.
//!
//! Prototype simplifications, all on the side of escalating rather than guessing: every attendee
//! votes at the 0.1 floor weight (no labor history yet), so weights are equal; a seat's class needs
//! 80% of the ballots; the outcome needs 80% of the ballots; any ballot claiming misuse sends the
//! case to arbitration, since only a panel can seize a deposit (C1.1).
use crate::wire::{Ballot, Class, Fault, Template};
use bitaid_core::endings::{endings, step_for, Ending, EndingKind, Pot};
use bitaid_core::hashes::tagged;
use bitaid_core::payouts::{exact_outputs, merge_outputs, Parties, DUST};
use bitcoin::ScriptBuf;

#[derive(Debug, Clone, PartialEq)]
pub enum Decision {
    /// One ending per non-empty pot, in pot order.
    Settled(Vec<Ending>),
    /// No supermajority, or a claim only a panel can decide.
    Escalate(String),
}

const SUPER: f64 = 0.8;

/// Extracts seats found at non-disciplinary C2.1 Q4 fault (`q4_faults` reaching 80% of `of` ballots).
pub fn q4_seats_from_ballots(k: usize, ballots: &[Ballot], of: usize) -> Vec<usize> {
    let need = 4 * of.max(1);
    (0..k)
        .filter(|&i| {
            let cnt = ballots
                .iter()
                .filter(|b| b.q4_faults.contains(&(i as u8)))
                .count();
            5 * cnt >= need
        })
        .collect()
}

/// Assigns `slices` equal pot slices across innocent seats `Some(i)` and caller return/withhold
/// `None` (PR #68 Q4=False shares always return to payer rather than redistributing to teammates).
pub fn sliced_assignments(
    k: usize,
    classes: &[Class],
    zero: &[usize],
    q4_seats: &[usize],
    intervener_pct: u8,
    slices: usize,
    seed: Option<(&str, &str)>,
) -> Vec<Option<usize>> {
    let n_slices = slices.max(1) as u32;
    let (mut nums, den) = exact_weight_ratios(classes, zero, intervener_pct);
    if den == 0 {
        return vec![None; n_slices as usize];
    }
    let mut caller_w = 0u64;
    for &i in q4_seats {
        if i < k && nums[i] > 0 {
            caller_w += nums[i];
            nums[i] = 0;
        }
    }
    let mut ext = nums;
    ext.push(caller_w);
    let counts = if let Some((bh, cid)) = seed {
        buckets_systematic(&ext, den, n_slices, bh, cid)
    } else {
        let w: Vec<f64> = ext.iter().map(|&x| x as f64).collect();
        buckets(&w, n_slices)
    };
    let mut out = Vec::with_capacity(n_slices as usize);
    for (idx, &c) in counts.iter().enumerate() {
        let val = if idx < k { Some(idx) } else { None };
        for _ in 0..c {
            out.push(val);
        }
    }
    out
}

/// Exact integer share numerators and denominator `(nums, den)` over signing responders,
/// with zero floating-point rounding (§11.11 / §5.2, PR #63).
pub fn exact_weight_ratios(classes: &[Class], zero: &[usize], intervener_pct: u8) -> (Vec<u64>, u64) {
    let is_paid = |i: usize, c: &Class| {
        !zero.contains(&i) && matches!(c, Class::Intervention | Class::Documentation)
    };
    let ni = classes
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == Class::Intervention && is_paid(*i, c))
        .count() as u64;
    let nd = classes
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == Class::Documentation && is_paid(*i, c))
        .count() as u64;
    let ip = (intervener_pct as u64).min(100);
    let (wi, wd, den) = match (ni > 0, nd > 0) {
        (true, true) => (ip * nd, (100 - ip) * ni, 100 * ni * nd),
        (true, false) => (1, 0, ni),
        (false, true) => (0, 1, nd),
        (false, false) => (0, 0, 0),
    };
    let nums = classes
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if zero.contains(&i) {
                0
            } else {
                match c {
                    Class::Intervention => wi,
                    Class::Documentation => wd,
                    Class::None | Class::Present => 0,
                }
            }
        })
        .collect();
    (nums, den)
}

/// Systematic integer fallback draw across canonical seat order (§11.11, PR #64):
/// each seat gets the floor of its exact bucket share, remainder buckets are laid end-to-end on a
/// line of length `rem_units * den`, and one integer offset in `0..den` seeded from
/// `tagged("Bitaid/fallback-draw", block_hash || case_id)` selects one bucket per `den` step.
pub fn buckets_systematic(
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

/// Converts weights into bucket counts summing to `units` (largest remainder, first on a tie).
pub fn buckets(weights: &[f64], units: u32) -> Vec<u32> {
    let total: f64 = weights.iter().sum();
    if total <= 0.0 {
        return vec![0; weights.len()];
    }
    let exact: Vec<f64> = weights.iter().map(|w| w / total * units as f64).collect();
    let mut v: Vec<u32> = exact.iter().map(|x| x.floor() as u32).collect();
    let mut left = units - v.iter().sum::<u32>();
    let mut order: Vec<usize> = (0..v.len()).collect();
    order.sort_by(|&a, &b| {
        let (ra, rb) = (exact[a] - exact[a].floor(), exact[b] - exact[b].floor());
        rb.partial_cmp(&ra).unwrap().then(a.cmp(&b))
    });
    for i in order {
        if left == 0 {
            break;
        }
        if weights[i] > 0.0 {
            v[i] += 1;
            left -= 1;
        }
    }
    v
}

fn find(k: usize, pot: Pot, kind: &EndingKind) -> Ending {
    endings(k)
        .into_iter()
        .find(|e| e.pot == pot && &e.kind == kind)
        .expect("every bucket vector is in the set")
}

/// The responder two thirds of the seats find at fault in their ballots (§9: misconduct starts a
/// ruling), with the gravest severity those two thirds share: the case goes to a tier-1 panel with no
/// escalation filed, its fee advanced from the accused's bond. Attendees never decide it themselves.
pub fn misconduct_trigger(k: usize, ballots: &[Ballot]) -> Option<Fault> {
    let mut best: Option<Fault> = None;
    for seat in 0..k as u8 {
        let named: Vec<&Fault> = ballots
            .iter()
            .filter_map(|b| b.faults.iter().filter(|f| f.seat == seat).max_by_key(|f| f.severity))
            .collect();
        // two thirds of the seats other than the accused AND at least two accusers (§9, PR #63)
        if named.len() < 2 || 3 * named.len() < 2 * (k - 1).max(1) {
            continue;
        }
        // the gravest severity at least two thirds of the seats reach
        let mut sev: Vec<_> = named.iter().map(|f| f.severity).collect();
        sev.sort();
        let reach = sev[sev.len() - (2 * (k - 1).max(1)).div_ceil(3)];
        let f = Fault { seat, severity: reach, harmed: named[0].harmed };
        if best.as_ref().is_none_or(|b| f.severity > b.severity) {
            best = Some(f);
        }
    }
    best
}

/// `pots` are the pot values; `ballots` the revealed ballots of the seated responders.
/// The 80% is of the seats, not of the ballots revealed: a missing ballot counts as no agreement, so
/// one silent attendee cannot narrow the base (review finding D-8).
pub fn decide(k: usize, pots: [u64; 3], t: &Template, ballots: &[Ballot]) -> Decision {
    if let Some(f) = misconduct_trigger(k, ballots) {
        return Decision::Escalate(format!(
            "misconduct: two thirds of the seats find seat {} at fault ({:?}); a panel decides (§9)",
            f.seat, f.severity
        ));
    }
    decide_of(k, pots, t, ballots, k.max(ballots.len()), &[], &[], None)
}

/// `zero`: seats whose bounty and reward share a panel's fault finding removes (§12, bounty split
/// step 3), redistributed within the same pool. Optional `fallback_seed` selects the PR #64
/// systematic integer draw seeded by `(block_hash, case_id)`; `None` retains deterministic tie-break.
pub fn decide_with_seed(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    ballots: &[Ballot],
    fallback_seed: Option<(&str, &str)>,
) -> Decision {
    if let Some(f) = misconduct_trigger(k, ballots) {
        return Decision::Escalate(format!(
            "misconduct: two thirds of the seats find seat {} at fault ({:?}); a panel decides (§9)",
            f.seat, f.severity
        ));
    }
    decide_of(k, pots, t, ballots, k.max(ballots.len()), &[], &[], fallback_seed)
}

/// Splits a panel verdict's fault seats (PR #68): seats whose gravest finding is C2.1 Q6 gross
/// negligence return their share to the payer like Q4; every other severity finding zeroes the share
/// for redistribution within its pool (§11.11 step 3). Returns `(redistribute, to_payer)`.
pub fn fault_seat_routes(verdict: &Ballot) -> (Vec<usize>, Vec<usize>) {
    let mut redistribute = Vec::new();
    let mut to_payer = Vec::new();
    for f in crate::arb::canon_faults(verdict) {
        if f.severity == crate::wire::Severity::GrossNegligence {
            to_payer.push(f.seat as usize);
        } else {
            redistribute.push(f.seat as usize);
        }
    }
    (redistribute, to_payer)
}

pub fn decide_panel_with_seed(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    verdict: &Ballot,
    fallback_seed: Option<(&str, &str)>,
) -> Decision {
    let (zero, q6) = fault_seat_routes(verdict);
    if !verdict.misuse {
        return decide_of(
            k,
            pots,
            t,
            std::slice::from_ref(verdict),
            1,
            &zero,
            &q6,
            fallback_seed,
        );
    }
    let mut plain = verdict.clone();
    plain.misuse = false;
    plain.outcome_achieved = true;
    let Decision::Settled(base) = decide_of(
        k,
        pots,
        t,
        std::slice::from_ref(&plain),
        1,
        &zero,
        &q6,
        fallback_seed,
    ) else {
        return Decision::Escalate("misuse ruling without a split".into());
    };
    let protected_bounty = base
        .iter()
        .any(|e| e.pot == Pot::Bounty && e.kind == EndingKind::Protected);
    let units = 100 / step_for(k);
    let split = base
        .iter()
        .find_map(|e| match (&e.pot, &e.kind) {
            (Pot::Bounty, EndingKind::Split(v)) => Some(v.clone()),
            _ => None,
        })
        .unwrap_or_else(|| vec![1; k]);
    let split = if split.iter().sum::<u32>() == units {
        split
    } else if let Some((bh, cid)) = fallback_seed {
        buckets_systematic(&vec![1; k], k.max(1) as u64, units, bh, cid)
    } else {
        buckets(&vec![1.0; k], units)
    };
    let mut out = Vec::new();
    for p in Pot::ALL {
        if pots[p.index()] == 0 {
            continue;
        }
        let kind = match p {
            Pot::Deposit => EndingKind::SeizedByMerit,
            Pot::Reward | Pot::Bounty if protected_bounty => EndingKind::Protected,
            Pot::Reward | Pot::Bounty => EndingKind::Split(split.clone()),
        };
        out.push(find(k, p, &kind));
    }
    Decision::Settled(out)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ExactSettlement {
    pub deposit: Vec<(u64, ScriptBuf)>,
    pub reward: Vec<(u64, ScriptBuf)>,
    pub bounty: Vec<(u64, ScriptBuf)>,
    pub merged: Vec<(u64, ScriptBuf)>,
}

/// Computes exact integer-satoshi cooperative-close payouts across all three pots (§11.11, PR #63),
/// with no 10%/20% bucket rounding and no Q4 halving (Q4 takes its separate bond fine).
pub fn exact_cooperative_outputs(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    parties: &Parties,
    ballots: &[Ballot],
    zero: &[usize],
) -> Option<ExactSettlement> {
    if ballots.is_empty() || ballots.iter().any(|b| b.misuse) {
        return None;
    }
    exact_outputs_for(
        k,
        pots,
        t,
        parties,
        ballots,
        k.max(ballots.len()),
        zero,
        &[],
        false,
    )
}

/// Computes exact integer-satoshi payouts for a single panel verdict (§11.11, PR #66–#68),
/// routing Q4 and Q6 (gross negligence) shares back to the payer (`parties.caller`) so the
/// protected distribution child can settle partial splits without rounding or colleague windfall.
pub fn exact_panel_outputs(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    parties: &Parties,
    verdict: &Ballot,
) -> Option<ExactSettlement> {
    let (zero, q6) = fault_seat_routes(verdict);
    exact_outputs_for(
        k,
        pots,
        t,
        parties,
        std::slice::from_ref(verdict),
        1,
        &zero,
        &q6,
        verdict.misuse,
    )
}

/// Computes exact integer-satoshi payouts for an un-escalated deemed-consent/unpaid-dissent
/// settlement (§9, §11.11, Appendix B.1), matching `decide_unpaid_dissent_with_seed`.
pub fn exact_unpaid_dissent_outputs(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    parties: &Parties,
    ballots: &[Ballot],
) -> Option<ExactSettlement> {
    if ballots.is_empty() || misconduct_trigger(k, ballots).is_some() {
        return None;
    }
    let first = decide_with_seed(k, pots, t, ballots, None);
    if matches!(first, Decision::Settled(_)) {
        return exact_outputs_for(
            k,
            pots,
            t,
            parties,
            ballots,
            k.max(ballots.len()),
            &[],
            &[],
            false,
        );
    }
    let key = |b: &Ballot| crate::arb::verdict_key(b);
    let mut best: Vec<Ballot> = vec![];
    for b in ballots {
        let g: Vec<Ballot> = ballots.iter().filter(|x| key(x) == key(b)).cloned().collect();
        if g.len() > best.len() {
            best = g;
        }
    }
    if 3 * best.len() < 2 * k {
        return None;
    }
    exact_outputs_for(k, pots, t, parties, &best, best.len(), &[], &[], false)
}

#[allow(clippy::too_many_arguments)]
pub fn exact_outputs_for(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    parties: &Parties,
    ballots: &[Ballot],
    of: usize,
    zero: &[usize],
    to_payer_extra: &[usize],
    misuse: bool,
) -> Option<ExactSettlement> {
    if ballots.is_empty() || parties.responders.len() < k {
        return None;
    }
    let n = of as f64;
    let mut classes = Vec::with_capacity(k);
    for seat in 0..k {
        let class_of = |b: &Ballot| {
            b.acts
                .iter()
                .find(|a| a.seat as usize == seat)
                .map(|a| a.class.clone())
                .unwrap_or(Class::None)
        };
        let mut best: Option<(Class, usize)> = None;
        for c in [Class::Intervention, Class::Documentation, Class::Present, Class::None] {
            let cnt = ballots.iter().filter(|b| class_of(b) == c).count();
            if best.as_ref().map(|b| cnt > b.1).unwrap_or(true) {
                best = Some((c, cnt));
            }
        }
        let (c, cnt) = best.unwrap();
        if (cnt as f64) < SUPER * n {
            return None;
        }
        classes.push(c);
    }
    let achieved = if misuse {
        true
    } else {
        let yes = ballots.iter().filter(|b| b.outcome_achieved).count() as f64;
        let no = ballots.len() as f64 - yes;
        if yes >= SUPER * n {
            true
        } else if no >= SUPER * n {
            false
        } else {
            return None;
        }
    };

    let mut q4_seats = q4_seats_from_ballots(k, ballots, of);
    for &i in to_payer_extra {
        if i < k && !q4_seats.contains(&i) {
            q4_seats.push(i);
        }
    }
    let (mut nums, den) = exact_weight_ratios(&classes, zero, t.intervener_pct);
    let mut caller_weight = 0u64;
    for &i in &q4_seats {
        if i < k && nums[i] > 0 {
            caller_weight += nums[i];
            nums[i] = 0;
        }
    }
    // PR #68: Q4=False and Q6 (gross negligence) shares are unpaid and returned directly to the
    // payer (never redistributed to co-responders). Only other disciplinary faults redistribute.
    let mut ext_nums = nums.clone();
    ext_nums.push(caller_weight);
    let mut all_dest = parties.responders[..k].to_vec();
    all_dest.push(parties.caller.clone());

    let anyone = nums.iter().any(|&w| w > 0) || caller_weight > 0;
    let scene_had_action = classes
        .iter()
        .any(|c| matches!(c, Class::Intervention | Class::Documentation));
    let interveners = classes
        .iter()
        .enumerate()
        .any(|(i, c)| !zero.contains(&i) && *c == Class::Intervention);
    let present_nums: Vec<u64> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| {
            if !zero.contains(&i) && !q4_seats.contains(&i) && *c == Class::Present {
                1
            } else {
                0
            }
        })
        .collect();
    let empty_present_den: u64 = present_nums.iter().sum();

    let mut deposit = Vec::new();
    let mut reward = Vec::new();
    let mut bounty = Vec::new();

    if pots[Pot::Deposit.index()] > 0 {
        if misuse {
            let merit_u64: Vec<u64> = parties.merit[..k].iter().map(|&m| m as u64).collect();
            let merit_den: u64 = merit_u64.iter().sum();
            deposit = exact_outputs(
                pots[Pot::Deposit.index()],
                &merit_u64,
                merit_den,
                &parties.responders[..k],
            );
        } else {
            deposit.push((pots[Pot::Deposit.index()], parties.caller.clone()));
        }
    }
    let r_val = pots[Pot::Reward.index()];
    if r_val > 0 {
        if misuse && (!anyone || den == 0) {
            let merit_u64: Vec<u64> = (0..k)
                .map(|i| {
                    if q4_seats.contains(&i) || zero.contains(&i) {
                        0
                    } else {
                        1
                    }
                })
                .collect();
            let md: u64 = merit_u64.iter().sum();
            if md > 0 {
                reward = exact_outputs(r_val, &merit_u64, md, &parties.responders[..k]);
            } else {
                reward.push((r_val, parties.caller.clone()));
            }
        } else if achieved && interveners && den > 0 {
            reward = merge_outputs(exact_outputs(r_val, &ext_nums, den, &all_dest));
        } else if interveners && den > 0 {
            let mut paid = r_val * parties.good_faith_pct / 100;
            if r_val - paid < DUST {
                paid = r_val;
            } else if paid < DUST {
                paid = 0;
            }
            if paid > 0 {
                reward = exact_outputs(paid, &ext_nums, den, &all_dest);
            }
            if r_val - paid > 0 {
                reward.push((r_val - paid, parties.caller.clone()));
            }
            reward = merge_outputs(reward);
        } else {
            reward.push((r_val, parties.caller.clone()));
        }
    }
    let b_val = pots[Pot::Bounty.index()];
    if b_val > 0 {
        if misuse && (!anyone || den == 0) {
            let merit_u64: Vec<u64> = (0..k)
                .map(|i| {
                    if q4_seats.contains(&i) || zero.contains(&i) {
                        0
                    } else {
                        1
                    }
                })
                .collect();
            let md: u64 = merit_u64.iter().sum();
            if md > 0 {
                bounty = exact_outputs(b_val, &merit_u64, md, &parties.responders[..k]);
            } else {
                bounty.push((b_val, parties.caller.clone()));
            }
        } else if anyone && den > 0 {
            bounty = merge_outputs(exact_outputs(b_val, &ext_nums, den, &all_dest));
        } else if !achieved && !scene_had_action && empty_present_den > 0 {
            bounty = exact_outputs(b_val, &present_nums, empty_present_den, &parties.responders[..k]);
        } else {
            bounty.push((b_val, parties.caller.clone()));
        }
    }

    let mut all = Vec::new();
    all.extend(deposit.iter().cloned());
    all.extend(reward.iter().cloned());
    all.extend(bounty.iter().cloned());
    let merged = merge_outputs(all);
    Some(ExactSettlement {
        deposit,
        reward,
        bounty,
        merged,
    })
}

/// Computes exact integer-satoshi settlement outputs for an SP1 single-source multi-package offer
/// (§3.6, §11.4.1): deposit returns to `parties.caller`, while reward and bounty are settled per
/// funded package, rounded across seats (`0..parties.responders.len()`) and `parties.caller`
/// (unearned balance) by canonical largest-remainder tie-break.
pub fn exact_sp1_single_source_outputs(
    pots: [u64; 3],
    offer: &bitaid_core::packages::ServiceOffer,
    parties: &Parties,
    ballots: &[bitaid_core::packages::PackageBallot],
) -> Result<ExactSettlement, String> {
    if pots[Pot::Reward.index()] != offer.caller_reward
        || pots[Pot::Bounty.index()] != offer.caller_bounty
    {
        return Err("SP1 offer pots do not match incident reward/bounty pots".into());
    }
    let k = parties.responders.len();
    let sp1 = bitaid_core::packages::settle_single_source(offer, k, ballots)?;
    let deposit = if pots[Pot::Deposit.index()] > 0 {
        vec![(pots[Pot::Deposit.index()], parties.caller.clone())]
    } else {
        vec![]
    };
    let mut raw_reward = Vec::new();
    for (i, &amt) in sp1.seat_reward_sats.iter().enumerate() {
        if amt > 0 {
            raw_reward.push((amt, parties.responders[i].clone()));
        }
    }
    if sp1.caller_unearned_reward > 0 {
        raw_reward.push((sp1.caller_unearned_reward, parties.caller.clone()));
    }
    let reward = merge_outputs(raw_reward);

    let mut raw_bounty = Vec::new();
    for (i, &amt) in sp1.seat_bounty_sats.iter().enumerate() {
        if amt > 0 {
            raw_bounty.push((amt, parties.responders[i].clone()));
        }
    }
    if sp1.caller_unearned_bounty > 0 {
        raw_bounty.push((sp1.caller_unearned_bounty, parties.caller.clone()));
    }
    let bounty = merge_outputs(raw_bounty);

    let mut all = Vec::new();
    all.extend(deposit.iter().cloned());
    all.extend(reward.iter().cloned());
    all.extend(bounty.iter().cloned());
    let merged = merge_outputs(all);
    Ok(ExactSettlement {
        deposit,
        reward,
        bounty,
        merged,
    })
}

fn decide_of(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    ballots: &[Ballot],
    of: usize,
    zero: &[usize],
    to_payer_extra: &[usize],
    fallback_seed: Option<(&str, &str)>,
) -> Decision {
    if ballots.is_empty() {
        return Decision::Escalate("no ballots".into());
    }
    let n = of as f64;
    if ballots.iter().any(|b| b.misuse) {
        return Decision::Escalate("misuse claimed: a panel decides the deposit (C1.1)".into());
    }
    // class of each seat by supermajority
    let mut classes = Vec::with_capacity(k);
    for seat in 0..k {
        let class_of = |b: &Ballot| {
            b.acts
                .iter()
                .find(|a| a.seat as usize == seat)
                .map(|a| a.class.clone())
                .unwrap_or(Class::None)
        };
        let mut best: Option<(Class, usize)> = None;
        for c in [Class::Intervention, Class::Documentation, Class::Present, Class::None] {
            let cnt = ballots.iter().filter(|b| class_of(b) == c).count();
            if best.as_ref().map(|b| cnt > b.1).unwrap_or(true) {
                best = Some((c, cnt));
            }
        }
        let (c, cnt) = best.unwrap();
        if (cnt as f64) < SUPER * n {
            return Decision::Escalate(format!("seat {seat}: no 80% agreement on its class"));
        }
        classes.push(c);
    }
    let yes = ballots.iter().filter(|b| b.outcome_achieved).count() as f64;
    let no = ballots.len() as f64 - yes;
    let achieved = if yes >= SUPER * n {
        true
    } else if no >= SUPER * n {
        false
    } else {
        return Decision::Escalate("no 80% agreement on the outcome".into());
    };
    // a seat found at fault keeps its class but loses its share, which its pool's others take
    let paid = |i: usize, c: &Class| !zero.contains(&i) && matches!(c, Class::Intervention | Class::Documentation);
    let interveners = classes
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == Class::Intervention && paid(*i, c))
        .count() as f64;
    let documenters = classes
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == Class::Documentation && paid(*i, c))
        .count() as f64;
    let ip = t.intervener_pct as f64;
    let (wi, wd) = match (interveners > 0.0, documenters > 0.0) {
        (true, true) => (ip / interveners, (100.0 - ip) / documenters),
        (true, false) => (100.0 / interveners, 0.0),
        (false, true) => (0.0, 100.0 / documenters),
        (false, false) => (0.0, 0.0),
    };
    let weights: Vec<f64> = classes
        .iter()
        .enumerate()
        .map(|(i, c)| if zero.contains(&i) { (i, &Class::None) } else { (i, c) })
        .map(|(_, c)| match c {
            Class::Intervention => wi,
            Class::Documentation => wd,
            Class::None | Class::Present => 0.0,
        })
        .collect();
    let units = 100 / step_for(k);
    // PR #68: seats at fault under C2.1 Q4, and panel Q6 (gross negligence) seats, are paid nothing
    // and their share returns to the payer, never to colleagues
    let mut q4_seats = q4_seats_from_ballots(k, ballots, of);
    for &i in to_payer_extra {
        if i < k && !q4_seats.contains(&i) {
            q4_seats.push(i);
        }
    }
    let (nums, den) = exact_weight_ratios(&classes, zero, t.intervener_pct);
    let all_q4_zeroed = nums
        .iter()
        .enumerate()
        .all(|(i, &w)| w == 0 || q4_seats.contains(&i));
    // A bucket vector pays only seats: it cannot return part of a pot to the payer. When a Q4/Q6
    // seat holds a positive share beside innocent paid seats and parties do not close cooperatively,
    // settle that pot onto the protected distribution route (PR #66/#67/#68).
    let use_protected = q4_seats.iter().any(|&i| i < k && nums[i] > 0) && !all_q4_zeroed;
    let v = if let Some((bh, cid)) = fallback_seed {
        buckets_systematic(&nums, den, units, bh, cid)
    } else {
        buckets(&weights, units)
    };
    let anyone = !all_q4_zeroed && (interveners + documenters > 0.0);
    let scene_had_action = classes
        .iter()
        .any(|c| matches!(c, Class::Intervention | Class::Documentation));
    // Empty scene ("no threat found", §11.5, PR #50): only when no seat had Intervention or
    // Documentation BEFORE fault removal (`!scene_had_action`) and `!achieved` do merely-present
    // seats split the arrival bounty; removing the sole paid responder for misconduct returns
    // the bounty to the caller.
    let present_seats: Vec<usize> = classes
        .iter()
        .enumerate()
        .filter(|(i, c)| **c == Class::Present && !zero.contains(i) && !q4_seats.contains(i))
        .map(|(i, _)| i)
        .collect();
    let empty_scene_split = if !anyone && !achieved && !scene_had_action && !present_seats.is_empty() {
        let mut pw = vec![0.0; k];
        let mut pn = vec![0u64; k];
        for &i in &present_seats {
            pw[i] = 1.0;
            pn[i] = 1;
        }
        Some(if let Some((bh, cid)) = fallback_seed {
            buckets_systematic(&pn, present_seats.len() as u64, units, bh, cid)
        } else {
            buckets(&pw, units)
        })
    } else {
        None
    };
    let has_paid_intervener = !all_q4_zeroed && interveners > 0.0;
    let mut out = Vec::new();
    for p in Pot::ALL {
        if pots[p.index()] == 0 {
            continue;
        }
        let kind = match p {
            Pot::Deposit => EndingKind::ToCaller,
            // the reward follows the bounty split; a genuine attempt that failed earns the good-faith share
            Pot::Reward if use_protected && has_paid_intervener => EndingKind::Protected,
            Pot::Reward if achieved && has_paid_intervener => EndingKind::Split(v.clone()),
            Pot::Reward if has_paid_intervener => EndingKind::GoodFaith(v.clone()),
            Pot::Reward => EndingKind::ToCaller,
            Pot::Bounty if use_protected => EndingKind::Protected,
            Pot::Bounty if anyone => EndingKind::Split(v.clone()),
            Pot::Bounty if empty_scene_split.is_some() => {
                EndingKind::Split(empty_scene_split.clone().unwrap())
            }
            Pot::Bounty => EndingKind::ToCaller,
        };
        out.push(find(k, p, &kind));
    }
    Decision::Settled(out)
}

/// Caller-cancelled settlement (§11.5, PR #50): when the caller cancels ("I'm safe", normal PIN)
/// after seating, the arrival bounty (`Pot::Bounty`, pot[2]) is split equally among `eligible_seats`
/// (seated units en route or on scene). `Pot::Reward` (outcome reward) and `Pot::Deposit` ALWAYS
/// return to the caller.
pub fn decide_cancel_with_seed(
    k: usize,
    pots: [u64; 3],
    eligible_seats: &[usize],
    fallback_seed: Option<(&str, &str)>,
) -> Decision {
    let units = 100 / step_for(k);
    let mut w = vec![0.0; k];
    let mut n = vec![0u64; k];
    let mut any = 0u64;
    for &i in eligible_seats {
        if i < k {
            w[i] = 1.0;
            n[i] = 1;
            any += 1;
        }
    }
    let v = if let Some((bh, cid)) = fallback_seed {
        buckets_systematic(&n, any.max(1), units, bh, cid)
    } else {
        buckets(&w, units)
    };
    let mut out = Vec::new();
    for p in Pot::ALL {
        if pots[p.index()] == 0 {
            continue;
        }
        let kind = match p {
            Pot::Deposit | Pot::Reward => EndingKind::ToCaller,
            Pot::Bounty if any > 0 => EndingKind::Split(v.clone()),
            Pot::Bounty => EndingKind::ToCaller,
        };
        out.push(find(k, p, &kind));
    }
    Decision::Settled(out)
}

pub fn decide_cancel(k: usize, pots: [u64; 3], eligible_seats: &[usize]) -> Decision {
    decide_cancel_with_seed(k, pots, eligible_seats, None)
}

/// Deemed consent with an unpaid dissent (§9, "a dissent pays to be heard"): the window closed and
/// no one paid a panel, so the ballots that keep a class below 80% are dropped and the case settles on
/// the largest group of ballots giving the same answers, provided it holds at least two thirds of the
/// seats; otherwise the vote stays split (whoever wants it decided pays a panel, or the refund).
pub fn decide_unpaid_dissent_with_seed(
    k: usize,
    pots: [u64; 3],
    t: &Template,
    ballots: &[Ballot],
    fallback_seed: Option<(&str, &str)>,
) -> Decision {
    let first = decide_with_seed(k, pots, t, ballots, fallback_seed);
    // a misuse flag is an answer like any other: unpaid, it is dropped with the rest of the dissent
    // (review: a free holdout otherwise); attendees alone never seize, so a winning group that
    // claims misuse still does not settle
    // a misconduct finding by two thirds is never dropped as a dissent: it goes to a panel
    if matches!(first, Decision::Settled(_)) || misconduct_trigger(k, ballots).is_some() {
        return first;
    }
    let key = |b: &Ballot| crate::arb::verdict_key(b);
    let mut best: Vec<Ballot> = vec![];
    for b in ballots {
        let g: Vec<Ballot> = ballots.iter().filter(|x| key(x) == key(b)).cloned().collect();
        if g.len() > best.len() {
            best = g;
        }
    }
    if 3 * best.len() < 2 * k {
        return first;
    }
    decide_of(k, pots, t, &best, best.len(), &[], &[], fallback_seed)
}

pub fn decide_unpaid_dissent(k: usize, pots: [u64; 3], t: &Template, ballots: &[Ballot]) -> Decision {
    decide_unpaid_dissent_with_seed(k, pots, t, ballots, None)
}

/// A panel's ruling (§10.5, §12), as opposed to the attendees' ballots: one verdict decides. A ruling
/// of caller misuse seizes the deposit by merit and, the whole offer being forfeit, pays the bounty
/// and the reward to the attendees too, by merit, equally if the ruling classes no one (review finding
/// D-3: before, a misuse ruling could not settle and the case went to the refund, to the troll).
pub fn decide_panel(k: usize, pots: [u64; 3], t: &Template, verdict: &Ballot) -> Decision {
    decide_panel_with_seed(k, pots, t, verdict, None)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::Act;

    fn t() -> Template {
        Template {
            pots: [1, 1, 1],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 5,
            joining_window: 10,
            dispute_blocks: 2,
            arb_fee: 20_000,
            refund_delay: 100,
            refund_xpub: String::new(),
            commit_blocks: 3,
            reveal_blocks: 2,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
        }
    }
    fn ballot(classes: &[Class], ok: bool) -> Ballot {
        Ballot {
            acts: classes
                .iter()
                .enumerate()
                .map(|(i, c)| Act {
                    seat: i as u8,
                    class: c.clone(),
                    footage: None,
                })
                .collect(),
            outcome_achieved: ok,
            misuse: false, faults: vec![], q4_faults: vec![],
        }
    }

    #[test]
    fn unanimous_two_interveners_one_documenter() {
        use Class::*;
        let b = ballot(&[Intervention, Intervention, Documentation], true);
        let d = decide(3, [1000, 1000, 1000], &t(), &[b.clone(), b.clone(), b]);
        let Decision::Settled(e) = d else { panic!() };
        assert_eq!(e[0].label, "returned");
        // 35/35/30 in 10% buckets: (4, 3, 3), the remainder to the first on a tie
        assert_eq!(e[1].label, "paid (4, 3, 3)");
        assert_eq!(e[2].label, "split (4, 3, 3)");
    }

    #[test]
    fn disagreement_and_misuse_escalate() {
        use Class::*;
        let a = ballot(&[Intervention, Documentation], true);
        let b = ballot(&[Documentation, Documentation], true);
        assert!(matches!(
            decide(2, [1, 1, 1], &t(), &[a.clone(), b]),
            Decision::Escalate(_)
        ));
        let mut m = a.clone();
        m.misuse = true;
        assert!(matches!(
            decide(2, [1, 1, 1], &t(), &[a, m]),
            Decision::Escalate(_)
        ));
    }

    #[test]
    fn failed_attempt_earns_good_faith() {
        use Class::*;
        let b = ballot(&[Intervention], false);
        let Decision::Settled(e) = decide(1, [1, 1, 1], &t(), &[b]) else {
            panic!()
        };
        assert_eq!(e[1].label, "good-faith share (10,)");
    }

    #[test]
    fn a_misuse_ruling_settles_with_the_whole_offer_forfeit() {
        let t = crate::wire::Template {
            pots: [100_000, 600_000, 300_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 3,
            joining_window: 15,
            dispute_blocks: 3,
            arb_fee: 20_000,
            refund_delay: 12_960,
            refund_xpub: String::new(),
            commit_blocks: 4,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
        };
        let v = Ballot { acts: vec![], outcome_achieved: false, misuse: true, faults: vec![], q4_faults: vec![] };
        let Decision::Settled(ends) = decide_panel(3, t.pots, &t, &v) else {
            panic!("a misuse ruling must settle");
        };
        assert_eq!(ends.len(), 3);
        assert_eq!(ends[0].kind, EndingKind::SeizedByMerit);
        assert!(matches!(ends[1].kind, EndingKind::Split(_)));
        assert!(matches!(ends[2].kind, EndingKind::Split(_)));
        // the attendees' own ballots still cannot seize: only a panel decides misuse
        assert!(matches!(decide(3, t.pots, &t, &[v]), Decision::Escalate(_)));
    }

    #[test]
    fn two_thirds_finding_a_seat_at_fault_sends_the_case_to_a_panel_and_a_lone_accuser_does_not() {
        use crate::wire::{Fault, Severity};
        use Class::*;
        let b = ballot(&[Intervention, Intervention, Documentation], true);
        let mut acc = b.clone();
        acc.faults = vec![Fault { seat: 0, severity: Severity::Misconduct, harmed: Option::None }];
        let mut lapse = b.clone();
        lapse.faults = vec![Fault { seat: 0, severity: Severity::Lapse, harmed: Option::None }];
        // one of three: the attendees settle as if no one accused (the accuser escalates at its cost)
        assert!(matches!(decide(3, [1, 1, 1], &t(), &[b.clone(), b.clone(), acc.clone()]), Decision::Settled(_)));
        // two of three: a panel decides, at the gravest severity both reach
        let f = misconduct_trigger(3, &[acc.clone(), lapse.clone(), b.clone()]).unwrap();
        assert_eq!((f.seat, f.severity), (0, Severity::Lapse));
        assert!(matches!(decide(3, [1, 1, 1], &t(), &[acc.clone(), lapse, b.clone()]), Decision::Escalate(m) if m.contains("misconduct")));
        assert_eq!(misconduct_trigger(3, &[acc.clone(), acc.clone(), b]).unwrap().severity, Severity::Misconduct);
        // two seats: a lone accuser NEVER triggers an automatic panel (needs >= 2 accusers AND 2/3, PR #63)
        let b2 = ballot(&[Intervention, Intervention], true);
        let mut a2 = b2.clone();
        a2.faults = vec![Fault { seat: 1, severity: Severity::Misconduct, harmed: Some(0) }];
        assert!(misconduct_trigger(2, &[a2.clone(), b2.clone()]).is_none());
        assert!(matches!(decide(2, [1, 1, 1], &t(), &[a2, b2]), Decision::Settled(_)));
        // four seats: two accusers out of 3 non-accused seats (2 >= 2 and 2 >= 2/3 * 3) DOES trigger
        let b4 = ballot(&[Intervention, Intervention, Intervention, Documentation], true);
        let mut a4 = b4.clone();
        a4.faults = vec![Fault { seat: 3, severity: Severity::Lapse, harmed: Option::None }];
        assert_eq!(
            misconduct_trigger(4, &[a4.clone(), a4, b4.clone(), b4]).unwrap().seat,
            3
        );
    }

    #[test]
    fn a_panel_finding_removes_the_share_of_the_seat_at_fault() {
        use crate::wire::{Fault, Severity};
        use Class::*;
        let mut v = ballot(&[Intervention, Intervention, Documentation], true);
        v.faults = vec![Fault { seat: 0, severity: Severity::Misconduct, harmed: Option::None }];
        let Decision::Settled(e) = decide_panel(3, [1000, 1000, 1000], &t(), &v) else { panic!() };
        // seat 0's 35% goes to the other intervener: 70/0/30 of the bounty
        assert_eq!(e[2].label, "split (0, 7, 3)");
        assert_eq!(e[1].label, "paid (0, 7, 3)");
    }

    #[test]
    fn an_unpaid_dissent_is_dropped_when_the_rest_hold_two_thirds() {
        use crate::wire::Act;
        let mut t = crate::wire::Template {
            pots: [100_000, 600_000, 300_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 3,
            joining_window: 15,
            dispute_blocks: 3,
            arb_fee: 20_000,
            refund_delay: 12_960,
            refund_xpub: String::new(),
            commit_blocks: 4,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
        };
        t.max_signers = 3;
        let act = |s: u8, c: Class| Act { seat: s, class: c, footage: None };
        let honest = Ballot {
            acts: vec![act(0, Class::Intervention), act(1, Class::Documentation), act(2, Class::Documentation)],
            outcome_achieved: true,
            misuse: false, faults: vec![], q4_faults: vec![],
        };
        let mut dissent = honest.clone();
        dissent.acts[0].class = Class::None;
        let ballots = [honest.clone(), honest.clone(), dissent.clone()];
        assert!(matches!(decide(3, t.pots, &t, &ballots), Decision::Escalate(_)));
        assert!(matches!(decide_unpaid_dissent(3, t.pots, &t, &ballots), Decision::Settled(_)));
        // one against one of three seats: still split
        assert!(matches!(
            decide_unpaid_dissent(3, t.pots, &t, &[honest, dissent]),
            Decision::Escalate(_)
        ));
    }

    #[test]
    fn a_present_seat_settles_unpaid_like_none() {
        use crate::wire::Act;
        let t = crate::wire::Template {
            pots: [100_000, 600_000, 300_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 2,
            joining_window: 15,
            dispute_blocks: 3,
            arb_fee: 20_000,
            refund_delay: 12_960,
            refund_xpub: String::new(),
            commit_blocks: 4,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
        };
        let act = |s: u8, c: Class| Act { seat: s, class: c, footage: None };
        let with = |c: Class| Ballot {
            acts: vec![act(0, Class::Intervention), act(1, c)],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
        };
        let present = decide(2, t.pots, &t, &[with(Class::Present), with(Class::Present)]);
        let none = decide(2, t.pots, &t, &[with(Class::None), with(Class::None)]);
        match (present, none) {
            (Decision::Settled(p), Decision::Settled(n)) => {
                let lp: Vec<_> = p.iter().map(|e| e.label.clone()).collect();
                let ln: Vec<_> = n.iter().map(|e| e.label.clone()).collect();
                assert_eq!(lp, ln, "Present pays exactly what None pays: nothing");
            }
            other => panic!("both should settle: {other:?}"),
        }
    }

    #[test]
    fn cancel_and_empty_scene_pay_arrival_bounty_only_never_reward() {
        use crate::wire::Act;
        let t = crate::wire::Template {
            pots: [100_000, 600_000, 300_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 2,
            joining_window: 15,
            dispute_blocks: 3,
            arb_fee: 20_000,
            refund_delay: 12_960,
            refund_xpub: String::new(),
            commit_blocks: 4,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
        };
        // 1. Cancellation: seat 0 en route, seat 1 stationary -> bounty to seat 0, reward & deposit to caller
        let Decision::Settled(cancel_ends) = decide_cancel(2, t.pots, &[0]) else {
            panic!("cancel should settle");
        };
        assert_eq!(cancel_ends[0].kind, EndingKind::ToCaller); // Deposit
        assert_eq!(cancel_ends[1].kind, EndingKind::ToCaller); // Reward NEVER paid on cancel
        assert!(matches!(cancel_ends[2].kind, EndingKind::Split(ref v) if v[0] > 0 && v[1] == 0));

        // 2. Empty scene ("no threat found"): both seats Present, outcome_achieved = false -> equal bounty, reward to caller
        let empty_ballot = Ballot {
            acts: vec![
                Act { seat: 0, class: Class::Present, footage: None },
                Act { seat: 1, class: Class::Present, footage: None },
            ],
            outcome_achieved: false,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
        };
        let Decision::Settled(empty_ends) = decide(2, t.pots, &t, &[empty_ballot.clone(), empty_ballot]) else {
            panic!("empty scene should settle");
        };
        assert_eq!(empty_ends[0].kind, EndingKind::ToCaller); // Deposit
        assert_eq!(empty_ends[1].kind, EndingKind::ToCaller); // Reward NEVER paid on empty scene
        assert!(matches!(empty_ends[2].kind, EndingKind::Split(ref v) if v[0] == v[1] && v[0] > 0));
    }

    #[test]
    fn systematic_draw_exact_integer_bounds_and_solo_q4_gets_full_bounty() {
        let spk = |b: u8| {
            ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect())
        };
        // 3 equal weights into 10 buckets => exact share is 3.333... each -> every seat is 3 or 4, summing to 10.
        let mut counts_seat0_four = 0usize;
        let mut counts_seat1_four = 0usize;
        let mut counts_seat2_four = 0usize;
        for s in 0..300usize {
            let bh = format!("{s:064x}");
            let v = buckets_systematic(&[1, 1, 1], 3, 10, &bh, "case-sys");
            assert_eq!(v.iter().sum::<u32>(), 10);
            assert!(v.iter().all(|&x| x == 3 || x == 4));
            assert_eq!(buckets_systematic(&[1, 1, 1], 3, 10, &bh, "case-sys"), v);
            counts_seat0_four += usize::from(v[0] == 4);
            counts_seat1_four += usize::from(v[1] == 4);
            counts_seat2_four += usize::from(v[2] == 4);
        }
        // Each seat must win the leftover ~1/3 of the time (never seat-order deterministic!).
        assert!(counts_seat0_four > 60 && counts_seat1_four > 60 && counts_seat2_four > 60);

        // PR #68: responder with Q4=False receives NO bounty/reward share and share returns to caller
        // (never redistributed to co-responders).
        let mut b1 = ballot(&[Class::Intervention], true);
        b1.q4_faults = vec![0];
        let mut tmpl = t();
        tmpl.max_signers = 1;
        let parties = Parties {
            caller: spk(0),
            responders: vec![spk(1)],
            merit: vec![1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let exact = exact_cooperative_outputs(1, [50_000, 100_000, 200_000], &tmpl, &parties, &[b1.clone()], &[]).unwrap();
        assert_eq!(exact.bounty, vec![(200_000, spk(0))]);
        assert_eq!(exact.reward, vec![(100_000, spk(0))]);
        let Decision::Settled(ends) = decide_with_seed(1, [50_000, 100_000, 200_000], &tmpl, &[b1], Some(("00".repeat(32).as_str(), "c"))) else {
            panic!("solo Q4 returns pots to caller");
        };
        assert_eq!(ends[1].kind, EndingKind::ToCaller);
        assert_eq!(ends[2].kind, EndingKind::ToCaller);

        // 2-seat Q4=False on seat 0: seat 0's 70% returns to caller; seat 1 keeps exact 30% (no gain!).
        let mut b2 = ballot(&[Class::Intervention, Class::Documentation], true);
        b2.q4_faults = vec![0];
        let p2 = Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(2)],
            merit: vec![1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let ex2 = exact_cooperative_outputs(2, [10_000, 100_000, 200_000], &t(), &p2, &[b2.clone(), b2], &[]).unwrap();
        assert_eq!(ex2.reward, vec![(30_000, spk(2)), (70_000, spk(0))]);
        assert_eq!(ex2.bounty, vec![(60_000, spk(2)), (140_000, spk(0))]);
        let sl = sliced_assignments(2, &[Class::Intervention, Class::Documentation], &[], &[0], 70, 10, Some(("00".repeat(32).as_str(), "c")));
        assert_eq!(sl.iter().filter(|x| **x == Some(1)).count(), 3);
        assert_eq!(sl.iter().filter(|x| x.is_none()).count(), 7);
        assert_eq!(sl.iter().filter(|x| **x == Some(0)).count(), 0);

        // Exact cooperative close pays non-bucket shares across 3 responders without rounding!
        let b3 = ballot(&[Class::Intervention, Class::Intervention, Class::Documentation], true);
        let p3 = Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(2), spk(3)],
            merit: vec![1, 1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let ex3 = exact_cooperative_outputs(3, [10_000, 100_000, 200_000], &t(), &p3, &[b3.clone(), b3.clone(), b3], &[]).unwrap();
        // 70% split across two interveners = 35% each (70_000 of 200_000, vs 40% bucket = 80_000); documenter gets 30% (60_000)
        assert_eq!(ex3.bounty, vec![(70_000, spk(1)), (70_000, spk(2)), (60_000, spk(3))]);
        assert_eq!(ex3.merged.iter().map(|x| x.0).sum::<u64>(), 310_000);
    }

    // --- PR #68 follow-up (Claude, 15 Dec): Q4/Q6 shares never reach the at-fault seat or colleagues ---

    fn gn(seat: u8) -> Fault {
        Fault { seat, severity: crate::wire::Severity::GrossNegligence, harmed: None }
    }

    fn pays_seat(d: &Decision, seat: usize) -> bool {
        match d {
            Decision::Settled(ends) => ends.iter().any(|e| match &e.kind {
                EndingKind::Split(v) | EndingKind::GoodFaith(v) => v.get(seat).copied().unwrap_or(0) > 0,
                _ => false,
            }),
            Decision::Escalate(_) => false,
        }
    }

    fn spk(b: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect())
    }

    #[test]
    fn panel_q4_seat_beside_paid_seats_routes_protected() {
        let mut v = ballot(&[Class::Intervention, Class::Documentation], true);
        v.q4_faults = vec![0];
        let d = decide_panel_with_seed(2, [10_000, 100_000, 200_000], &t(), &v, Some(("00".repeat(32).as_str(), "c")));
        let Decision::Settled(ends) = d else { panic!("expected protected settlement, got {d:?}") };
        assert_eq!(ends[0].kind, EndingKind::ToCaller);
        assert_eq!(ends[1].kind, EndingKind::Protected);
        assert_eq!(ends[2].kind, EndingKind::Protected);
        let p2 = Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(2)],
            merit: vec![1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let exact = exact_panel_outputs(2, [10_000, 100_000, 200_000], &t(), &p2, &v).unwrap();
        assert_eq!(exact.reward, vec![(30_000, spk(2)), (70_000, spk(0))]);
        assert_eq!(exact.bounty, vec![(60_000, spk(2)), (140_000, spk(0))]);
    }

    #[test]
    fn attending_q4_seat_beside_paid_seats_routes_protected() {
        let mut b = ballot(&[Class::Intervention, Class::Documentation], true);
        b.q4_faults = vec![0];
        let d = decide_with_seed(2, [10_000, 100_000, 200_000], &t(), &[b.clone(), b], None);
        let Decision::Settled(ends) = d else { panic!("expected protected settlement, got {d:?}") };
        assert_eq!(ends[1].kind, EndingKind::Protected);
        assert_eq!(ends[2].kind, EndingKind::Protected);
        assert!(!pays_seat(&Decision::Settled(ends), 0));
    }

    #[test]
    fn panel_q6_share_is_not_redistributed_to_colleagues() {
        let mut v = ballot(&[Class::Intervention, Class::Documentation], true);
        v.faults = vec![gn(0)];
        let d = decide_panel_with_seed(2, [10_000, 100_000, 200_000], &t(), &v, None);
        // Batch 2 (#66/#67/#68): Q6 returns seat 0's share to the payer via the protected route;
        // colleague keeps 30% exact, never takes seat 0's 70%.
        let Decision::Settled(ref ends) = d else { panic!("expected protected settlement, got {d:?}") };
        assert_eq!(ends[1].kind, EndingKind::Protected);
        assert_eq!(ends[2].kind, EndingKind::Protected);
        assert!(!pays_seat(&d, 1) && !pays_seat(&d, 0));
        let p2 = Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(2)],
            merit: vec![1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let exact = exact_panel_outputs(2, [10_000, 100_000, 200_000], &t(), &p2, &v).unwrap();
        assert_eq!(exact.reward, vec![(30_000, spk(2)), (70_000, spk(0))]);
        assert_eq!(exact.bounty, vec![(60_000, spk(2)), (140_000, spk(0))]);
    }

    #[test]
    fn other_severities_still_redistribute_within_the_pool() {
        let mut v = ballot(&[Class::Intervention, Class::Intervention], true);
        v.faults = vec![Fault { seat: 0, severity: crate::wire::Severity::Misconduct, harmed: None }];
        let d = decide_panel_with_seed(2, [10_000, 100_000, 200_000], &t(), &v, None);
        assert!(matches!(d, Decision::Settled(_)), "{d:?}");
        assert!(!pays_seat(&d, 0) && pays_seat(&d, 1));
    }

    #[test]
    fn sole_paid_seat_at_fault_returns_pots_to_caller() {
        for fault_q6 in [false, true] {
            let mut v = ballot(&[Class::Intervention, Class::Present], true);
            if fault_q6 { v.faults = vec![gn(0)]; } else { v.q4_faults = vec![0]; }
            let d = decide_panel_with_seed(2, [10_000, 100_000, 200_000], &t(), &v, None);
            let Decision::Settled(ends) = d else { panic!("expected settlement, got {d:?}") };
            for e in &ends {
                assert_eq!(e.kind, EndingKind::ToCaller, "pot {:?} (q6={fault_q6})", e.pot);
            }
        }
    }

    #[test]
    fn fault_seat_routes_splits_q6_from_other_findings() {
        let mut v = ballot(&[Class::Intervention, Class::Intervention, Class::Intervention], true);
        v.faults = vec![gn(1), Fault { seat: 2, severity: crate::wire::Severity::Lapse, harmed: None }];
        assert_eq!(fault_seat_routes(&v), (vec![2], vec![1]));
    }

    #[test]
    fn sliced_q6_seat_slices_go_to_payer() {
        let a = sliced_assignments(2, &[Class::Intervention, Class::Documentation], &[], &[0], 70, 10, Some(("aa".repeat(32).as_str(), "c")));
        assert!(!a.contains(&Some(0)));
        assert!(a.contains(&None) && a.contains(&Some(1)));
    }

    #[test]
    fn misconduct_removal_never_pays_merely_present_seats_on_failed_scene() {
        let mut v = ballot(&[Class::Intervention, Class::Present], false);
        v.faults = vec![Fault { seat: 0, severity: crate::wire::Severity::Misconduct, harmed: None }];
        let d = decide_panel_with_seed(2, [10_000, 100_000, 200_000], &t(), &v, None);
        let Decision::Settled(ends) = d else { panic!("expected settlement, got {d:?}") };
        let bounty_end = ends.iter().find(|e| e.pot == Pot::Bounty).expect("bounty ending");
        assert_eq!(bounty_end.kind, EndingKind::ToCaller);
        assert!(!pays_seat(&Decision::Settled(ends), 1));
        let p2 = Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(2)],
            merit: vec![1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        let exact = exact_panel_outputs(2, [10_000, 100_000, 200_000], &t(), &p2, &v).unwrap();
        assert_eq!(exact.bounty, vec![(200_000, spk(0))]);
    }
}
