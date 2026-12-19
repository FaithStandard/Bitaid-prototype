//! Regressions for the review of Batch 3a (4407ab8): ballot bounds, exact per-pot ratios,
//! overflow, one seat per bond, and polynomial, order-independent seat matching.

use bitaid_core::packages::*;
use std::collections::BTreeMap;
use std::time::Instant;

fn offer(
    codes: &[(u8, u16)],
    bounty: u64,
    reward: u64,
    intervener_pct: u8,
    max_seats: usize,
) -> ServiceOffer {
    ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: codes
            .iter()
            .map(|&(c, bps)| PackageSpec {
                code: PackageCode::from_u8(c).unwrap(),
                endpoint: format!("ep{c}"),
                split_bps: bps,
            })
            .collect(),
        caller_bounty: bounty,
        caller_reward: reward,
        intervener_pct,
        good_faith_pct: 50,
        max_seats,
        frozen: false,
        insurer_layers: vec![],
    }
}

fn w(pairs: &[(usize, u8)]) -> BTreeMap<usize, u8> {
    pairs.iter().copied().collect()
}

fn unit(contrib: &[(usize, u8)]) -> UnitOutcome {
    UnitOutcome {
        applicable: true,
        achieved: true,
        good_faith_eligible: false,
        contributors: w(contrib),
    }
}

fn ballot(
    code: u8,
    int: &[(usize, u8)],
    doc: &[(usize, u8)],
    objectives: Vec<ObjectiveOutcome>,
) -> PackageBallot {
    PackageBallot {
        code: PackageCode::from_u8(code).unwrap(),
        intervention_weights: w(int),
        documentation_grades: w(doc),
        objectives,
    }
}

fn assert_ratios(s: &Sp1Settlement, o: &ServiceOffer) {
    assert_eq!(s.bounty_ratio.0.iter().sum::<u64>(), s.bounty_ratio.1);
    assert_eq!(s.reward_ratio.0.iter().sum::<u64>(), s.reward_ratio.1);
    assert_eq!(s.bounty_ratio.1, o.caller_bounty);
    assert_eq!(s.reward_ratio.1, o.caller_reward);
}

#[test]
fn p1_weights_outside_0_1_2_refused() {
    let o = offer(&[(3, 10_000)], 100_000, 300_000, 80, 2);
    let eq = |c: &[(usize, u8)]| {
        vec![ObjectiveOutcome::Equal {
            units: vec![unit(c)],
        }]
    };
    let e = settle_single_source(&o, 2, &[ballot(3, &[(0, 1)], &[], eq(&[(0, 255), (1, 1)]))])
        .unwrap_err();
    assert!(e.contains("not 0, 1 or 2"), "{e}");
    let e = settle_single_source(&o, 2, &[ballot(3, &[(0, 3)], &[], eq(&[(0, 1)]))]).unwrap_err();
    assert!(e.contains("not 0, 1 or 2"), "{e}");
    let e = settle_single_source(&o, 2, &[ballot(3, &[], &[(1, 7)], eq(&[(0, 1)]))]).unwrap_err();
    assert!(e.contains("not 0, 1 or 2"), "{e}");
}

#[test]
fn p2_overflow_vector_is_exact_or_refused() {
    // Astra's vector: one property package, assets worth 1e9 (recovered by seat 0) and
    // 9,000,000,019 (not recovered). Before: numerators [1, 1] over 1e9, a draw of [0, 0].
    let o = offer(&[(2, 10_000)], 1_000_000_000, 1_000_000_003, 80, 2);
    let assets = vec![
        PropertyAsset {
            id: "a".into(),
            value_sats: 1_000_000_000,
            recovered: true,
            good_faith_eligible: false,
            contributors: w(&[(0, 1)]),
        },
        PropertyAsset {
            id: "b".into(),
            value_sats: 9_000_000_019,
            recovered: false,
            good_faith_eligible: false,
            contributors: w(&[(1, 1)]),
        },
    ];
    let b = ballot(
        2,
        &[(0, 1)],
        &[],
        vec![ObjectiveOutcome::Property { assets }],
    );
    match settle_single_source(&o, 2, &[b]) {
        Ok(s) => {
            eprintln!(
                "p2 exact: bounty {:?} reward {:?}",
                s.bounty_ratio, s.reward_ratio
            );
            assert_ratios(&s, &o);
            for (nums, den) in [&s.bounty_ratio, &s.reward_ratio] {
                let d = disputed_bucket_draw(nums, *den, 20, &"00".repeat(32), "p2");
                assert_eq!(d.iter().sum::<u32>(), 20);
            }
            // seat 0 earns the whole bounty and 1e9 / 10,000,000,019 of the reward
            assert_eq!(s.seat_bounty_sats, vec![1_000_000_000, 0]);
            let exact = 1_000_000_003u128 * 1_000_000_000 / 10_000_000_019;
            assert!((s.seat_reward_sats[0] as i128 - exact as i128).abs() <= 1);
        }
        Err(e) => assert!(e.contains("not representable"), "{e}"),
    }
}

#[test]
fn p2b_bounty_and_reward_ratios_are_separate() {
    // seat 0 documentation only, seat 1 intervenes and earns the whole reward
    let o = offer(&[(3, 10_000)], 100_000, 300_000, 80, 2);
    let b = ballot(
        3,
        &[(1, 1)],
        &[(0, 1)],
        vec![ObjectiveOutcome::Equal {
            units: vec![unit(&[(1, 1)])],
        }],
    );
    let s = settle_single_source(&o, 2, &[b]).unwrap();
    assert_eq!(s.seat_bounty_sats, vec![20_000, 80_000]);
    assert_eq!(s.seat_reward_sats, vec![0, 300_000]);
    assert_eq!(s.bounty_ratio, (vec![20_000, 80_000, 0], 100_000));
    assert_eq!(s.reward_ratio, (vec![0, 300_000, 0], 300_000));
    assert_ratios(&s, &o);
}

#[test]
fn p3_ballot_set_must_match_offer() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 100_000, 300_000, 80, 2);
    let eq = || {
        vec![ObjectiveOutcome::Equal {
            units: vec![unit(&[(0, 1)])],
        }]
    };
    // a missing ballot is an error ...
    let e = settle_single_source(&o, 2, &[ballot(3, &[(0, 1)], &[], eq())]).unwrap_err();
    assert!(e.contains("no ballot for funded package 6"), "{e}");
    // ... an explicitly unanswered package refunds its share
    let s = settle_single_source(
        &o,
        2,
        &[ballot(3, &[(0, 1)], &[], eq()), ballot(6, &[], &[], vec![])],
    )
    .unwrap();
    assert_eq!(s.caller_unearned_bounty, 50_000);
    assert_eq!(s.caller_unearned_reward, 150_000);
    assert_ratios(&s, &o);
    // seat outside the roster
    let e = settle_single_source(
        &o,
        2,
        &[ballot(3, &[(2, 1)], &[], eq()), ballot(6, &[], &[], vec![])],
    )
    .unwrap_err();
    assert!(e.contains("outside"), "{e}");
    // package not in the offer
    let e = settle_single_source(
        &o,
        2,
        &[
            ballot(3, &[], &[], vec![]),
            ballot(6, &[], &[], vec![]),
            ballot(1, &[], &[], vec![]),
        ],
    )
    .unwrap_err();
    assert!(e.contains("not present"), "{e}");
    // repeated property id
    let o2 = offer(&[(2, 10_000)], 100_000, 300_000, 80, 2);
    let a = PropertyAsset {
        id: "bike".into(),
        value_sats: 10,
        recovered: true,
        good_faith_eligible: false,
        contributors: w(&[(0, 1)]),
    };
    let e = settle_single_source(
        &o2,
        2,
        &[ballot(
            2,
            &[],
            &[],
            vec![ObjectiveOutcome::Property {
                assets: vec![a.clone(), a],
            }],
        )],
    )
    .unwrap_err();
    assert!(e.contains("repeated"), "{e}");
}

fn cand(id: &str, rank: u32, codes: &[u8]) -> SeatCandidate {
    SeatCandidate {
        bond_id: id.into(),
        rank_score: rank.into(),
        offered_packages: codes
            .iter()
            .map(|&c| PackageCode::from_u8(c).unwrap())
            .collect(),
    }
}

#[test]
fn p4_one_seat_per_bond() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 100_000, 300_000, 80, 2);
    let e = reserve_seats(&o, &[cand("X", 90, &[3]), cand("X", 80, &[6])]).unwrap_err();
    assert!(e.contains("more than once"), "{e}");
}

/// Simple deterministic generator, so the test needs no extra crate.
struct Lcg(u64);
impl Lcg {
    fn next(&mut self) -> u64 {
        self.0 = self
            .0
            .wrapping_mul(6364136223846793005)
            .wrapping_add(1442695040888963407);
        self.0 >> 33
    }
}

fn eight_package_offer() -> ServiceOffer {
    offer(
        &(1..=8).map(|c| (c, 1_250)).collect::<Vec<_>>(),
        800_000,
        800_000,
        80,
        12,
    )
}

fn random_cands(r: &mut Lcg, n: usize, pkgs: u64) -> Vec<SeatCandidate> {
    (0..n)
        .map(|i| {
            let codes: Vec<u8> = (1..=pkgs as u8).filter(|_| r.next() % 3 == 0).collect();
            cand(&format!("b{i:02}"), (r.next() % 5) as u32, &codes)
        })
        .collect()
}

/// Exhaustive reference: maximum coverage, then lexicographically best ranked indices per package.
fn reference(o: &ServiceOffer, cands: &[SeatCandidate]) -> BTreeMap<PackageCode, Option<String>> {
    let mut ranked = cands.to_vec();
    ranked.sort_by(|a, b| {
        b.rank_score
            .cmp(&a.rank_score)
            .then(a.bond_id.cmp(&b.bond_id))
    });
    let codes: Vec<PackageCode> = o.packages.iter().map(|p| p.code).collect();
    let mut best: Option<(usize, Vec<usize>)> = None;
    fn go(
        pos: usize,
        codes: &[PackageCode],
        ranked: &[SeatCandidate],
        used: &mut Vec<bool>,
        cur: &mut Vec<usize>,
        best: &mut Option<(usize, Vec<usize>)>,
    ) {
        if pos == codes.len() {
            let n = cur.iter().filter(|&&c| c != usize::MAX).count();
            let better = match best {
                None => true,
                Some((bn, bv)) => n > *bn || (n == *bn && cur < bv),
            };
            if better {
                *best = Some((n, cur.clone()));
            }
            return;
        }
        for c in 0..ranked.len() {
            if !used[c] && ranked[c].offered_packages.contains(&codes[pos]) {
                used[c] = true;
                cur.push(c);
                go(pos + 1, codes, ranked, used, cur, best);
                cur.pop();
                used[c] = false;
            }
        }
        cur.push(usize::MAX);
        go(pos + 1, codes, ranked, used, cur, best);
        cur.pop();
    }
    go(
        0,
        &codes,
        &ranked,
        &mut vec![false; ranked.len()],
        &mut vec![],
        &mut best,
    );
    let (_, v) = best.unwrap();
    codes
        .iter()
        .zip(v)
        .map(|(&c, i)| (c, (i != usize::MAX).then(|| ranked[i].bond_id.clone())))
        .collect()
}

#[test]
fn p4b_matching_equals_exhaustive_reference_and_ignores_input_order() {
    let mut r = Lcg(7);
    let o = offer(
        &(1..=5).map(|c| (c, 2_000)).collect::<Vec<_>>(),
        500_000,
        500_000,
        80,
        7,
    );
    for _ in 0..300 {
        let mut cs = random_cands(&mut r, 7, 5);
        let plan = reserve_seats(&o, &cs).unwrap();
        assert_eq!(plan.primary_matches, reference(&o, &cs));
        cs.reverse();
        assert_eq!(reserve_seats(&o, &cs).unwrap(), plan);
    }
}

#[test]
fn p4b_twenty_candidates_eight_packages_fast() {
    let mut r = Lcg(42);
    let o = eight_package_offer();
    let cs = random_cands(&mut r, 20, 8);
    let t = Instant::now();
    let plan = reserve_seats(&o, &cs).unwrap();
    let ms = t.elapsed().as_millis();
    assert!(ms < 50, "took {ms} ms");
    let mut rev = cs.clone();
    rev.reverse();
    assert_eq!(reserve_seats(&o, &rev).unwrap(), plan);
    // a much larger pool stays polynomial
    let big = random_cands(&mut r, 200, 8);
    let t = Instant::now();
    reserve_seats(&o, &big).unwrap();
    assert!(t.elapsed().as_millis() < 500);
}
