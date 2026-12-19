//! Seat classes on SP1 service offers (§3.6 Seats, §5.2): coverage first, then restricted
//! primaries meeting their bars, then rank; restricted seats first within each service.

use bitaid_core::packages::*;
use std::collections::{BTreeMap, BTreeSet};
use std::time::Instant;

fn offer(codes: &[(u8, u16)], max_seats: usize) -> ServiceOffer {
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
        caller_bounty: 400_000,
        caller_reward: 400_000,
        intervener_pct: 80,
        good_faith_pct: 50,
        max_seats,
        frozen: false,
        insurer_layers: vec![],
    }
}

fn pc(c: u8) -> PackageCode {
    PackageCode::from_u8(c).unwrap()
}

fn cand(id: &str, rank: u64, codes: &[u8]) -> SeatCandidate {
    SeatCandidate {
        bond_id: id.into(),
        rank_score: rank,
        offered_packages: codes.iter().map(|&c| pc(c)).collect(),
    }
}

fn class(p: u8, count: usize) -> PackageClass {
    PackageClass {
        package: pc(p),
        count,
    }
}

#[test]
fn no_classes_is_plain_reserve_seats() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 3);
    let cs = vec![
        cand("a", 9, &[3, 6]),
        cand("b", 8, &[3]),
        cand("c", 7, &[6]),
    ];
    let (plan, relaxed) = reserve_seats_with_classes(&o, &cs, &[], &|_, _| false).unwrap();
    assert_eq!(plan, reserve_seats(&o, &cs).unwrap());
    assert!(relaxed.is_empty());
}

#[test]
fn restricted_primary_prefers_a_qualifying_unit() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 2);
    // x outranks y for package 3, but only y meets the package-3 class
    let cs = vec![cand("x", 9, &[3]), cand("y", 8, &[3]), cand("z", 7, &[6])];
    let meets = |b: &str, _k: usize| b == "y";
    let (plan, relaxed) = reserve_seats_with_classes(&o, &cs, &[class(3, 1)], &meets).unwrap();
    assert_eq!(plan.primary_matches[&pc(3)], Some("y".into()));
    assert_eq!(plan.primary_matches[&pc(6)], Some("z".into()));
    assert!(relaxed.is_empty());
}

#[test]
fn coverage_beats_a_bar() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 2);
    // q is the only unit meeting the package-3 bar, but also the only one offering package 6
    let cs = vec![cand("q", 9, &[3, 6]), cand("r", 8, &[3])];
    let meets = |b: &str, _k: usize| b == "q";
    let (plan, relaxed) = reserve_seats_with_classes(&o, &cs, &[class(3, 1)], &meets).unwrap();
    assert_eq!(plan.primary_matches[&pc(6)], Some("q".into()));
    assert_eq!(plan.primary_matches[&pc(3)], Some("r".into()));
    assert!(plan.uncovered_packages.is_empty());
    assert_eq!(
        relaxed,
        vec![(0, 1)],
        "the bar relaxes to keep both services covered"
    );
}

#[test]
fn additional_restricted_seats_fill_first_within_their_service_and_relax_within_it() {
    // one package, 4 seats, 2 restricted (primary + one more); cap 4 - max(1,1) = 3
    let o = offer(&[(3, 10_000)], 4);
    let cs = vec![
        cand("a", 9, &[3]),
        cand("b", 8, &[3]),
        cand("c", 7, &[3]),
        cand("d", 6, &[3]),
        cand("e", 5, &[3]),
    ];
    let meets = |b: &str, _k: usize| b == "d" || b == "e";
    let (plan, relaxed) = reserve_seats_with_classes(&o, &cs, &[class(3, 2)], &meets).unwrap();
    let seated: BTreeSet<_> = plan.seated.iter().cloned().collect();
    assert_eq!(
        seated,
        ["a", "b", "d", "e"].iter().map(|s| s.to_string()).collect(),
        "both qualifiers first, then the best open units"
    );
    assert!(relaxed.is_empty());
    // only one qualifier: the second restricted seat relaxes to the best-ranked unit offering the service
    let meets1 = |b: &str, _k: usize| b == "e";
    let (plan, relaxed) = reserve_seats_with_classes(&o, &cs, &[class(3, 2)], &meets1).unwrap();
    let seated: BTreeSet<_> = plan.seated.iter().cloned().collect();
    assert_eq!(
        seated,
        ["a", "b", "c", "e"].iter().map(|s| s.to_string()).collect()
    );
    assert_eq!(relaxed, vec![(0, 1)]);
}

#[test]
fn class_checks() {
    let o = offer(&[(3, 5_000), (6, 5_000)], 4);
    assert!(check_package_classes(&o, &[class(3, 1), class(6, 1)]).is_ok());
    assert!(check_package_classes(&o, &[class(1, 1)])
        .unwrap_err()
        .contains("does not fund"));
    assert!(check_package_classes(&o, &[class(3, 0)]).is_err());
    // 4 seats keep at least 1 open: 3 restricted is the cap
    let big = offer(&[(3, 10_000)], 4);
    assert!(check_package_classes(&big, &[class(3, 3)]).is_ok());
    assert!(check_package_classes(&big, &[class(3, 4)]).is_err());
    // a package cannot restrict more seats than it is reserved
    let nominal = nominal_package_seats(&o).unwrap();
    assert_eq!(nominal.values().sum::<usize>(), 4);
    assert!(check_package_classes(&o, &[class(3, nominal[&pc(3)] + 1)]).is_err());
}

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

/// Exhaustive reference for the primaries: max coverage, then max restricted primaries meeting
/// their class, then lexicographically best rank in package order (unmatched last).
fn reference(
    o: &ServiceOffer,
    cs: &[SeatCandidate],
    classes: &[PackageClass],
    meets: &dyn Fn(&str, usize) -> bool,
) -> BTreeMap<PackageCode, Option<String>> {
    let mut ranked = cs.to_vec();
    ranked.sort_by(|a, b| {
        b.rank_score
            .cmp(&a.rank_score)
            .then(a.bond_id.cmp(&b.bond_id))
    });
    let codes: Vec<PackageCode> = o.packages.iter().map(|p| p.code).collect();
    let first_class: Vec<Option<usize>> = codes
        .iter()
        .map(|c| classes.iter().position(|k| k.package == *c))
        .collect();
    let mut best: Option<((usize, usize), Vec<usize>)> = None;
    fn go(
        pos: usize,
        codes: &[PackageCode],
        ranked: &[SeatCandidate],
        fc: &[Option<usize>],
        meets: &dyn Fn(&str, usize) -> bool,
        used: &mut Vec<bool>,
        cur: &mut Vec<usize>,
        best: &mut Option<((usize, usize), Vec<usize>)>,
    ) {
        if pos == codes.len() {
            let cov = cur.iter().filter(|&&c| c != usize::MAX).count();
            let sat = cur
                .iter()
                .enumerate()
                .filter(|(p, &c)| {
                    c != usize::MAX && fc[*p].is_some_and(|k| meets(&ranked[c].bond_id, k))
                })
                .count();
            let key = (cov, sat);
            let better = match best {
                None => true,
                Some((bk, bv)) => key > *bk || (key == *bk && cur < bv),
            };
            if better {
                *best = Some((key, cur.clone()));
            }
            return;
        }
        for c in 0..ranked.len() {
            if !used[c] && ranked[c].offered_packages.contains(&codes[pos]) {
                used[c] = true;
                cur.push(c);
                go(pos + 1, codes, ranked, fc, meets, used, cur, best);
                cur.pop();
                used[c] = false;
            }
        }
        cur.push(usize::MAX);
        go(pos + 1, codes, ranked, fc, meets, used, cur, best);
        cur.pop();
    }
    go(
        0,
        &codes,
        &ranked,
        &first_class,
        meets,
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
fn primaries_equal_exhaustive_reference_and_ignore_input_order() {
    let mut r = Lcg(11);
    let o = offer(
        &[(1, 2_000), (2, 2_000), (3, 2_000), (4, 2_000), (5, 2_000)],
        7,
    );
    for _ in 0..300 {
        let mut cs: Vec<SeatCandidate> = (0..7)
            .map(|i| {
                let codes: Vec<u8> = (1..=5).filter(|_| r.next() % 3 == 0).collect();
                cand(&format!("b{i}"), r.next() % 4, &codes)
            })
            .collect();
        let qual: BTreeSet<String> = cs
            .iter()
            .filter(|_| r.next() % 2 == 0)
            .map(|c| c.bond_id.clone())
            .collect();
        let meets = |b: &str, _k: usize| qual.contains(b);
        let classes = [class(1, 1), class(3, 1)];
        let (plan, _) = reserve_seats_with_classes(&o, &cs, &classes, &meets).unwrap();
        assert_eq!(plan.primary_matches, reference(&o, &cs, &classes, &meets));
        cs.reverse();
        assert_eq!(
            reserve_seats_with_classes(&o, &cs, &classes, &meets)
                .unwrap()
                .0,
            plan
        );
    }
}

#[test]
fn twenty_candidates_eight_packages_with_classes_fast() {
    let mut r = Lcg(5);
    let o = offer(&(1..=8).map(|c| (c, 1_250)).collect::<Vec<_>>(), 12);
    let cs: Vec<SeatCandidate> = (0..20)
        .map(|i| {
            cand(
                &format!("b{i:02}"),
                r.next() % 5,
                &(1..=8).filter(|_| r.next() % 3 == 0).collect::<Vec<u8>>(),
            )
        })
        .collect();
    let qual: BTreeSet<String> = cs
        .iter()
        .filter(|_| r.next() % 3 == 0)
        .map(|c| c.bond_id.clone())
        .collect();
    let meets = |b: &str, _k: usize| qual.contains(b);
    let classes: Vec<PackageClass> = (1..=8).map(|c| class(c, 1)).collect();
    let t = Instant::now();
    reserve_seats_with_classes(&o, &cs, &classes, &meets).unwrap();
    let ms = t.elapsed().as_millis();
    assert!(ms < 50, "took {ms} ms");
}
