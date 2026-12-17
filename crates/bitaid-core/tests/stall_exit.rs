//! Pre-incident stall exit (§3.6, Appendix B.1): committee draw, backing, the three rows and the split.
use bitaid_core::outputs::funding_leaf;
use bitaid_core::scripts::{nums, KeyPolicy};
use bitaid_core::stall::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use std::collections::HashSet;

fn op(n: u8) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 1 }
}
fn eligible(n: usize) -> Vec<Eligible> {
    (0..n).map(|i| Eligible { key: format!("{i:064x}"), labor: 1 + (i as u64 % 7) * 10 }).collect()
}
fn xk(i: u8) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i + 1; 32]).unwrap()).x_only_public_key().0
}

#[test]
fn leaf_is_oracle_plus_exact_majority_and_leaves_0_to_2_unchanged() {
    let secp = Secp256k1::new();
    let committee: Vec<_> = (10..15).map(xk).collect();
    let a = funding_a(&secp, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000, &committee);
    let plain = bitaid_core::outputs::funding(&secp, &xk(1), &xk(2), &xk(3), 900_000);
    assert_eq!(funding_leaf::STALL, STALL_LEAF);
    for i in 0..3 {
        assert_eq!(a.scripts[i], plain.scripts[i], "ordinary leaf {i} unchanged");
    }
    let s = a.scripts[STALL_LEAF].to_asm_string();
    assert_eq!(s.matches("OP_CHECKSIGADD").count(), 4, "{s}");
    assert!(s.contains("OP_PUSHNUM_3 OP_NUMEQUALVERIFY"), "3 of 5: {s}");
    assert!(s.ends_with(&format!("{} OP_CHECKSIG", xk(3))), "oracle last: {s}");
    assert_ne!(a.script_pubkey(), plain.script_pubkey());
    let _ = nums();
    assert_eq!((1..=8).map(committee_threshold).collect::<Vec<_>>(), vec![1, 2, 2, 3, 3, 4, 4, 5]);
}

#[test]
fn draw_is_deterministic_order_free_disjoint_and_weighted() {
    let seed = [7u8; 32];
    let el = eligible(30);
    let pool: HashSet<String> = el[..4].iter().map(|e| e.key.clone()).collect();
    let c = draw_committee(&seed, &op(1), 0, &el, &pool, COMMITTEE_SIZE).unwrap();
    assert_eq!(c.len(), COMMITTEE_SIZE);
    assert_eq!(c.iter().collect::<HashSet<_>>().len(), COMMITTEE_SIZE, "without replacement");
    assert!(c.iter().all(|k| !pool.contains(k)), "disjoint from the pool");
    let mut rev = el.clone();
    rev.reverse();
    assert_eq!(draw_committee(&seed, &op(1), 0, &rev, &pool, COMMITTEE_SIZE).unwrap(), c, "order free");
    assert_ne!(draw_committee(&seed, &op(1), 1, &el, &pool, COMMITTEE_SIZE).unwrap(), c, "fresh on re-lock");
    verify_committee(&c, &seed, &op(1), 0, &el, &pool).unwrap();
    let mut forged = c.clone();
    forged[0] = el[29].key.clone();
    if forged != c {
        assert!(verify_committee(&forged, &seed, &op(1), 0, &el, &pool).is_err());
    }
    let mut with_pool = c.clone();
    with_pool[1] = el[0].key.clone();
    assert!(verify_committee(&with_pool, &seed, &op(1), 0, &el, &pool).unwrap_err().contains("overlaps"));

    // weighting: over many seeds a 61-labor archivist is drawn far more often than a 1-labor one
    let two = vec![
        Eligible { key: "aa".into(), labor: 1 },
        Eligible { key: "bb".into(), labor: 99 },
    ];
    let heavy = (0..2000u32)
        .filter(|s| {
            let mut sd = [0u8; 32];
            sd[..4].copy_from_slice(&s.to_le_bytes());
            draw_committee(&sd, &op(2), 0, &two, &HashSet::new(), 1).unwrap()[0] == "bb"
        })
        .count();
    assert!((1900..2000).contains(&heavy), "labor-weighted: {heavy}/2000");

    // zero labor never drawn; too few eligible refused; duplicates refused
    let mut z = eligible(6);
    for e in &mut z[..2] {
        e.labor = 0;
    }
    assert!(draw_committee(&seed, &op(1), 0, &z, &HashSet::new(), 5).unwrap_err().contains("only 4"));
    let mut d = eligible(6);
    d[5].key = d[0].key.clone();
    assert!(draw_committee(&seed, &op(1), 0, &d, &HashSet::new(), 5).unwrap_err().contains("twice"));
}

#[test]
fn backing_warns_on_inactive_committee_and_close_fallbacks() {
    let c: Vec<String> = (0..5).map(|i| format!("k{i}")).collect();
    let act = |n: usize| c[..n].iter().cloned().collect::<HashSet<_>>();
    assert_eq!(backing(&c, &act(3), 100, 10_000, Some(10_000), 4320), Backing::Backed);
    assert_eq!(
        backing(&c, &act(2), 100, 10_000, None, 4320),
        Backing::CommitteeUnbacked { active: 2, needed: 3 }
    );
    assert_eq!(backing(&c, &act(5), 100, 4_000, None, 4320), Backing::FallbackTooClose);
    assert_eq!(backing(&c, &act(5), 100, 10_000, Some(4_420), 4320), Backing::FallbackTooClose, "B counts too");
}

fn facts(winners: usize) -> StallFacts {
    StallFacts {
        winners: (0..winners).map(|i| format!("w{i}")).collect(),
        deposit: 1_000_001,
        bounty: 300_002,
        commission: 1_000,
        insurer_layer0: 500_000,
        troll_cap: 200_000,
        ..Default::default()
    }
}

#[test]
fn rows_resolve_in_order_with_exact_splits() {
    // nothing proven, deadline open: pending, nothing may be signed
    assert_eq!(resolve(&facts(3)).unwrap(), None);
    assert_eq!(resolve(&facts(0)).unwrap(), None);

    // never both an incident and a stall spend
    let mut f = facts(3);
    f.incident_authorized = true;
    f.active_stall_proven = true;
    assert!(resolve(&f).is_err());

    // no eligible winners: everything back, no commission, no insurer
    let mut f = facts(0);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::NoWinners);
    assert_eq!((p.to_wallet, p.commission, p.from_a.len(), p.from_insurer.len()), (1_300_003, 0, 0, 0));
    assert!(p.release_b);

    // active stall: bounty + forfeited deposit to the winners less one commission; capped insurer layer 0
    let mut f = facts(3);
    f.active_stall_proven = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::ActiveStall);
    assert_eq!(p.to_wallet, 0);
    assert_eq!(p.commission, 1_000);
    let paid: u64 = p.from_a.iter().map(|x| x.1).sum();
    assert_eq!(paid + p.commission, 1_300_003, "A reconciles to the satoshi");
    assert_eq!(p.from_a.iter().map(|x| x.1).collect::<Vec<_>>(), vec![433_001, 433_001, 433_001]);
    assert_eq!(p.from_insurer.iter().map(|x| x.1).sum::<u64>(), 200_000, "troll-tier cap");
    // proof also resolves before the deadline: one offending reissue suffices
    assert!(!f.deadline_passed);

    // no effective authorization: no insurer money even on an active stall
    f.insurer_layer0 = 0;
    assert!(resolve(&f).unwrap().unwrap().from_insurer.is_empty());

    // silence: bounty to winners less commission, deposit back in full
    let mut f = facts(4);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::Silence);
    assert_eq!(p.to_wallet, 1_000_001, "full deposit returned");
    assert_eq!(p.from_a.iter().map(|x| x.1).collect::<Vec<_>>(), vec![74_751, 74_751, 74_750, 74_750]);
    assert!(p.from_insurer.is_empty(), "silence never draws the insurer");

    // duplicate winner refused
    let mut f = facts(2);
    f.winners[1] = f.winners[0].clone();
    f.deadline_passed = true;
    assert!(resolve(&f).is_err());
}
