//! Pre-incident stall exit (§3.6, Appendix B.1): anchored draw request, committee draw and binding,
//! activity and backing, the three rows, economics, and the terminal log.
use bitaid_core::outputs::funding_leaf;
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::stall::*;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{OutPoint, Txid, XOnlyPublicKey};
use std::collections::HashSet;

fn op(n: u8) -> OutPoint {
    OutPoint { txid: Txid::from_byte_array([n; 32]), vout: 1 }
}
fn xk(i: u8) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i.max(1); 32]).unwrap()).x_only_public_key().0
}
fn hx(i: u8) -> String {
    hex::encode(xk(i).serialize())
}
fn status(i: u8, labor: u64, seen: Option<u32>) -> ArchivistStatus {
    ArchivistStatus {
        key: hx(i),
        registered: true,
        bonded: true,
        exited: false,
        suspended: false,
        labor,
        last_available: seen,
    }
}
fn statuses() -> Vec<ArchivistStatus> {
    (10..40u8).map(|i| status(i, 1 + (i as u64 % 7) * 10, Some(950))).collect()
}
fn pool() -> Vec<String> {
    (10..14u8).map(hx).collect()
}
fn request(identity: OutPoint, version: u32, el: &[Eligible]) -> DrawRequest {
    DrawRequest {
        chain: "regtest".into(),
        funding_identity: identity,
        version,
        output_index: 0,
        caller: hx(1),
        pool: pool(),
        eligibility_root: eligibility_root(el),
        seed_height: 1_000,
    }
}

#[test]
fn leaf_is_oracle_plus_exactly_three_of_five_and_ordinary_leaves_unchanged() {
    let secp = Secp256k1::new();
    let committee: Vec<_> = (20..25).map(xk).collect();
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
    assert_eq!((COMMITTEE_SIZE, THRESHOLD, CORRECTIONS), (5, 3, 2));
    assert_eq!(deadline_secs(20), 180);
}

#[test]
fn committee_keys_are_five_distinct_canonical_and_outside_the_pool() {
    let p: HashSet<String> = pool().into_iter().collect();
    let good: Vec<String> = (20..25).map(hx).collect();
    assert_eq!(committee_keys(&good, &p).unwrap().len(), 5);
    assert!(committee_keys(&good[..4], &p).unwrap_err().contains("5 required"));
    let mut rep = good.clone();
    rep[4] = rep[0].clone();
    assert!(committee_keys(&rep, &p).unwrap_err().contains("repeated"));
    let mut over = good.clone();
    over[2] = hx(10);
    assert!(committee_keys(&over, &p).unwrap_err().contains("overlaps"));
    let mut upper = good.clone();
    upper[1] = upper[1].to_uppercase();
    assert!(committee_keys(&upper, &p).unwrap_err().contains("canonical"));
    let mut junk = good.clone();
    junk[3] = "ff".repeat(32);
    assert!(committee_keys(&junk, &p).unwrap_err().contains("x-only"));
}

#[test]
fn activity_needs_current_standing_and_fresh_availability() {
    let s = status(20, 10, Some(856));
    assert!(is_active(&s, 1_000), "144 blocks ago, inclusive");
    assert!(!is_active(&s, 1_001), "expired activity");
    assert!(!is_active(&status(20, 10, None), 1_000), "unknown is never affirmative");
    assert!(!is_active(&status(20, 0, Some(999)), 1_000), "historical labor zero");
    for f in [
        |s: &mut ArchivistStatus| s.registered = false,
        |s: &mut ArchivistStatus| s.bonded = false,
        |s: &mut ArchivistStatus| s.exited = true,
        |s: &mut ArchivistStatus| s.suspended = true,
    ] {
        let mut x = status(20, 10, Some(999));
        f(&mut x);
        assert!(!is_active(&x, 1_000));
    }
    let el = eligible_at(&statuses(), 1_000, &pool().into_iter().collect());
    assert_eq!(el.len(), 26, "pool excluded");
    assert!(el.windows(2).all(|w| w[0].key < w[1].key), "sorted");
}

#[test]
fn draw_is_anchored_unique_order_free_weighted_and_binds_the_real_outpoint() {
    let secp = Secp256k1::new();
    let p: HashSet<String> = pool().into_iter().collect();
    let el = eligible_at(&statuses(), 1_000, &p);
    let identity = op(9);
    let req = request(identity, 0, &el);
    let seed = [7u8; 32];

    // one outstanding request per funding identity and version; no rerolling
    let mut log = DrawLog::default();
    assert!(log.anchor(&req, 1_000).unwrap_err().contains("after"), "seed must be in the future");
    log.anchor(&req, 990).unwrap();
    log.anchor(&req, 995).unwrap(); // idempotent
    for reroll in [
        DrawRequest { seed_height: 1_001, ..req.clone() },
        DrawRequest { output_index: 1, ..req.clone() },
        DrawRequest { caller: hx(2), ..req.clone() },
    ] {
        assert!(log.anchor(&reroll, 990).unwrap_err().contains("already anchored"));
    }

    let c = draw_committee(&req, &seed, &el).unwrap();
    assert_eq!(c.len(), 5);
    assert_eq!(c.iter().collect::<HashSet<_>>().len(), 5, "without replacement");
    assert!(c.iter().all(|k| !p.contains(k)), "disjoint");
    let mut rev = el.clone();
    rev.reverse();
    assert_eq!(draw_committee(&req, &seed, &rev).unwrap(), c, "order free");
    let mut other = el.clone();
    other.pop();
    assert!(draw_committee(&req, &seed, &other).unwrap_err().contains("eligibility root"), "substituted set");
    assert_ne!(draw_committee(&req, &[8u8; 32], &el).unwrap(), c, "the seed block matters");

    // build A from the draw, then bind the actual transaction: no placeholder txid anywhere
    let keys = committee_keys(&c, &p).unwrap();
    let a = funding_a(&secp, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000, &keys);
    let mut tx = bitaid_core::txbuild::payout(identity, &[(1_400_000, a.script_pubkey())]);
    tx.version = bitcoin::transaction::Version::TWO;
    let real = verify_a(&secp, &log, &req, &seed, &el, &c, &tx, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000).unwrap();
    assert_eq!(real, OutPoint { txid: tx.compute_txid(), vout: 0 });

    // substituted request, seed, committee or output are refused
    let unanchored = DrawRequest { seed_height: 1_005, ..req.clone() };
    assert!(verify_a(&secp, &log, &unanchored, &seed, &el, &c, &tx, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000).is_err());
    assert!(verify_a(&secp, &log, &req, &[8u8; 32], &el, &c, &tx, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000).is_err());
    let mut swapped = c.clone();
    swapped[0] = el.iter().find(|e| !c.contains(&e.key)).unwrap().key.clone();
    assert!(verify_a(&secp, &log, &req, &seed, &el, &swapped, &tx, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000).is_err());
    let mut wrong_out = tx.clone();
    wrong_out.output[0].script_pubkey = bitaid_core::outputs::funding(&secp, &xk(1), &xk(2), &xk(3), 900_000).script_pubkey();
    assert!(bind_output(&req, &wrong_out, &a.script_pubkey()).unwrap_err().contains("output script"));
    let elsewhere = bitaid_core::txbuild::payout(op(5), &[(1_400_000, a.script_pubkey())]);
    assert!(bind_output(&req, &elsewhere, &a.script_pubkey()).unwrap_err().contains("funding identity"));

    // re-lock from scratch: the preceding A is the identity, version 1, a fresh committee
    let el2 = eligible_at(&statuses(), 1_090, &p);
    let re = DrawRequest { funding_identity: real, version: 1, seed_height: 1_090, ..request(real, 1, &el2) };
    log.anchor(&re, 1_050).unwrap();
    let c2 = draw_committee(&re, &[9u8; 32], &el2).unwrap();
    assert_ne!(c2, c);
    let a2 = funding_a(&secp, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000, &committee_keys(&c2, &p).unwrap());
    let relock = bitaid_core::txbuild::payout(real, &[(1_400_000, a2.script_pubkey())]);
    verify_a(&secp, &log, &re, &[9u8; 32], &el2, &c2, &relock, &xk(1), &KeyPolicy::single(xk(2)), &xk(3), 900_000).unwrap();

    // weighting: a 99-labor archivist is drawn far more often than five 1-labor ones together
    let mut heavy = 0;
    let mut light: Vec<ArchivistStatus> = (50..55u8).map(|i| status(i, 1, Some(999))).collect();
    light.push(status(60, 99, Some(999)));
    let elw = eligible_at(&light, 1_000, &HashSet::new());
    for s in 0..400u32 {
        let mut sd = [0u8; 32];
        sd[..4].copy_from_slice(&s.to_le_bytes());
        let r = DrawRequest { pool: vec![], ..request(op(3), 0, &elw) };
        if draw_committee(&r, &sd, &elw).unwrap()[0] == hx(60) {
            heavy += 1;
        }
    }
    assert!((360..=400).contains(&heavy), "labor-weighted: {heavy}/400");

    // fewer than five drawable: no stall backing
    let few = eligible_at(&statuses()[..8], 1_000, &p);
    assert!(draw_committee(&request(op(4), 0, &few), &seed, &few).unwrap_err().contains("only 4"));
}

#[test]
fn backing_counts_active_committed_keys_and_fallbacks_separately() {
    let committee: Vec<String> = (20..25u8).map(hx).collect();
    let mut st: Vec<ArchivistStatus> = (20..25u8).map(|i| status(i, 10, Some(990))).collect();
    st[3].last_available = None;
    st[4].exited = true;
    assert_eq!(backing(&committee, &st, 1_000, 10_000, Some(10_000), 4_320), Backing::Backed, "3 of 5 active");
    st[2].last_available = Some(800); // expired
    assert_eq!(
        backing(&committee, &st, 1_000, 10_000, None, 4_320),
        Backing::CommitteeUnbacked { active: 2, needed: 3 },
        "three active falling to two"
    );
    assert_eq!(backing(&committee, &st, 1_000, 5_000, None, 4_320), Backing::FallbackTooClose);
    assert_eq!(backing(&committee, &st[..0], 1_000, 10_000, Some(5_300), 4_320), Backing::FallbackTooClose, "B counts too");
}

fn facts(winners: usize) -> StallFacts {
    StallFacts {
        winners: (0..winners).map(|i| format!("w{i}")).collect(),
        max_seats: 5,
        deposit: 1_000_001,
        bounty: 300_002,
        commission: 1_000,
        insurer_layer0: 500_000,
        troll_cap: 200_000,
        ..Default::default()
    }
}

#[test]
fn rows_resolve_in_order_with_exact_splits_and_guards() {
    assert_eq!(resolve(&facts(3)).unwrap(), None, "nothing proven, deadline open");

    // zero winners before expiry stays pending; proof with zero winners is contradictory
    assert_eq!(resolve(&facts(0)).unwrap(), None);
    let mut f = facts(0);
    f.active_stall_proven = true;
    f.intake_closed = true;
    assert!(resolve(&f).unwrap_err().contains("cannot be empty"), "no early release of A");

    // never both an incident and a stall spend
    let mut f = facts(3);
    f.incident_authorized = true;
    f.active_stall_proven = true;
    assert!(resolve(&f).is_err());

    // an accepted roster waiting on the pool is neither silence nor a stall
    let mut f = facts(3);
    f.accepted_roster = true;
    f.deadline_passed = true;
    assert_eq!(resolve(&f).unwrap(), None);

    // proof before intake closes waits
    let mut f = facts(3);
    f.active_stall_proven = true;
    assert_eq!(resolve(&f).unwrap(), None);
    // proof with the transcript fixed settles early, before the deadline
    f.intake_closed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::ActiveStall);
    assert_eq!((p.to_wallet, p.commission), (0, 1_000));
    assert_eq!(p.from_a.iter().map(|x| x.1).collect::<Vec<_>>(), vec![433_001, 433_001, 433_001]);
    assert_eq!(p.from_a.iter().map(|x| x.1).sum::<u64>() + p.commission, 1_300_003, "reconciles");
    assert_eq!(p.from_insurer.iter().map(|x| x.1).sum::<u64>(), 200_000, "troll-tier cap, no fee");

    // no winners after expiry: everything back, no fee
    let mut f = facts(0);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::NoWinners);
    assert_eq!((p.to_wallet, p.commission), (1_300_003, 0));

    // silence: bounty less one fee to winners, full deposit back; five winners out of eight applicants
    let mut f = facts(5);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::Silence);
    assert_eq!(p.to_wallet, 1_000_001);
    assert_eq!(p.from_a.len(), 5);
    assert_eq!(p.from_a.iter().map(|x| x.1).sum::<u64>(), 299_002);
    assert!(p.from_insurer.is_empty());
    let mut eight = facts(8);
    eight.deadline_passed = true;
    assert!(resolve(&eight).unwrap_err().contains("8 winners for 5 seats"), "excess applicants are not winners");

    // fee above bounty refused (and refused up front by check_economics)
    let mut f = facts(2);
    f.deadline_passed = true;
    f.commission = 300_003;
    assert!(resolve(&f).is_err());
    assert!(check_economics(300_002, 300_003, 5, 330).unwrap_err().contains("exceeds"));
    assert!(check_economics(300_002, 299_000, 5, 330).unwrap_err().contains("below dust"));
    check_economics(300_002, 2_000, 5, 330).unwrap();
    check_economics(300_002, 0, 5, 330).unwrap();

    // dev default: zero commission, and zero amounts are omitted
    let mut f = facts(2);
    f.deadline_passed = true;
    f.commission = 0;
    f.bounty = 1;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.from_a, vec![("w0".to_string(), 1)], "zero share omitted");

    // duplicate winner refused
    let mut f = facts(2);
    f.winners[1] = f.winners[0].clone();
    f.deadline_passed = true;
    assert!(resolve(&f).is_err());
}

#[test]
fn terminal_log_is_durable_idempotent_and_refuses_a_conflicting_path() {
    let dir = std::env::temp_dir().join(format!("bitaid-terminal-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("terminal.json");
    let _ = std::fs::remove_file(&path);
    let a = op(9);
    let mut f = facts(3);
    f.deadline_passed = true;
    let plan = hex::encode(resolve(&f).unwrap().unwrap().digest());
    {
        let mut log = TerminalLog::open(&path).unwrap();
        log.authorize(&a, 0, Terminal::Stall { plan: plan.clone() }).unwrap();
        log.authorize(&a, 0, Terminal::Stall { plan: plan.clone() }).unwrap();
    }
    // restart: the record survives; the same decision is idempotent; a conflicting path is refused
    let mut log = TerminalLog::open(&path).unwrap();
    assert_eq!(log.get(&a, 0), Some(&Terminal::Stall { plan: plan.clone() }));
    log.authorize(&a, 0, Terminal::Stall { plan: plan.clone() }).unwrap();
    assert!(log.authorize(&a, 0, Terminal::Incident { txid: "ab".repeat(32) }).unwrap_err().contains("already"));
    assert!(log.authorize(&a, 0, Terminal::Stall { plan: "00".repeat(32) }).is_err(), "another plan");
    log.authorize(&a, 1, Terminal::Incident { txid: "ab".repeat(32) }).unwrap(); // re-locked version is separate
    let _ = std::fs::remove_dir_all(&dir);
}
