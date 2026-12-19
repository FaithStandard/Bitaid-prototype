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
    OutPoint {
        txid: Txid::from_byte_array([n; 32]),
        vout: 1,
    }
}
fn xk(i: u8) -> XOnlyPublicKey {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[i.max(1); 32]).unwrap())
        .x_only_public_key()
        .0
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
    (10..40u8)
        .map(|i| status(i, 1 + (i as u64 % 7) * 10, Some(20_950)))
        .collect()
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
        snapshot_height: 20_999,
        cohort_height: 20_999 - SENIOR_LAG,
        eligibility_root: eligibility_root(el),
        seed_height: 21_000,
    }
}
fn header(h: u32) -> Option<[u8; 32]> {
    (h <= 22_000).then(|| {
        let mut b = [0u8; 32];
        b[..4].copy_from_slice(&h.to_le_bytes());
        b[31] = 0xaa;
        b
    })
}

#[test]
fn leaf_is_oracle_plus_exactly_three_of_five_and_ordinary_leaves_unchanged() {
    let secp = Secp256k1::new();
    let committee: Vec<_> = (20..25).map(xk).collect();
    let a = funding_a(
        &secp,
        &xk(1),
        &KeyPolicy::single(xk(2)),
        &xk(3),
        &xk(4),
        900_000,
        &committee,
    );
    let plain = bitaid_core::outputs::funding(&secp, &xk(1), &xk(2), &xk(3), 900_000);
    assert_eq!(funding_leaf::STALL, STALL_LEAF);
    for i in 0..3 {
        assert_eq!(
            a.scripts[i], plain.scripts[i],
            "ordinary leaf {i} unchanged"
        );
    }
    let s = a.scripts[STALL_LEAF].to_asm_string();
    assert_eq!(s.matches("OP_CHECKSIGADD").count(), 4, "{s}");
    assert!(s.contains("OP_PUSHNUM_3 OP_NUMEQUALVERIFY"), "3 of 5: {s}");
    assert!(
        s.ends_with(&format!("{} OP_CHECKSIG", xk(3))),
        "oracle last: {s}"
    );
    assert_eq!((COMMITTEE_SIZE, THRESHOLD, CORRECTIONS), (5, 3, 2));
    assert_eq!(deadline_secs(20), 180);
}

#[test]
fn committee_keys_are_five_distinct_canonical_and_outside_the_pool() {
    let p: HashSet<String> = pool().into_iter().collect();
    let good: Vec<String> = (20..25).map(hx).collect();
    assert_eq!(committee_keys(&good, &p).unwrap().len(), 5);
    assert!(committee_keys(&good[..4], &p)
        .unwrap_err()
        .contains("5 required"));
    let mut rep = good.clone();
    rep[4] = rep[0].clone();
    assert!(committee_keys(&rep, &p).unwrap_err().contains("repeated"));
    let mut over = good.clone();
    over[2] = hx(10);
    assert!(committee_keys(&over, &p).unwrap_err().contains("overlaps"));
    let mut upper = good.clone();
    upper[1] = upper[1].to_uppercase();
    assert!(committee_keys(&upper, &p)
        .unwrap_err()
        .contains("canonical"));
    let mut junk = good.clone();
    junk[3] = "ff".repeat(32);
    assert!(committee_keys(&junk, &p).unwrap_err().contains("x-only"));
}

#[test]
fn activity_needs_current_standing_and_fresh_availability() {
    let s = status(20, 10, Some(856));
    assert!(is_active(&s, 1_000), "144 blocks ago, inclusive");
    assert!(!is_active(&s, 1_001), "expired activity");
    assert!(
        !is_active(&status(20, 10, None), 1_000),
        "unknown is never affirmative"
    );
    assert!(
        !is_active(&status(20, 0, Some(999)), 1_000),
        "historical labor zero"
    );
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
    let el = eligible_at(&statuses(), 21_000, &pool().into_iter().collect());
    assert_eq!(el.len(), 26, "pool excluded");
    assert!(el.windows(2).all(|w| w[0].key < w[1].key), "sorted");
}

#[test]
fn draw_is_anchored_unique_order_free_weighted_and_binds_the_real_outpoint() {
    let secp = Secp256k1::new();
    let p: HashSet<String> = pool().into_iter().collect();
    let reg = pool();
    let scoped = KeyPolicy::single(xk(2));
    let canon = Canonical {
        header: &header,
        registry_pool: &reg,
        a_value: 1_400_000,
    };
    let el = eligible_at(&statuses(), 20_999, &p);
    let identity = op(9);
    let req = request(identity, 0, &el);
    let seed = header(21_000).unwrap();

    // anchored at the snapshot height H, seeded by H+1; one request per funding identity, ever
    let mut log = DrawLog::default();
    assert!(log
        .anchor(&req, 20_998)
        .unwrap_err()
        .contains("anchor height"));
    assert!(log
        .anchor(
            &DrawRequest {
                seed_height: 21_002,
                ..req.clone()
            },
            20_999
        )
        .unwrap_err()
        .contains("after the anchor"));
    log.anchor(&req, 20_999).unwrap();
    log.anchor(&req, 20_999).unwrap(); // idempotent
    for reroll in [
        DrawRequest {
            output_index: 1,
            ..req.clone()
        },
        DrawRequest {
            caller: hx(2),
            ..req.clone()
        },
        DrawRequest {
            version: 1,
            ..req.clone()
        },
        DrawRequest {
            snapshot_height: 21_000,
            cohort_height: 21_000 - SENIOR_LAG,
            seed_height: 21_001,
            ..req.clone()
        },
    ] {
        let at = reroll.snapshot_height;
        assert!(
            log.anchor(&reroll, at)
                .unwrap_err()
                .contains("already anchored"),
            "{reroll:?}"
        );
    }
    // a version that does not follow the funding history is refused
    let mut fresh = DrawLog::default();
    assert!(fresh
        .anchor(
            &DrawRequest {
                version: 3,
                ..request(op(7), 3, &el)
            },
            20_999
        )
        .unwrap_err()
        .contains("preceding A"));

    let c = draw_committee(&req, &seed, &el).unwrap();
    assert_eq!(c.len(), 5);
    assert_eq!(
        c.iter().collect::<HashSet<_>>().len(),
        5,
        "without replacement"
    );
    assert!(c.iter().all(|k| !p.contains(k)), "disjoint");
    let mut rev = el.clone();
    rev.reverse();
    assert_eq!(draw_committee(&req, &seed, &rev).unwrap(), c, "order free");

    // eligibility changing between request and draw: the frozen snapshot still draws; the updated set
    // does not match the root; liveness is rechecked at alert time instead
    let mut later = statuses();
    later[20].suspended = true;
    later.push(status(45, 70, Some(21_000)));
    let el_later = eligible_at(&later, 21_000, &p);
    assert_ne!(eligibility_root(&el_later), req.eligibility_root);
    assert!(draw_committee(&req, &seed, &el_later)
        .unwrap_err()
        .contains("eligibility root"));
    assert_eq!(
        draw_committee(&req, &seed, &el).unwrap(),
        c,
        "the snapshot at H stands"
    );

    // build A from the draw, then bind the actual transaction: no placeholder txid anywhere
    let keys = committee_keys(&c, &p).unwrap();
    let a = funding_a(&secp, &xk(1), &scoped, &xk(3), &xk(4), 900_000, &keys);
    let tx = bitaid_core::txbuild::payout(identity, &[(1_400_000, a.script_pubkey())]);

    // canonical sources: a wrong header, another pool or another amount are refused
    let bad_header = |h: u32| {
        header(h).map(|mut b| {
            b[0] ^= 1;
            b
        })
    };
    let fake = Canonical {
        header: &bad_header,
        ..canon
    };
    assert!(
        verify_a(
            &secp,
            &mut log,
            &req,
            &fake,
            &el,
            &c,
            &tx,
            &xk(1),
            &scoped,
            &xk(3),
            &xk(4),
            900_000
        )
        .is_err(),
        "seed not canonical"
    );
    let other_pool: Vec<String> = (14..18u8).map(hx).collect();
    assert!(verify_a(
        &secp,
        &mut log,
        &req,
        &Canonical {
            registry_pool: &other_pool,
            ..canon
        },
        &el,
        &c,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000
    )
    .unwrap_err()
    .contains("registry"));
    assert!(verify_a(
        &secp,
        &mut log,
        &req,
        &Canonical {
            a_value: 1_500_000,
            ..canon
        },
        &el,
        &c,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000
    )
    .unwrap_err()
    .contains("template requires"));
    let no_seed = |_h: u32| None;
    assert!(verify_a(
        &secp,
        &mut log,
        &req,
        &Canonical {
            header: &no_seed,
            ..canon
        },
        &el,
        &c,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000
    )
    .unwrap_err()
    .contains("not yet"));

    let real = verify_a(
        &secp,
        &mut log,
        &req,
        &canon,
        &el,
        &c,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000,
    )
    .unwrap();
    assert_eq!(
        real,
        OutPoint {
            txid: tx.compute_txid(),
            vout: 0
        }
    );

    // substituted request, committee or output are refused
    let unanchored = DrawRequest {
        output_index: 1,
        ..req.clone()
    };
    assert!(verify_a(
        &secp,
        &mut log,
        &unanchored,
        &canon,
        &el,
        &c,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000
    )
    .is_err());
    let mut swapped = c.clone();
    swapped[0] = el.iter().find(|e| !c.contains(&e.key)).unwrap().key.clone();
    assert!(verify_a(
        &secp,
        &mut log,
        &req,
        &canon,
        &el,
        &swapped,
        &tx,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000
    )
    .is_err());
    let mut wrong_out = tx.clone();
    wrong_out.output[0].script_pubkey =
        bitaid_core::outputs::funding(&secp, &xk(1), &xk(2), &xk(3), 900_000).script_pubkey();
    assert!(bind_output(&req, &wrong_out, &a.script_pubkey(), 1_400_000)
        .unwrap_err()
        .contains("output script"));
    let elsewhere = bitaid_core::txbuild::payout(op(5), &[(1_400_000, a.script_pubkey())]);
    assert!(bind_output(&req, &elsewhere, &a.script_pubkey(), 1_400_000)
        .unwrap_err()
        .contains("funding identity"));

    // re-lock from scratch: the bound A is the identity and the version is derived from history
    let el2 = eligible_at(&statuses(), 21_050, &p);
    let re = DrawRequest {
        snapshot_height: 21_050,
        cohort_height: 21_050 - SENIOR_LAG,
        seed_height: 21_051,
        ..request(real, 1, &el2)
    };
    assert!(log
        .anchor(
            &DrawRequest {
                version: 2,
                ..re.clone()
            },
            21_050
        )
        .unwrap_err()
        .contains("must be version 1"));
    assert!(log
        .anchor(
            &DrawRequest {
                version: 0,
                ..re.clone()
            },
            21_050
        )
        .unwrap_err()
        .contains("next version"));
    log.anchor(&re, 21_050).unwrap();
    let c2 = draw_committee(&re, &header(21_051).unwrap(), &el2).unwrap();
    assert_ne!(c2, c);
    let a2 = funding_a(
        &secp,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000,
        &committee_keys(&c2, &p).unwrap(),
    );
    let relock = bitaid_core::txbuild::payout(real, &[(1_400_000, a2.script_pubkey())]);
    verify_a(
        &secp,
        &mut log,
        &re,
        &canon,
        &el2,
        &c2,
        &relock,
        &xk(1),
        &scoped,
        &xk(3),
        &xk(4),
        900_000,
    )
    .unwrap();

    // weighting: a 99-labor archivist is drawn far more often than five 1-labor ones together
    let mut heavy = 0;
    let mut light: Vec<ArchivistStatus> = (50..55u8).map(|i| status(i, 1, Some(999))).collect();
    light.push(status(60, 99, Some(999)));
    let elw = eligible_at(&light, 999, &HashSet::new());
    for s in 0..400u32 {
        let mut sd = [0u8; 32];
        sd[..4].copy_from_slice(&s.to_le_bytes());
        let r = DrawRequest {
            pool: vec![],
            ..request(op(3), 0, &elw)
        };
        if draw_committee(&r, &sd, &elw).unwrap()[0] == hx(60) {
            heavy += 1;
        }
    }
    assert!((360..=400).contains(&heavy), "labor-weighted: {heavy}/400");

    // fewer than five drawable: no stall backing
    let few = eligible_at(&statuses()[..8], 20_999, &p);
    assert!(draw_committee(&request(op(4), 0, &few), &seed, &few)
        .unwrap_err()
        .contains("only 4"));
}

#[test]
fn backing_counts_active_committed_keys_and_fallbacks_separately() {
    let committee: Vec<String> = (20..25u8).map(hx).collect();
    let mut st: Vec<ArchivistStatus> = (20..25u8).map(|i| status(i, 10, Some(990))).collect();
    st[3].last_available = None;
    st[4].exited = true;
    assert_eq!(
        backing(&committee, &st, 1_000, 10_000, 4_320),
        Backing::Backed,
        "3 of 5 active"
    );
    st[2].last_available = Some(800); // expired
    assert_eq!(
        backing(&committee, &st, 1_000, 10_000, 4_320),
        Backing::CommitteeUnbacked {
            active: 2,
            needed: 3
        },
        "three active falling to two"
    );
    assert_eq!(
        backing(&committee, &st, 1_000, 5_000, 4_320),
        Backing::FallbackTooClose
    );
}

fn facts(winners: usize) -> StallFacts {
    StallFacts {
        winners: (0..winners).map(|i| format!("w{i}")).collect(),
        max_seats: 5,
        funding_value: 1_300_003,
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
    assert_eq!(
        resolve(&facts(3)).unwrap(),
        None,
        "nothing proven, deadline open"
    );

    // zero winners before expiry stays pending; proof with zero winners is contradictory
    assert_eq!(resolve(&facts(0)).unwrap(), None);
    let mut f = facts(0);
    f.active_stall_proven = true;
    f.intake_closed = true;
    assert!(
        resolve(&f).unwrap_err().contains("cannot be empty"),
        "no early release of A"
    );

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
    assert_eq!(
        p.from_a.iter().map(|x| x.1).collect::<Vec<_>>(),
        vec![433_001, 433_001, 433_001]
    );
    assert_eq!(
        p.from_a.iter().map(|x| x.1).sum::<u64>() + p.commission,
        1_300_003,
        "reconciles"
    );
    assert_eq!(
        p.from_insurer.iter().map(|x| x.1).sum::<u64>(),
        200_000,
        "troll-tier cap, no fee"
    );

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
    assert!(
        resolve(&eight)
            .unwrap_err()
            .contains("8 winners for 5 seats"),
        "excess applicants are not winners"
    );

    // fee above bounty refused (and refused up front by check_economics)
    let mut f = facts(2);
    f.deadline_passed = true;
    f.commission = 300_003;
    assert!(resolve(&f).is_err());
    assert!(check_economics(300_002, 300_003, 5, 330, 330)
        .unwrap_err()
        .contains("exceeds"));
    assert!(check_economics(300_002, 299_000, 5, 330, 330)
        .unwrap_err()
        .contains("below dust"));
    assert!(
        check_economics(300_002, 1, 5, 330, 330)
            .unwrap_err()
            .contains("dust threshold"),
        "1 sat fee"
    );
    check_economics(300_002, 2_000, 5, 330, 330).unwrap(); // a relayable quote
    check_economics(300_002, 0, 5, 330, 330).unwrap(); // zero: no fee output

    // dev default: zero commission, and zero amounts are omitted
    let mut f = facts(2);
    f.deadline_passed = true;
    f.commission = 0;
    f.bounty = 1;
    f.funding_value = f.deposit + 1;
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
    let incident = Terminal::Incident {
        txid: "ab".repeat(32),
    };
    {
        let log = TerminalLog::open(&path).unwrap();
        log.authorize(
            &a,
            0,
            Terminal::Stall {
                plan: plan.clone(),
                unsigned_txid: "cd".repeat(32),
            },
        )
        .unwrap();
        log.authorize(
            &a,
            0,
            Terminal::Stall {
                plan: plan.clone(),
                unsigned_txid: "cd".repeat(32),
            },
        )
        .unwrap();
    }
    // restart: the record survives; the same decision is idempotent; a conflicting path is refused
    let log = TerminalLog::open(&path).unwrap();
    assert_eq!(
        log.get(&a, 0).unwrap(),
        Some(Terminal::Stall {
            plan: plan.clone(),
            unsigned_txid: "cd".repeat(32)
        })
    );
    log.authorize(
        &a,
        0,
        Terminal::Stall {
            plan: plan.clone(),
            unsigned_txid: "cd".repeat(32),
        },
    )
    .unwrap();
    assert!(log
        .authorize(&a, 0, incident.clone())
        .unwrap_err()
        .contains("already"));
    assert!(
        log.authorize(
            &a,
            0,
            Terminal::Stall {
                plan: "00".repeat(32),
                unsigned_txid: "cd".repeat(32)
            }
        )
        .is_err(),
        "another plan"
    );

    // two handles opened before either writes: the incident through one refuses the stall through the other
    let b = op(10);
    let h1 = TerminalLog::open(&path).unwrap();
    let h2 = TerminalLog::open(&path).unwrap();
    h1.authorize(&b, 0, incident.clone()).unwrap();
    assert!(h2
        .authorize(
            &b,
            0,
            Terminal::Stall {
                plan: plan.clone(),
                unsigned_txid: "cd".repeat(32)
            }
        )
        .unwrap_err()
        .contains("already"));
    assert_eq!(h2.get(&b, 0).unwrap(), Some(incident.clone()));
    // and concurrent writers on different versions both land
    let c = op(11);
    std::thread::scope(|s| {
        for v in 0..8u32 {
            let path = path.clone();
            let incident = incident.clone();
            s.spawn(move || {
                TerminalLog::open(&path)
                    .unwrap()
                    .authorize(&c, v, incident)
                    .unwrap()
            });
        }
    });
    for v in 0..8 {
        assert_eq!(
            log.get(&c, v).unwrap(),
            Some(incident.clone()),
            "version {v} kept"
        );
    }
    log.authorize(&a, 1, incident.clone()).unwrap(); // a re-locked version is separate

    // forced termination while holding the lock: another process takes the OS lock on the sidecar
    // and is killed with SIGKILL; the OS releases it, the log reopens and still refuses a conflict
    let lp = log.lock_path();
    assert!(lp.exists(), "stable sidecar, never deleted");
    // the shell opens the sidecar on fd 9, takes the lock, then execs sleep: the killed pid holds it
    let mut holder = std::process::Command::new("sh")
        .arg("-c")
        .arg("exec 9<>\"$1\"; flock -x 9; exec sleep 60")
        .arg("sh")
        .arg(&lp)
        .spawn()
        .expect("sh and flock(1) available");
    // wait until the holder actually has the lock
    let probe = std::fs::OpenOptions::new()
        .read(true)
        .write(true)
        .open(&lp)
        .unwrap();
    let mut held = false;
    for _ in 0..200 {
        match probe.try_lock() {
            Err(std::fs::TryLockError::WouldBlock) => {
                held = true;
                break;
            }
            Ok(()) => {
                probe.unlock().unwrap();
                std::thread::sleep(std::time::Duration::from_millis(10));
            }
            Err(e) => panic!("{e:?}"),
        }
    }
    assert!(held, "holder took the lock");
    let busy = TerminalLog::open(&path)
        .unwrap()
        .authorize(&op(12), 0, incident.clone());
    assert!(
        busy.unwrap_err().contains("locked by another writer"),
        "a live lock is never broken"
    );
    holder.kill().unwrap(); // SIGKILL: no cleanup runs in the holder
    holder.wait().unwrap();
    let after = TerminalLog::open(&path).unwrap();
    let e = after
        .authorize(
            &b,
            0,
            Terminal::Stall {
                plan: plan.clone(),
                unsigned_txid: "cd".repeat(32),
            },
        )
        .unwrap_err();
    assert!(e.contains("already"), "{e}");
    after.authorize(&op(12), 0, incident).unwrap();
    assert!(lp.exists());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn thresholds_are_ratios_of_the_effective_pool() {
    // (N, preferred ⌈3N/4⌉, ordinary ⌊N/2⌋+1)
    for (n, pref, ord) in [
        (4, 3, 3),
        (5, 4, 3),
        (7, 6, 4),
        (21, 16, 11),
        (100, 75, 51),
        (1_000, 750, 501),
        (1_001, 751, 501),
    ] {
        assert_eq!(preferred_threshold(n), pref, "N = {n}");
        assert_eq!(ordinary_threshold(n), ord, "N = {n}");
        assert!(preferred_threshold(n) >= ordinary_threshold(n));
        assert!(preferred_threshold(n) * 4 >= 3 * n, "never below 75%");
    }
    // at small N the integer is above 75% (5 -> 80%); it approaches 75% as N grows
    assert!(preferred_threshold(5) as f64 / 5.0 > 0.79);
    assert!((preferred_threshold(1_001) as f64 / 1_001.0 - 0.75).abs() < 0.001);
}

#[test]
fn a_has_two_doors_and_the_door_used_is_public() {
    let secp = Secp256k1::new();
    let committee: Vec<_> = (20..25).map(xk).collect();
    let a = funding_a(
        &secp,
        &xk(1),
        &KeyPolicy::single(xk(2)),
        &xk(3),
        &xk(4),
        900_000,
        &committee,
    );
    assert_eq!(a.scripts.len(), 5);
    assert_eq!(
        a.scripts[PREFERRED_LEAF].to_asm_string(),
        format!("OP_PUSHBYTES_32 {} OP_CHECKSIG", xk(4))
    );
    assert!(
        a.scripts[STALL_LEAF]
            .to_asm_string()
            .ends_with(&format!("{} OP_CHECKSIG", xk(3))),
        "fallback uses the ordinary key"
    );
    let wit = |leaf: usize| {
        bitcoin::Witness::from_slice(&[
            vec![1u8; 64],
            a.scripts[leaf].to_bytes(),
            a.control(leaf).serialize(),
        ])
    };
    assert_eq!(door_of(&a, &wit(PREFERRED_LEAF)), Some(Door::Preferred));
    assert_eq!(door_of(&a, &wit(STALL_LEAF)), Some(Door::Fallback));
    assert_eq!(
        door_of(&a, &wit(funding_leaf::WITHDRAW)),
        None,
        "ordinary routes are not counted"
    );
    assert_eq!(door_of(&a, &bitcoin::Witness::new()), None);
    // an annex (last item starting 0x50) moves the revealed script one place earlier
    let annexed = |leaf: usize| {
        bitcoin::Witness::from_slice(&[
            vec![1u8; 64],
            a.scripts[leaf].to_bytes(),
            a.control(leaf).serialize(),
            vec![0x50, 7, 7],
        ])
    };
    assert_eq!(door_of(&a, &annexed(PREFERRED_LEAF)), Some(Door::Preferred));
    assert_eq!(door_of(&a, &annexed(STALL_LEAF)), Some(Door::Fallback));
    assert_eq!(
        door_of(&a, &bitcoin::Witness::from_slice(&[vec![1u8; 64]])),
        None,
        "key path"
    );
    // a legacy A (four leaves, no preferred door) and the plain three-leaf funding output are never classified
    let legacy = bitaid_core::outputs::funding(&secp, &xk(1), &xk(2), &xk(3), 900_000);
    assert_eq!(door_of(&legacy, &wit(STALL_LEAF)), None);
    let other = funding_a(
        &secp,
        &xk(1),
        &KeyPolicy::single(xk(2)),
        &xk(3),
        &xk(5),
        900_000,
        &committee,
    );
    assert_eq!(
        door_of(
            &a,
            &bitcoin::Witness::from_slice(&[
                vec![1u8; 64],
                other.scripts[PREFERRED_LEAF].to_bytes(),
                other.control(PREFERRED_LEAF).serialize()
            ])
        ),
        None,
        "another key generation is not this A's door"
    );
}

#[test]
#[should_panic(expected = "separate group key")]
fn the_preferred_key_cannot_be_the_ordinary_key() {
    let secp = Secp256k1::new();
    let committee: Vec<_> = (20..25).map(xk).collect();
    funding_a(
        &secp,
        &xk(1),
        &KeyPolicy::single(xk(2)),
        &xk(3),
        &xk(3),
        900_000,
        &committee,
    );
}

#[test]
fn senior_cohort_is_frozen_and_a_surge_cannot_lower_the_bar() {
    let h = 30_000u32;
    let ch = h - SENIOR_LAG;
    let p: HashSet<String> = pool().into_iter().collect();
    // the cohort 90 days ago: labors 10, 20, ..., 90 (keys 20..29)
    let cohort: Vec<ArchivistStatus> = (20..29u8)
        .map(|i| status(i, (i as u64 - 19) * 10, Some(ch - 10)))
        .collect();
    // now: the same nine, live, plus a surge of 40 fresh identities with modest labor
    let mut now: Vec<ArchivistStatus> = (20..29u8)
        .map(|i| status(i, (i as u64 - 19) * 10 + 5, Some(h - 1)))
        .collect();
    let fresh: Vec<ArchivistStatus> = (100..140u8).map(|i| status(i, 95, Some(h - 1))).collect();
    now.extend(fresh.clone());
    let el = senior_eligible(&cohort, ch, &now, h, &p);
    // bar = labor at the one-third point of the cohort (sorted 10..90 -> index 3 -> 40): seniors 40..90
    assert_eq!(el.len(), 6, "top two-thirds of the cohort");
    assert!(
        el.iter().all(|e| fresh.iter().all(|f| f.key != e.key)),
        "no fresh identity, whatever its current labor"
    );
    // the surge does not move the bar: same result with or without it
    let without: Vec<ArchivistStatus> = now[..9].to_vec();
    assert_eq!(senior_eligible(&cohort, ch, &without, h, &p), el);
    // a senior must also be live now
    let mut offline = now.clone();
    offline[8].last_available = Some(h - 200);
    assert_eq!(senior_eligible(&cohort, ch, &offline, h, &p).len(), 5);
    // a cohort member who joined after the cohort height does not count
    let mut late = cohort.clone();
    late[8].last_available = Some(ch + 1);
    assert!(senior_eligible(&late, ch, &now, h, &p)
        .iter()
        .all(|e| e.key != hx(28)));
    // the pool is excluded
    let mut with_pool = cohort.clone();
    with_pool.push(status(10, 1_000, Some(ch - 1)));
    let mut now_pool = now.clone();
    now_pool.push(status(10, 1_000, Some(h - 1)));
    assert!(senior_eligible(&with_pool, ch, &now_pool, h, &p)
        .iter()
        .all(|e| !p.contains(&e.key)));
    // no history: empty, never a silent downgrade
    assert!(senior_eligible(&[], ch, &now, h, &p).is_empty());

    // the request must freeze its cohort SENIOR_LAG blocks before the anchor
    let req = DrawRequest {
        snapshot_height: h,
        cohort_height: ch,
        seed_height: h + 1,
        ..request(op(30), 0, &el)
    };
    let mut log = DrawLog::default();
    assert!(log
        .anchor(
            &DrawRequest {
                cohort_height: ch + 1,
                ..req.clone()
            },
            h
        )
        .unwrap_err()
        .contains("senior cohort"));
    log.anchor(&req, h).unwrap();
    let mut too_early = DrawLog::default();
    let early = DrawRequest {
        snapshot_height: 100,
        cohort_height: 0,
        seed_height: 101,
        ..req.clone()
    };
    assert!(
        too_early
            .anchor(&early, 100)
            .unwrap_err()
            .contains("senior cohort"),
        "no cohort exists yet"
    );
}

#[test]
fn a_failed_preferred_round_may_retry_only_the_identical_transaction() {
    let dir = std::env::temp_dir().join(format!("bitaid-retry-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let log = TerminalLog::open(dir.join("terminal.json")).unwrap();
    let a = op(40);
    let same = Terminal::Stall {
        plan: "aa".repeat(32),
        unsigned_txid: "11".repeat(32),
    };
    log.authorize(&a, 0, same.clone()).unwrap(); // recorded before the preferred round
                                                 // the preferred round fails; the fallback round for the identical unsigned tx is the same decision
    log.authorize(&a, 0, same.clone()).unwrap();
    // a different allocation, or an incident, is never a retry
    assert!(log
        .authorize(
            &a,
            0,
            Terminal::Stall {
                plan: "aa".repeat(32),
                unsigned_txid: "22".repeat(32)
            }
        )
        .is_err());
    assert!(log
        .authorize(
            &a,
            0,
            Terminal::Incident {
                txid: "33".repeat(32)
            }
        )
        .is_err());
    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn pool_health_counts_each_outpoint_once_and_reports_no_data_honestly() {
    let s = |n: u8, epoch: u32, purpose: &'static str, door: Door| DoorSpend {
        outpoint: op(n),
        key_generation: 1,
        epoch,
        purpose,
        door,
    };
    let spends = vec![
        s(1, 10, "stall", Door::Preferred),
        s(2, 10, "stall", Door::Preferred),
        s(3, 10, "stall", Door::Fallback),
        s(3, 10, "stall", Door::Preferred), // the same outpoint again: counted once
        s(4, 10, "entry-holding", Door::Fallback),
        s(5, 11, "stall", Door::Fallback),
    ];
    let h = pool_health(&spends);
    let st10 = h
        .iter()
        .find(|x| x.epoch == 10 && x.purpose == "stall")
        .unwrap();
    assert_eq!((st10.preferred, st10.fallback), (2, 1));
    assert!((st10.share.unwrap() - 1.0 / 3.0).abs() < 1e-9);
    assert_eq!(
        h.iter()
            .find(|x| x.purpose == "entry-holding")
            .unwrap()
            .share,
        Some(1.0)
    );
    assert!(
        pool_health(&[]).is_empty(),
        "no observations: no rows, never a healthy zero"
    );
    let r = rolling_fallback_share(&h, 1, 11, 2).unwrap();
    assert!(
        (r - 3.0 / 5.0).abs() < 1e-9,
        "two epochs, all purposes: 3 fallback of 5"
    );
    assert_eq!(
        rolling_fallback_share(&h, 1, 30, 2),
        None,
        "an outage with no spends is no data"
    );
    assert_eq!(
        rolling_fallback_share(&h, 2, 11, 5),
        None,
        "another key generation"
    );
}

#[test]
fn single_funding_output_returns_the_callers_reward_in_every_row() {
    // Astra's worked amounts: deposit 100,000, bounty 50,000, own reward 80,000, commission 2,000
    let base = |winners: usize| StallFacts {
        winners: (0..winners).map(|i| format!("w{i}")).collect(),
        max_seats: 5,
        funding_value: 230_000,
        deposit: 100_000,
        bounty: 50_000,
        reward: 80_000,
        commission: 2_000,
        ..Default::default()
    };
    // no winners: everything back, no fee
    let mut f = base(0);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(
        (p.row.clone(), p.to_wallet, p.commission, p.from_a.len()),
        (StallRow::NoWinners, 230_000, 0, 0)
    );
    assert_eq!(p.from_funding(), 230_000);
    // active stall: reward back, winners 148,000, fee 2,000
    let mut f = base(2);
    f.active_stall_proven = true;
    f.intake_closed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::ActiveStall);
    assert_eq!((p.to_wallet, p.commission), (80_000, 2_000));
    assert_eq!(p.from_a.iter().map(|x| x.1).sum::<u64>(), 148_000);
    assert_eq!(p.from_funding(), 230_000);
    // silence: deposit and reward back (180,000), winners 48,000, fee 2,000
    let mut f = base(3);
    f.deadline_passed = true;
    let p = resolve(&f).unwrap().unwrap();
    assert_eq!(p.row, StallRow::Silence);
    assert_eq!((p.to_wallet, p.commission), (180_000, 2_000));
    assert_eq!(p.from_a.iter().map(|x| x.1).sum::<u64>(), 48_000);
    assert_eq!(p.from_funding(), 230_000);
    // reward zero: the same rows without it
    let mut z = base(2);
    z.reward = 0;
    z.funding_value = 150_000;
    z.deadline_passed = true;
    let p = resolve(&z).unwrap().unwrap();
    assert_eq!(
        (
            p.to_wallet,
            p.from_a.iter().map(|x| x.1).sum::<u64>(),
            p.commission
        ),
        (100_000, 48_000, 2_000)
    );
    // the funding value must reconcile
    let mut bad = base(2);
    bad.funding_value = 229_999;
    bad.deadline_passed = true;
    assert!(resolve(&bad)
        .unwrap_err()
        .contains("is not the funding output"));
}
