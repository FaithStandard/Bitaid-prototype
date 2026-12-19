//! The pre-incident stall exit on Bitcoin Core regtest (Specification §3.6, Appendix B.1).
//!
//! Creation and re-lock run from scratch, with no placeholder for A's txid: the caller anchors a draw
//! request naming a confirmed funding input, a real future block seeds the draw, A is built from the
//! drawn committee and broadcast, and its actual outpoint is bound to the request. Then:
//! neither group alone moves A, nor the oracle with 2 or 4 archivists; the oracle with exactly 3 of 5
//! pays the replayed plan; B has no stall leaf; after a re-lock (version 1, a fresh draw against the
//! preceding A) the old committee is dead and the new one works; the ordinary incident leaf is unchanged.
mod common;
use bitaid_core::oracle::{random_scalar, sign_bip340, Oracle};
use bitaid_core::outputs::{self, funding_leaf};
use bitaid_core::scripts::{nums, two_keys, KeyPolicy};
use bitaid_core::stall::{
    self, ArchivistStatus, Canonical, DrawLog, DrawRequest, StallFacts, StallRow,
};
use bitaid_core::tree::ScriptTree;
use bitaid_core::txbuild;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Transaction, Witness};
use common::*;
use musig2::secp::Scalar;
use std::collections::{HashMap, HashSet};

fn main() {
    let rpc = rpc_from_env();
    let secp = Secp256k1::new();
    let mut rep = Report(0, 0);
    let oracle = Oracle::new();
    let ox = xo(&oracle.secret_for_tests());
    // the pool's preferred group key (⌈3N/4⌉; a single test key here, FROST thresholds are tested
    // with real keys in bitaid-oracle's regtest_two_doors)
    let preferred = Oracle::new();
    let px = xo(&preferred.secret_for_tests());
    // the senior cohort needs 12,960 blocks of history
    if rpc.height() < stall::SENIOR_LAG + 50 {
        let need = stall::SENIOR_LAG + 50 - rpc.height();
        rpc.mine(need);
    }
    let (wallet, scoped) = (random_scalar(), random_scalar());
    let caller_hex = hex::encode(xo(&random_scalar()).serialize());
    let pool: Vec<String> = (0..4)
        .map(|_| hex::encode(xo(&random_scalar()).serialize()))
        .collect();
    let pool_set: HashSet<String> = pool.iter().cloned().collect();
    let fb = rpc.height() + 52_560;
    let scoped_pol = KeyPolicy::single(xo(&scoped));
    // one caller funding output (Specification #77): deposit + bounty + the caller's own reward
    let (deposit, bounty, reward) = (1_000_000u64, 400_000u64, 300_000u64);
    let av = deposit + bounty + reward;

    // eight archivists with their signing keys
    let arch: Vec<Scalar> = (0..8).map(|_| random_scalar()).collect();
    let secret_of: HashMap<String, Scalar> = arch
        .iter()
        .map(|s| (hex::encode(xo(s).serialize()), *s))
        .collect();
    let statuses = |seen: u32| -> Vec<ArchivistStatus> {
        arch.iter()
            .enumerate()
            .map(|(i, s)| ArchivistStatus {
                key: hex::encode(xo(s).serialize()),
                registered: true,
                bonded: true,
                exited: false,
                suspended: false,
                labor: 10 + i as u64 * 5,
                last_available: Some(seen),
            })
            .collect()
    };
    let block_hash = |h: u32| -> Option<[u8; 32]> {
        if h > rpc.height() {
            return None;
        }
        let s = rpc.n(&["getblockhash", &h.to_string()]);
        hex::decode(s.as_str()?).ok()?.try_into().ok()
    };
    let canon = Canonical {
        header: &block_hash,
        registry_pool: &pool,
        a_value: av,
    };
    let mut log = DrawLog::default();

    // ---- creation: a confirmed funding input the caller controls (wallet + oracle leaf)
    let id_tree = ScriptTree::new(&secp, nums(), vec![two_keys(&xo(&wallet), &ox)]);
    let id_val = av;
    let identity = rpc.fund(&id_tree.script_pubkey(), id_val);
    rpc.mine(1);
    let anchored = rpc.height();
    let seed_h = anchored + 1;
    let cohort_h = anchored - stall::SENIOR_LAG;
    let el = stall::senior_eligible(
        &statuses(cohort_h - 1),
        cohort_h,
        &statuses(anchored),
        anchored,
        &pool_set,
    );
    let req = DrawRequest {
        chain: "regtest".into(),
        funding_identity: identity,
        version: 0,
        output_index: 0,
        caller: caller_hex.clone(),
        pool: pool.clone(),
        snapshot_height: anchored,
        cohort_height: cohort_h,
        eligibility_root: stall::eligibility_root(&el),
        seed_height: seed_h,
    };
    log.anchor(&req, anchored).unwrap();
    rep.check(
        "Creation: the seed block is not yet in the chain at anchoring",
        block_hash(seed_h).is_none(),
        "",
    );
    rpc.mine(1);
    let seed = block_hash(seed_h).unwrap();
    let committee = stall::draw_committee(&req, &seed, &el).unwrap();
    let ckeys = stall::committee_keys(&committee, &pool_set).unwrap();
    let a_tree = stall::funding_a(&secp, &xo(&wallet), &scoped_pol, &ox, &px, fb, &ckeys);
    let mut create = txbuild::payout(identity, &[(av, a_tree.script_pubkey())]);
    let spend_two = |tx: &mut Transaction, tree: &ScriptTree, leaf: usize, val: u64| {
        let prev = [txbuild::txout(val, tree.script_pubkey())];
        let d = txbuild::scriptspend_digest(tx, 0, &prev, &tree.scripts[leaf]);
        tx.input[0].witness = Witness::from_slice(&[
            oracle.cosign(&d).to_vec(),
            sign_bip340(&wallet, &d).to_vec(),
            tree.scripts[leaf].to_bytes(),
            tree.control(leaf).serialize(),
        ]);
    };
    spend_two(&mut create, &id_tree, 0, id_val);
    let r = rpc.package(&create);
    rep.check(
        "Creation: A built from the anchored draw is broadcast",
        r.is_ok(),
        &reasons(&r),
    );
    rpc.mine(1);
    let a_op = stall::verify_a(
        &secp,
        &mut log,
        &req,
        &canon,
        &el,
        &committee,
        &create,
        &xo(&wallet),
        &scoped_pol,
        &ox,
        &px,
        fb,
    );
    rep.check(
        "Creation: A's actual outpoint is bound to the request after the fact (no placeholder txid)",
        a_op.as_ref().is_ok_and(|o| o.txid == create.compute_txid()),
        &format!("{a_op:?}"),
    );
    let a_op = a_op.unwrap();
    let reroll = DrawRequest {
        output_index: 1,
        ..req.clone()
    };
    rep.check(
        "Creation: a second request for the same funding input (a reroll) is refused",
        log.anchor(&reroll, anchored).is_err(),
        "",
    );

    // ---- the replayed plan both groups sign
    let winners: Vec<String> = (0..3).map(|i| format!("w{i}")).collect();
    let plan = stall::resolve(&StallFacts {
        active_stall_proven: true,
        intake_closed: true,
        winners: winners.clone(),
        max_seats: 5,
        funding_value: av,
        deposit,
        bounty,
        reward,
        commission: 2_000,
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    rep.check(
        "Plan: an active stall pays the three reconstructed winners and returns only the caller's own reward",
        plan.row == StallRow::ActiveStall && plan.to_wallet == reward,
        "",
    );
    let mut outs: Vec<(u64, bitcoin::ScriptBuf)> = plan
        .from_a
        .iter()
        .map(|(_, v)| (*v, rpc.new_spk()))
        .collect();
    outs.push((plan.commission, rpc.new_spk()));
    outs.push((plan.to_wallet, rpc.new_spk()));
    rep.check(
        "Plan reconciles A to the satoshi",
        outs.iter().map(|o| o.0).sum::<u64>() == av,
        "",
    );

    // stall leaf witness: oracle last in script, so first on the stack; committee keys in reverse
    let stall_wit = |tree: &ScriptTree,
                     tx: &Transaction,
                     val: u64,
                     keys: &[String],
                     signers: &[usize],
                     with_oracle: bool| {
        let prev = [txbuild::txout(val, tree.script_pubkey())];
        let leaf = &tree.scripts[stall::STALL_LEAF];
        let d = txbuild::scriptspend_digest(tx, 0, &prev, leaf);
        let mut items: Vec<Vec<u8>> = vec![if with_oracle {
            oracle.cosign(&d).to_vec()
        } else {
            vec![]
        }];
        for i in (0..keys.len()).rev() {
            items.push(if signers.contains(&i) {
                sign_bip340(&secret_of[&keys[i]], &d).to_vec()
            } else {
                vec![]
            });
        }
        items.push(leaf.to_bytes());
        items.push(tree.control(stall::STALL_LEAF).serialize());
        Witness::from_slice(&items)
    };
    let mut tx = txbuild::payout(a_op, &outs);
    for (name, signers, orc, needle) in [
        (
            "the oracle pool alone cannot spend A",
            vec![],
            true,
            "script-verify",
        ),
        (
            "a committee majority (3 of 5) without the oracle cannot spend A",
            vec![0, 1, 2],
            false,
            "script-verify",
        ),
        (
            "the oracle with 2 of 5 archivists is refused",
            vec![1, 4],
            true,
            "NUMEQUALVERIFY",
        ),
        (
            "exactly a majority: 4 of 5 signatures fail NUMEQUALVERIFY",
            vec![0, 1, 2, 3],
            true,
            "NUMEQUALVERIFY",
        ),
    ] {
        tx.input[0].witness = stall_wit(&a_tree, &tx, av, &committee, &signers, orc);
        let r = rpc.package(&tx);
        rep.check(
            &format!("Stall leaf: {name}"),
            r.is_err() && reasons(&r).contains(needle),
            &reasons(&r),
        );
    }

    // ---- re-lock before the stall spend: version 1, identity = the preceding A, a fresh draw
    let anchored2 = rpc.height();
    let seed2 = anchored2 + 1;
    let cohort2 = anchored2 - stall::SENIOR_LAG;
    let el2 = stall::senior_eligible(
        &statuses(cohort2 - 1),
        cohort2,
        &statuses(anchored2),
        anchored2,
        &pool_set,
    );
    let req2 = DrawRequest {
        funding_identity: a_op,
        version: 1,
        snapshot_height: anchored2,
        cohort_height: cohort2,
        eligibility_root: stall::eligibility_root(&el2),
        seed_height: seed2,
        ..req.clone()
    };
    rep.check(
        "Re-lock: the version follows the funding history (version 2 refused)",
        log.anchor(
            &DrawRequest {
                version: 2,
                ..req2.clone()
            },
            anchored2,
        )
        .is_err(),
        "",
    );
    log.anchor(&req2, anchored2).unwrap();
    rpc.mine(1);
    let sb2 = block_hash(seed2).unwrap();
    let committee2 = stall::draw_committee(&req2, &sb2, &el2).unwrap();
    let a2_tree = stall::funding_a(
        &secp,
        &xo(&wallet),
        &scoped_pol,
        &ox,
        &px,
        fb,
        &stall::committee_keys(&committee2, &pool_set).unwrap(),
    );
    let mut relock = txbuild::payout(a_op, &[(av, a2_tree.script_pubkey())]);
    spend_two(&mut relock, &a_tree, funding_leaf::WITHDRAW, av);
    let r = rpc.package(&relock);
    rep.check(
        "Re-lock: A version 1 built from a fresh anchored draw is broadcast",
        r.is_ok(),
        &reasons(&r),
    );
    rpc.mine(1);
    let a2_op = stall::verify_a(
        &secp,
        &mut log,
        &req2,
        &canon,
        &el2,
        &committee2,
        &relock,
        &xo(&wallet),
        &scoped_pol,
        &ox,
        &px,
        fb,
    );
    rep.check(
        "Re-lock: the new A's actual outpoint binds to its request",
        a2_op.is_ok(),
        &format!("{a2_op:?}"),
    );
    let a2_op = a2_op.unwrap();

    let mut t2 = txbuild::payout(a2_op, &outs);
    // the old committee with the old leaf against the new A (signatures valid for this tx): refused
    let prev2 = [txbuild::txout(av, a2_tree.script_pubkey())];
    let old_leaf = &a_tree.scripts[stall::STALL_LEAF];
    let d_old = txbuild::scriptspend_digest(&t2, 0, &prev2, old_leaf);
    let mut w: Vec<Vec<u8>> = vec![oracle.cosign(&d_old).to_vec()];
    for i in (0..5).rev() {
        w.push(if i < 3 {
            sign_bip340(&secret_of[&committee[i]], &d_old).to_vec()
        } else {
            vec![]
        });
    }
    w.push(old_leaf.to_bytes());
    w.push(a_tree.control(stall::STALL_LEAF).serialize());
    t2.input[0].witness = Witness::from_slice(&w);
    let r = rpc.package(&t2);
    rep.check(
        "Re-lock: the old committee cannot spend the re-locked A",
        r.is_err(),
        &reasons(&r),
    );
    // preferred door first: the ordinary key's signature in the preferred leaf is refused
    let pleaf = &a2_tree.scripts[stall::PREFERRED_LEAF];
    let pctl = a2_tree.control(stall::PREFERRED_LEAF).serialize();
    let dp = txbuild::scriptspend_digest(&t2, 0, &prev2, pleaf);
    t2.input[0].witness =
        Witness::from_slice(&[oracle.cosign(&dp).to_vec(), pleaf.to_bytes(), pctl.clone()]);
    let r = rpc.package(&t2);
    rep.check(
        "Preferred door: the ordinary key alone cannot use it",
        r.is_err() && reasons(&r).contains("script-verify"),
        &reasons(&r),
    );
    // the preferred round "fails" (not enough members); the identical unsigned tx goes through the fallback
    let unsigned = t2.compute_txid();
    t2.input[0].witness = stall_wit(&a2_tree, &t2, av, &committee2, &[0, 2, 4], true);
    rep.check(
        "Retry: the fallback spends the identical unsigned transaction",
        t2.compute_txid() == unsigned,
        "",
    );
    let r = rpc.package(&t2);
    rep.check("Fallback door: the ordinary key with exactly 3 of the fresh 5 pays the winners and one commission", r.is_ok(), &reasons(&r));
    rep.check(
        "The spend is classified as the fallback door",
        stall::door_of(&a2_tree, &t2.input[0].witness) == Some(stall::Door::Fallback),
        "",
    );
    rpc.mine(1);

    // preferred door on another A: the preferred key alone pays, no archivists needed
    let a4op = rpc.fund(&a2_tree.script_pubkey(), av);
    let mut t4 = txbuild::payout(a4op, &outs);
    let d4 = txbuild::scriptspend_digest(&t4, 0, &prev2, pleaf);
    let other_gen = Oracle::new();
    t4.input[0].witness = Witness::from_slice(&[
        other_gen.cosign(&d4).to_vec(),
        pleaf.to_bytes(),
        pctl.clone(),
    ]);
    let r = rpc.package(&t4);
    rep.check(
        "Preferred door: a key from another generation is refused",
        r.is_err(),
        &reasons(&r),
    );
    t4.input[0].witness = Witness::from_slice(&[
        preferred.cosign(&d4).to_vec(),
        pleaf.to_bytes(),
        pctl.clone(),
    ]);
    let r = rpc.package(&t4);
    rep.check(
        "Preferred door: the preferred key alone pays the same distribution",
        r.is_ok(),
        &reasons(&r),
    );
    rep.check(
        "The spend is classified as the preferred door",
        stall::door_of(&a2_tree, &t4.input[0].witness) == Some(stall::Door::Preferred),
        "",
    );
    rpc.mine(1);

    // ---- B has no stall leaf: A's leaf and control block do not open B
    let b_tree = outputs::funding(&secp, &xo(&wallet), &xo(&scoped), &ox, fb);
    let bop = rpc.fund(&b_tree.script_pubkey(), 600_000);
    let mut tb = txbuild::payout(bop, &[(600_000, rpc.new_spk())]);
    let pb = [txbuild::txout(600_000, b_tree.script_pubkey())];
    let leaf = &a2_tree.scripts[stall::STALL_LEAF];
    let db = txbuild::scriptspend_digest(&tb, 0, &pb, leaf);
    let mut items: Vec<Vec<u8>> = vec![oracle.cosign(&db).to_vec()];
    for i in (0..5).rev() {
        items.push(if i < 3 {
            sign_bip340(&secret_of[&committee2[i]], &db).to_vec()
        } else {
            vec![]
        });
    }
    items.push(leaf.to_bytes());
    items.push(a2_tree.control(stall::STALL_LEAF).serialize());
    tb.input[0].witness = Witness::from_slice(&items);
    let r = rpc.package(&tb);
    rep.check(
        "B: the stall leaf cannot be used on the outcome reward",
        r.is_err(),
        &reasons(&r),
    );
    rep.check(
        "B: its tree has only the three ordinary leaves (A has five: two stall doors)",
        b_tree.scripts.len() == 3 && a_tree.scripts.len() == 5,
        "",
    );

    // ---- the ordinary incident leaf of A (scoped key + oracle) is unchanged
    let a3op = rpc.fund(&a_tree.script_pubkey(), av);
    let mut t3 = txbuild::payout(a3op, &[(av, rpc.new_spk())]);
    let p3 = [txbuild::txout(av, a_tree.script_pubkey())];
    let l3 = &a_tree.scripts[funding_leaf::ACCEPT];
    let d3 = txbuild::scriptspend_digest(&t3, 0, &p3, l3);
    t3.input[0].witness = Witness::from_slice(&[
        oracle.cosign(&d3).to_vec(),
        sign_bip340(&scoped, &d3).to_vec(),
        l3.to_bytes(),
        a_tree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    let r = rpc.package(&t3);
    rep.check(
        "A: the ordinary incident leaf (scoped key + oracle) is unchanged",
        r.is_ok(),
        &reasons(&r),
    );
    rpc.mine(1);

    println!("{} passed, {} failed", rep.0, rep.1);
    std::process::exit(if rep.1 == 0 { 0 } else { 1 });
}
