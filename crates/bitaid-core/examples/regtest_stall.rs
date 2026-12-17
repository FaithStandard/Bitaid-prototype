//! The pre-incident stall exit on Bitcoin Core regtest (Specification §3.6, Appendix B.1).
//!
//! Funding output A carries a fourth leaf: the oracle pool with exactly a majority of a committee of
//! five archivists drawn by labor and disjoint from the pool. Neither group alone moves A, nor the
//! oracle with too few archivists; the oracle with three of five pays the replayed §3.6 plan (an
//! active stall: bounty and forfeited deposit to the reconstructed winners, less one commission).
//! B, the outcome reward, has no such leaf, and a committee replaced at re-lock is dead.
mod common;
use bitaid_core::oracle::{random_scalar, sign_bip340, Oracle};
use bitaid_core::outputs::{self, funding_leaf};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::stall::{self, StallFacts, StallRow};
use bitaid_core::txbuild;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::Witness;
use common::*;
use musig2::secp::Scalar;

fn main() {
    let rpc = rpc_from_env();
    let secp = Secp256k1::new();
    let mut rep = Report(0, 0);
    let oracle = Oracle::new();
    let ox = xo(&oracle.secret_for_tests());
    let (wallet, scoped) = (random_scalar(), random_scalar());
    let committee: Vec<Scalar> = (0..5).map(|_| random_scalar()).collect();
    let ckeys: Vec<_> = committee.iter().map(xo).collect();
    let fb = rpc.height() + 52_560;
    let a_tree = stall::funding_a(&secp, &xo(&wallet), &KeyPolicy::single(xo(&scoped)), &ox, fb, &ckeys);
    let b_tree = outputs::funding(&secp, &xo(&wallet), &xo(&scoped), &ox, fb);

    let (deposit, bounty) = (1_000_000u64, 400_000u64);
    let av = deposit + bounty;
    let aop = rpc.fund(&a_tree.script_pubkey(), av);
    let bop = rpc.fund(&b_tree.script_pubkey(), 600_000);

    // the replayed plan both groups sign
    let winners: Vec<String> = (0..3).map(|i| format!("w{i}")).collect();
    let plan = stall::resolve(&StallFacts {
        active_stall_proven: true,
        winners: winners.clone(),
        deposit,
        bounty,
        commission: 2_000,
        ..Default::default()
    })
    .unwrap()
    .unwrap();
    rep.check("Plan: an active stall pays the three reconstructed winners, nothing back to the wallet", plan.row == StallRow::ActiveStall && plan.to_wallet == 0, "");
    let win_spks: Vec<_> = winners.iter().map(|_| rpc.new_spk()).collect();
    let mut outs: Vec<(u64, bitcoin::ScriptBuf)> =
        plan.from_a.iter().zip(&win_spks).map(|((_, v), s)| (*v, s.clone())).collect();
    outs.push((plan.commission, rpc.new_spk()));
    let total: u64 = outs.iter().map(|o| o.0).sum();
    rep.check("Plan reconciles A to the satoshi", total == av, &format!("{total} vs {av}"));

    let mut tx = txbuild::payout(aop, &outs);
    let prev = [txbuild::txout(av, a_tree.script_pubkey())];
    let leaf = &a_tree.scripts[stall::STALL_LEAF];
    let ctl = a_tree.control(stall::STALL_LEAF).serialize();
    let d = txbuild::scriptspend_digest(&tx, 0, &prev, leaf);
    let wit = |orc: bool, signers: &[usize]| {
        let mut items: Vec<Vec<u8>> = vec![if orc { oracle.cosign(&d).to_vec() } else { vec![] }];
        for i in (0..5).rev() {
            items.push(if signers.contains(&i) { sign_bip340(&committee[i], &d).to_vec() } else { vec![] });
        }
        items.push(leaf.to_bytes());
        items.push(ctl.clone());
        Witness::from_slice(&items)
    };
    tx.input[0].witness = wit(true, &[]);
    let r = rpc.package(&tx);
    rep.check("Stall leaf: the oracle pool alone cannot spend A", r.is_err() && reasons(&r).contains("script-verify"), &reasons(&r));
    tx.input[0].witness = wit(false, &[0, 1, 2]);
    let r = rpc.package(&tx);
    rep.check(
        "Stall leaf: a committee majority (3 of 5) without the oracle cannot spend A",
        r.is_err() && reasons(&r).contains("script-verify") && !reasons(&r).contains("NUMEQUALVERIFY"),
        &reasons(&r),
    );
    tx.input[0].witness = wit(true, &[0, 1, 2, 3]);
    let r = rpc.package(&tx);
    rep.check(
        "Stall leaf: exactly a majority — 4 of 5 signatures fail NUMEQUALVERIFY (signers send exactly 3)",
        r.is_err() && reasons(&r).contains("NUMEQUALVERIFY"),
        &reasons(&r),
    );
    tx.input[0].witness = wit(true, &[1, 4]);
    let r = rpc.package(&tx);
    rep.check("Stall leaf: the oracle with 2 of 5 archivists is refused", r.is_err() && reasons(&r).contains("script-verify"), &reasons(&r));
    tx.input[0].witness = wit(true, &[0, 2, 3]);
    let r = rpc.package(&tx);
    rep.check("Stall leaf: the oracle with 3 of 5 archivists pays the winners and one commission", r.is_ok(), &reasons(&r));
    rpc.mine(1);

    // B has no stall leaf: A's leaf and control block do not open B
    let mut tb = txbuild::payout(bop, &[(600_000, rpc.new_spk())]);
    let pb = [txbuild::txout(600_000, b_tree.script_pubkey())];
    let db = txbuild::scriptspend_digest(&tb, 0, &pb, leaf);
    let mut items: Vec<Vec<u8>> = vec![oracle.cosign(&db).to_vec()];
    for i in (0..5).rev() {
        items.push(sign_bip340(&committee[i], &db).to_vec());
    }
    items.push(leaf.to_bytes());
    items.push(ctl.clone());
    tb.input[0].witness = Witness::from_slice(&items);
    let r = rpc.package(&tb);
    rep.check("B: the stall leaf cannot be used on the outcome reward", r.is_err(), &reasons(&r));
    rep.check("B: its tree has only the three ordinary leaves", b_tree.scripts.len() == 3 && a_tree.scripts.len() == 4, "");

    // re-lock: a fresh committee; the old committee's leaf does not open the new A
    let fresh: Vec<Scalar> = (0..5).map(|_| random_scalar()).collect();
    let a2 = stall::funding_a(&secp, &xo(&wallet), &KeyPolicy::single(xo(&scoped)), &ox, fb, &fresh.iter().map(xo).collect::<Vec<_>>());
    let a2op = rpc.fund(&a2.script_pubkey(), av);
    let mut t2 = txbuild::payout(a2op, &outs);
    let p2 = [txbuild::txout(av, a2.script_pubkey())];
    let d2 = txbuild::scriptspend_digest(&t2, 0, &p2, leaf);
    let mut items: Vec<Vec<u8>> = vec![oracle.cosign(&d2).to_vec()];
    for i in (0..5).rev() {
        items.push(sign_bip340(&committee[i], &d2).to_vec());
    }
    items.push(leaf.to_bytes());
    items.push(ctl.clone());
    t2.input[0].witness = Witness::from_slice(&items);
    let r = rpc.package(&t2);
    rep.check("Re-lock: the old committee cannot spend the re-locked A", r.is_err(), &reasons(&r));
    let leaf2 = &a2.scripts[stall::STALL_LEAF];
    let d2 = txbuild::scriptspend_digest(&t2, 0, &p2, leaf2);
    let mut items: Vec<Vec<u8>> = vec![oracle.cosign(&d2).to_vec()];
    for i in (0..5).rev() {
        items.push(if i < 3 { sign_bip340(&fresh[i], &d2).to_vec() } else { vec![] });
    }
    items.push(leaf2.to_bytes());
    items.push(a2.control(stall::STALL_LEAF).serialize());
    t2.input[0].witness = Witness::from_slice(&items);
    let r = rpc.package(&t2);
    rep.check("Re-lock: the fresh committee's majority with the oracle can", r.is_ok(), &reasons(&r));
    rpc.mine(1);

    // the ordinary incident leaf of A still works (scoped key + oracle)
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
    rep.check("A: the ordinary incident leaf (scoped key + oracle) is unchanged", r.is_ok(), &reasons(&r));
    rpc.mine(1);

    println!("{} passed, {} failed", rep.0, rep.1);
    std::process::exit(if rep.1 == 0 { 0 } else { 1 });
}
