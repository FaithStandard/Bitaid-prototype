//! Two doors on output A's stall distribution, on Bitcoin Core regtest with real FROST keys
//! (FaithStandard 2026-12-18; Specification §3.6, B.1).
//!
//! One pool of N = 5 members runs two key generations: the preferred key at ⌈3N/4⌉ = 4 and the
//! ordinary key at ⌊N/2⌋+1 = 3. Output A carries the preferred door (preferred key alone) and the
//! fallback door (ordinary key with exactly 3 of 5 archivists). Astra's matrix: 4 alone pays; 3 plus 3
//! archivists pays; 3 alone, 3 plus 2 archivists, and 2 plus all 5 archivists are refused; a failed
//! preferred round (two members offline) is followed by the fallback for the identical transaction;
//! a preferred key from another generation is refused; each confirmed spend is classified by door.
#[path = "../../bitaid-core/examples/common/mod.rs"]
mod common;
use bitaid_core::oracle::{random_scalar, sign_bip340};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::stall::{self, Door};
use bitaid_core::txbuild;
use bitaid_oracle::cosign::{sign_local, Behaviour};
use bitaid_oracle::keygen;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{Transaction, Witness, XOnlyPublicKey};
use common::*;
use musig2::secp::Scalar;
use std::collections::BTreeMap;

fn main() {
    let rpc = rpc_from_env();
    let secp = Secp256k1::new();
    let mut rep = Report(0, 0);
    let n = 5usize;
    let (tp, to) = (stall::preferred_threshold(n), stall::ordinary_threshold(n));
    rep.check(
        "Thresholds for N = 5: preferred 4, ordinary 3",
        (tp, to) == (4, 3),
        &format!("{tp}, {to}"),
    );
    let pref_keys = keygen::run_local(n as u16, tp as u16);
    let ord_keys = keygen::run_local(n as u16, to as u16);
    let px = XOnlyPublicKey::from_slice(&pref_keys[0].xonly()).unwrap();
    let ox = XOnlyPublicKey::from_slice(&ord_keys[0].xonly()).unwrap();
    let (wallet, scoped) = (random_scalar(), random_scalar());
    let arch: Vec<Scalar> = (0..5).map(|_| random_scalar()).collect();
    let ckeys: Vec<XOnlyPublicKey> = arch.iter().map(xo).collect();
    let fb = rpc.height() + 52_560;
    let a = stall::funding_a(
        &secp,
        &xo(&wallet),
        &KeyPolicy::single(xo(&scoped)),
        &ox,
        &px,
        fb,
        &ckeys,
    );
    let av = 1_400_000u64;
    let honest = BTreeMap::new();
    let offline = |ids: &[u16]| -> BTreeMap<u16, Behaviour> {
        ids.iter().map(|i| (*i, Behaviour::Offline)).collect()
    };

    // the replayed distribution: three winners and a commission
    let outs: Vec<(u64, bitcoin::ScriptBuf)> = [466_000u64, 466_000, 466_000, 2_000]
        .iter()
        .map(|v| (*v, rpc.new_spk()))
        .collect();
    let prev = |_: &Transaction| [txbuild::txout(av, a.script_pubkey())];
    let preferred_wit = |tx: &Transaction, sig: [u8; 64]| {
        let leaf = &a.scripts[stall::PREFERRED_LEAF];
        let _ = txbuild::scriptspend_digest(tx, 0, &prev(tx), leaf);
        Witness::from_slice(&[
            sig.to_vec(),
            leaf.to_bytes(),
            a.control(stall::PREFERRED_LEAF).serialize(),
        ])
    };
    let pdigest = |tx: &Transaction| {
        txbuild::scriptspend_digest(tx, 0, &prev(tx), &a.scripts[stall::PREFERRED_LEAF])
    };
    let fdigest = |tx: &Transaction| {
        txbuild::scriptspend_digest(tx, 0, &prev(tx), &a.scripts[stall::STALL_LEAF])
    };
    let fallback_wit = |tx: &Transaction, oracle_sig: Option<[u8; 64]>, archivists: &[usize]| {
        let d = fdigest(tx);
        let mut items: Vec<Vec<u8>> = vec![oracle_sig.map(|s| s.to_vec()).unwrap_or_default()];
        for i in (0..5).rev() {
            items.push(if archivists.contains(&i) {
                sign_bip340(&arch[i], &d).to_vec()
            } else {
                vec![]
            });
        }
        items.push(a.scripts[stall::STALL_LEAF].to_bytes());
        items.push(a.control(stall::STALL_LEAF).serialize());
        Witness::from_slice(&items)
    };

    // ---- 4 alone: the preferred door pays
    let op1 = rpc.fund(&a.script_pubkey(), av);
    let mut t1 = txbuild::payout(op1, &outs);
    let s4 = sign_local(&pref_keys, &honest, tp, &pdigest(&t1)).map(|o| o.signature);
    rep.check(
        "FROST: 4 of 5 members produce the preferred signature",
        s4.is_ok(),
        &format!("{:?}", s4.as_ref().err()),
    );
    t1.input[0].witness = preferred_wit(&t1, s4.unwrap());
    let r = rpc.package(&t1);
    rep.check(
        "Preferred door: 4 of 5 alone pays the distribution",
        r.is_ok(),
        &reasons(&r),
    );
    rep.check(
        "Classified as the preferred door",
        stall::door_of(&a, &t1.input[0].witness) == Some(Door::Preferred),
        "",
    );
    rpc.mine(1);

    // ---- 3 cannot make the preferred signature; 2 cannot make the ordinary one
    let op2 = rpc.fund(&a.script_pubkey(), av);
    let mut t2 = txbuild::payout(op2, &outs);
    let three_pref = sign_local(&pref_keys, &honest, 3, &pdigest(&t2));
    rep.check(
        "FROST: 3 members cannot sign with the 4-of-5 preferred key",
        three_pref.is_err(),
        &format!("{:?}", three_pref.as_ref().err()),
    );
    let two_ord = sign_local(&ord_keys, &honest, 2, &fdigest(&t2));
    rep.check(
        "FROST: 2 members cannot sign with the 3-of-5 ordinary key",
        two_ord.is_err(),
        "",
    );

    // ---- 3 alone in the preferred leaf (ordinary key's signature): refused
    let s3 = sign_local(&ord_keys, &honest, to, &pdigest(&t2))
        .unwrap()
        .signature;
    t2.input[0].witness = preferred_wit(&t2, s3);
    let r = rpc.package(&t2);
    rep.check(
        "3 alone (ordinary key) cannot use the preferred door",
        r.is_err() && reasons(&r).contains("script-verify"),
        &reasons(&r),
    );
    // ---- 3 plus 2 archivists: refused
    let s3f = sign_local(&ord_keys, &honest, to, &fdigest(&t2))
        .unwrap()
        .signature;
    t2.input[0].witness = fallback_wit(&t2, Some(s3f), &[1, 3]);
    let r = rpc.package(&t2);
    rep.check(
        "Fallback door: 3 plus 2 archivists is refused",
        r.is_err() && reasons(&r).contains("NUMEQUALVERIFY"),
        &reasons(&r),
    );
    // ---- 3 alone with no archivists: refused
    t2.input[0].witness = fallback_wit(&t2, Some(s3f), &[]);
    let r = rpc.package(&t2);
    rep.check(
        "Fallback door: 3 alone with no archivists is refused",
        r.is_err(),
        &reasons(&r),
    );
    // ---- 2 plus all 5 archivists: no ordinary signature exists, and 5 archivists fail the exact count
    t2.input[0].witness = fallback_wit(&t2, None, &[0, 1, 2, 3, 4]);
    let r = rpc.package(&t2);
    rep.check(
        "Fallback door: 2 members (no ordinary signature) plus all 5 archivists is refused",
        r.is_err(),
        &reasons(&r),
    );

    // ---- failed preferred round (two members offline), then the fallback for the identical tx
    let unsigned = t2.compute_txid();
    let failed = sign_local(&pref_keys, &offline(&[2, 5]), tp, &pdigest(&t2));
    rep.check(
        "Preferred round fails with two of five offline",
        failed.is_err(),
        "",
    );
    let s3f = sign_local(&ord_keys, &offline(&[2, 5]), to, &fdigest(&t2))
        .unwrap()
        .signature;
    t2.input[0].witness = fallback_wit(&t2, Some(s3f), &[0, 2, 4]);
    rep.check(
        "Retry is the identical unsigned transaction",
        t2.compute_txid() == unsigned,
        "",
    );
    let r = rpc.package(&t2);
    rep.check(
        "Fallback door: 3 of 5 plus exactly 3 archivists pays the same distribution",
        r.is_ok(),
        &reasons(&r),
    );
    rep.check(
        "Classified as the fallback door",
        stall::door_of(&a, &t2.input[0].witness) == Some(Door::Fallback),
        "",
    );
    rpc.mine(1);

    // ---- a preferred key from another key generation is refused
    let other = keygen::run_local(n as u16, tp as u16);
    let op3 = rpc.fund(&a.script_pubkey(), av);
    let mut t3 = txbuild::payout(op3, &outs);
    let so = sign_local(&other, &honest, tp, &pdigest(&t3))
        .unwrap()
        .signature;
    t3.input[0].witness = preferred_wit(&t3, so);
    let r = rpc.package(&t3);
    rep.check(
        "Preferred door: a signature from another key generation is refused",
        r.is_err(),
        &reasons(&r),
    );

    println!("{} passed, {} failed", rep.0, rep.1);
    std::process::exit(if rep.1 == 0 { 0 } else { 1 });
}
