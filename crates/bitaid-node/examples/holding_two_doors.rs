//! The §10.8 seizure holding output with two doors on regtest (FaithStandard 2026-12-18): the pool's
//! preferred key alone, or the ordinary key with a majority of the archivist committee. The ordinary
//! key alone, a minority of archivists, or another key generation cannot move the bond; the owner's
//! cold-key recovery (leaf 1) is unchanged.
//!   BITAID_RPC=http://u:p@127.0.0.1:18543 BITAID_WALLET=w cargo run --example holding_two_doors
use bitaid_core::oracle::{random_scalar, sign_bip340};
use bitaid_core::txbuild;
use bitaid_node::arb::{
    holding_door_of, holding_preferred_digest, holding_preferred_witness, holding_tree,
    holding_tree_with, HOLDING_PREFERRED_LEAF, HOLD_RETURN,
};
use bitaid_node::chain::Rpc;
use bitaid_node::node::xo;
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::{Transaction, Witness};
use serde_json::json;

fn main() {
    let rpc = Rpc::from_env();
    let (mut pass, mut fail) = (0, 0);
    let mut check = |name: &str, ok: bool, detail: String| {
        if ok {
            pass += 1;
            println!("[PASS] {name}");
        } else {
            fail += 1;
            println!("[FAIL] {name} — {detail}");
        }
    };
    let (ordinary, preferred, cold) = (random_scalar(), random_scalar(), random_scalar());
    let arch: Vec<_> = (0..3).map(|_| random_scalar()).collect();
    let holders: Vec<_> = arch.iter().map(xo).collect();
    let (t, pol) =
        holding_tree_with(&xo(&ordinary), Some(&xo(&preferred)), &holders, &xo(&cold)).unwrap();
    let (plain, _) = holding_tree(&xo(&ordinary), &holders, &xo(&cold)).unwrap();
    check(
        "Leaves 0 (ordinary + committee) and 1 (cold recovery) are unchanged; leaf 2 is the preferred door",
        t.scripts.len() == 3 && t.scripts[0] == plain.scripts[0] && t.scripts[1] == plain.scripts[1],
        String::new(),
    );
    check(
        "The preferred key must be a separate group key",
        holding_tree_with(&xo(&ordinary), Some(&xo(&ordinary)), &holders, &xo(&cold)).is_none(),
        String::new(),
    );
    let arch: Vec<_> = pol
        .devices
        .iter()
        .map(|k| *arch.iter().find(|s| xo(s) == *k).unwrap())
        .collect();
    let spk = t.script_pubkey();
    let value = 1_000_000u64;
    let to = rpc.new_spk().unwrap();
    let send = |tx: &Transaction| rpc.call("sendrawtransaction", json!([serialize_hex(tx)]));
    let fresh = || {
        let op = rpc.fund(&spk, value).unwrap();
        rpc.mine(1).unwrap();
        op
    };
    let spend = |op, seq: bitcoin::Sequence| {
        let mut tx = txbuild::payout(op, &[(value - 2_000, to.clone())]);
        tx.output.retain(|o| o.value.to_sat() > 0);
        tx.input[0].sequence = seq;
        tx
    };
    let digest = |tx: &Transaction, leaf: usize| {
        txbuild::scriptspend_digest(
            tx,
            0,
            &[txbuild::txout(value, spk.clone())],
            &t.scripts[leaf],
        )
    };
    let wit = |items: Vec<Vec<u8>>, leaf: usize| {
        let mut v = items;
        v.push(t.scripts[leaf].to_bytes());
        v.push(t.control(leaf).serialize());
        Witness::from_slice(&v)
    };
    let rbf = bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME;

    // preferred door: the ordinary key's signature is refused, another generation is refused, the preferred key pays
    let op1 = fresh();
    let mut tx = spend(op1, rbf);
    let dp = digest(&tx, HOLDING_PREFERRED_LEAF);
    tx.input[0].witness = wit(
        vec![sign_bip340(&ordinary, &dp).to_vec()],
        HOLDING_PREFERRED_LEAF,
    );
    check(
        "Preferred door: the ordinary key alone is refused",
        send(&tx).is_err(),
        String::new(),
    );
    tx.input[0].witness = wit(
        vec![sign_bip340(&random_scalar(), &dp).to_vec()],
        HOLDING_PREFERRED_LEAF,
    );
    check(
        "Preferred door: another key generation is refused",
        send(&tx).is_err(),
        String::new(),
    );
    // the node's helpers build the same digest and witness
    let dh = holding_preferred_digest(
        &xo(&ordinary),
        &xo(&preferred),
        &holders,
        &xo(&cold),
        &tx,
        value,
    )
    .unwrap();
    check(
        "Node helper: preferred-door digest matches",
        dh == dp,
        String::new(),
    );
    holding_preferred_witness(
        &xo(&ordinary),
        &xo(&preferred),
        &holders,
        &xo(&cold),
        &mut tx,
        &sign_bip340(&preferred, &dh),
    )
    .unwrap();
    let r = send(&tx);
    check(
        "Preferred door: the preferred key alone moves the held bond",
        r.is_ok(),
        format!("{:?}", r.err()),
    );
    check(
        "Classified as the preferred door",
        holding_door_of(&t, &tx.input[0].witness) == Some(bitaid_core::stall::Door::Preferred),
        String::new(),
    );
    rpc.mine(1).unwrap();

    // fallback door: ordinary key with 1 of 3 refused, with 2 of 3 (a majority) pays
    let op2 = fresh();
    let mut tx = spend(op2, rbf);
    let d0 = digest(&tx, 0);
    let os = sign_bip340(&ordinary, &d0).to_vec();
    tx.input[0].witness = wit(vec![os.clone(), vec![], vec![], vec![]], 0);
    check(
        "Fallback door: the ordinary key alone is refused",
        send(&tx).is_err(),
        String::new(),
    );
    tx.input[0].witness = wit(
        vec![
            os.clone(),
            vec![],
            vec![],
            sign_bip340(&arch[0], &d0).to_vec(),
        ],
        0,
    );
    check(
        "Fallback door: ordinary key + 1 of 3 archivists is refused",
        send(&tx).is_err(),
        String::new(),
    );
    tx.input[0].witness = wit(
        vec![
            os.clone(),
            vec![],
            sign_bip340(&arch[1], &d0).to_vec(),
            sign_bip340(&arch[0], &d0).to_vec(),
        ],
        0,
    );
    let r = send(&tx);
    check(
        "Fallback door: ordinary key + 2 of 3 archivists moves the held bond",
        r.is_ok(),
        format!("{:?}", r.err()),
    );
    check(
        "Classified as the fallback door",
        holding_door_of(&t, &tx.input[0].witness) == Some(bitaid_core::stall::Door::Fallback),
        String::new(),
    );
    check(
        "A holding without the preferred door is never classified",
        holding_door_of(&plain, &tx.input[0].witness).is_none(),
        String::new(),
    );
    rpc.mine(1).unwrap();

    // owner's recovery unchanged: the cold key alone before HOLD_RETURN is refused
    let op3 = fresh();
    let mut tx = spend(op3, bitcoin::Sequence::from_height(HOLD_RETURN as u16));
    let d1 = digest(&tx, 1);
    tx.input[0].witness = wit(vec![sign_bip340(&cold, &d1).to_vec()], 1);
    check(
        "Cold recovery unchanged: refused before HOLD_RETURN",
        send(&tx).is_err(),
        String::new(),
    );

    println!("{pass} passed, {fail} failed");
    std::process::exit(if fail == 0 { 0 } else { 1 });
}
