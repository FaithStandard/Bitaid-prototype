//! What a node says of the chain must not depend on whether its Bitcoin Core keeps a transaction index.
//! One of the two nodes here keeps none, and reads the chain itself only from a block after the escrow was
//! funded: it may say "I cannot tell", never "no", and it must not lock itself up while it looks.

use bitaid_core::stall::PREFERRED_LEAF;
use bitaid_core::txbuild;
use bitaid_node::chain::Rpc;
use bitaid_node::ledger::UnsignedClaim;
use bitaid_node::stall_live::fee_height;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid, Witness};
use serde_json::{json, Value};
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct Core(Child, std::path::PathBuf, String);

impl Drop for Core {
    fn drop(&mut self) {
        let _ = self.0.kill();
        let _ = self.0.wait();
        let _ = std::fs::remove_dir_all(&self.1);
    }
}

fn start(txindex: u8) -> Core {
    let port = || std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port();
    let bin = std::env::var("BITCOIN_BIN").map(|b| std::path::PathBuf::from(b).join("bitcoind")).ok().filter(|p| p.exists());
    let dir = std::env::temp_dir().join(format!("bitaid-txi-{txindex}-{}", rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let p = port();
    let child = Command::new(bin.unwrap_or("bitcoind".into()))
        .args(["-regtest", "-server", "-listen=0", "-fallbackfee=0.0001", "-rpcuser=u", "-rpcpassword=p", "-printtoconsole=0"])
        .args([format!("-txindex={txindex}"), format!("-datadir={}", dir.display()), format!("-rpcport={p}"), format!("-port={}", port())])
        .stdout(Stdio::null())
        .stderr(Stdio::null())
        .spawn()
        .expect("bitcoind starts");
    let c = Core(child, dir, format!("http://u:p@127.0.0.1:{p}"));
    let t = Instant::now();
    while Rpc::new(&c.2, "w").call("getblockcount", json!([])).is_err() {
        assert!(t.elapsed() < Duration::from_secs(20), "bitcoind did not start");
        std::thread::sleep(Duration::from_millis(100));
    }
    c
}

fn kp(seed: u8) -> Keypair {
    Keypair::from_seckey_slice(&Secp256k1::new(), &[seed; 32]).unwrap()
}

fn xo(seed: u8) -> XOnlyPublicKey {
    kp(seed).x_only_public_key().0
}

/// The same blocks for the node without an index.
fn copy(from: &Rpc, to: &Rpc) {
    let h = |r: &Rpc| r.call("getblockcount", json!([])).unwrap().as_u64().unwrap();
    for i in h(to) + 1..=h(from) {
        let hash = from.call("getblockhash", json!([i])).unwrap();
        let raw = from.call("getblock", json!([hash, 0])).unwrap();
        assert!(to.call("submitblock", json!([raw])).unwrap().is_null());
    }
}

/// `f` in a thread of its own: a node that waits for itself fails the test instead of hanging it.
fn in_time<T: Send + 'static>(what: &str, f: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(f());
    });
    rx.recv_timeout(Duration::from_secs(20)).unwrap_or_else(|_| panic!("{what}: no answer"))
}

#[test]
fn a_node_without_a_transaction_index_never_answers_differently() {
    let (a, b) = (start(1), start(0));
    let (full, bare) = (Rpc::new(&a.2, "w"), Rpc::new(&b.2, "w"));
    full.call("createwallet", json!(["w"])).unwrap();
    let addr = full.wcall("getnewaddress", json!(["", "bech32m"])).unwrap();
    let mine = |n: u32| {
        full.call("generatetoaddress", json!([n, addr])).unwrap();
        copy(&full, &bare);
    };
    let fund = |spk: &ScriptBuf, sats: u64| -> OutPoint {
        let to = bitcoin::Address::from_script(spk, bitcoin::Network::Regtest).unwrap().to_string();
        let id: Txid = full.wcall("sendtoaddress", json!([to, sats as f64 / 1e8])).unwrap().as_str().unwrap().parse().unwrap();
        mine(1);
        let v: Value = full.call("getrawtransaction", json!([id.to_string(), true])).unwrap();
        let at = v["vout"].as_array().unwrap().iter().position(|o| o["scriptPubKey"]["hex"] == json!(spk.to_hex_string())).unwrap();
        OutPoint::new(id, at as u32)
    };
    mine(105);

    // four escrows of one pool, funded before either node's own reading of the chain begins
    let mut claim = UnsignedClaim {
        case: "ab".repeat(32),
        funding: OutPoint::null(),
        pool: xo(9),
        caller: xo(20),
        wallet: xo(21),
        scoped: xo(22),
        preferred: xo(23),
        fallback_height: 9_000,
        committee: [31, 32, 33, 34, 35].map(xo),
        passed: [0; 32],
        deadline: 0,
        deadline_hash: String::new(),
        claim_by: 0,
        record: [0; 32],
        seats: vec![(xo(1), [1; 32])],
    };
    let spk = claim.escrow_script().unwrap();
    let escrows: Vec<OutPoint> = (0..3).map(|_| fund(&spk, 100_000)).collect();
    let committee: Vec<String> = claim.committee.iter().map(|k| k.to_string()).collect();
    let [w, s, o, p] = [21, 22, 9, 23].map(|n| xo(n).to_string());
    let tree = bitaid_node::stall_live::a_tree(&w, &s, &o, &p, 9_000, &committee).unwrap();
    let pay_out = |op: OutPoint| -> Transaction {
        let mut tx = txbuild::payout(op, &[(90_000, ScriptBuf::new_p2tr(&Secp256k1::new(), xo(50), None))]);
        tx.output.retain(|o| o.value.to_sat() > 0);
        let prev = [txbuild::txout(100_000, spk.clone())];
        let d = txbuild::scriptspend_digest(&tx, 0, &prev, &tree.scripts[PREFERRED_LEAF]);
        let g = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(d), &kp(23));
        tx.input[0].witness = Witness::from_slice(&[g.serialize().to_vec(), tree.scripts[PREFERRED_LEAF].to_bytes(), tree.control(PREFERRED_LEAF).serialize()]);
        tx
    };
    let deadline = full.try_height().unwrap();
    std::env::set_var("BITAID_INDEX_FROM", (deadline + 1).to_string());
    mine(1);
    claim.deadline = deadline;
    claim.deadline_hash = full.block_hash_at(deadline).unwrap();
    claim.claim_by = deadline + 10;
    // the first is paid out before its certificate, the second after it, the third not at all
    let send = |tx: &Transaction| {
        full.call("sendrawtransaction", json!([bitcoin::consensus::encode::serialize_hex(tx), 0])).unwrap();
        mine(1);
    };
    send(&pay_out(escrows[0]));
    for (i, op) in escrows.iter().enumerate() {
        claim.funding = *op;
        claim.case = format!("{:064x}", i + 1);
        let sig = Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(claim.digest().unwrap()), &kp(9)).serialize();
        full.record(&claim.record(&sig).unwrap()).unwrap();
        mine(1);
    }
    let read = |r: &Rpc| -> Vec<Option<bool>> {
        r.sync_force();
        let mut v = r.ledger(|l| l.unsigned.iter().map(|u| (u.claim.case.clone(), u.real)).collect::<Vec<_>>());
        v.sort();
        v.into_iter().map(|x| x.1).collect()
    };
    // both read the certificates as they come
    let (url_a, url_b) = (a.2.clone(), b.2.clone());
    let live = in_time("reading live", move || (Rpc::new(&url_a, "w"), Rpc::new(&url_b, "w")));
    let live = in_time("reading live", move || {
        let v = [read(&live.0), read(&live.1)];
        (live, v)
    });
    assert_eq!(live.1[0], [Some(false), Some(true), Some(true)]);
    // the bare node knows the spent escrow, older than its reading, by the transaction that spent it
    assert_eq!(live.1[1], live.1[0]);
    let live = live.0;

    let second = pay_out(escrows[1]);
    let id = second.compute_txid();
    let since = Some(deadline + 1);
    // before it is sent: only what cannot be known is an error
    let (l0, l1) = (&live.0, &live.1);
    assert_eq!(l0.tx_confirmed(&id), Ok(false));
    assert!(l1.tx_confirmed(&id).is_err(), "it reads no block before its first");
    assert_eq!(l1.tx_confirmed_since(&id, since), Ok(false));
    assert!(l1.tx_confirmed_since(&id, Some(deadline)).is_err());
    send(&second);
    [l0, l1].iter().for_each(|r| r.sync_force());
    for r in [l0, l1] {
        assert_eq!((r.tx_confirmed(&id), r.tx_confirmed_since(&id, since)), (Ok(true), Ok(true)));
        assert_eq!(r.confirmed_spent(&OutPoint::new(id, 0)), Ok(false));
        assert_eq!(r.confirmed_spent(&escrows[2]), Ok(false));
        assert_eq!(r.ledger(|l| l.unsigned.iter().find(|u| u.claim.funding == escrows[1]).map(|u| (u.real, u.settled.is_some()))), Some((Some(true), true)));
    }
    for r in [l0, l1] {
        // an old output, spent or not, is the same to both: its value, its script and its block
        for op in &escrows {
            assert_eq!(r.output(op), Some((100_000, spk.clone())));
            assert_eq!(r.output_height(op), l0.tx_height(&op.txid.to_string()));
        }
        // a bond spent by its own forfeiture can still be distributed, one spent by another cannot be taken
        let other = pay_out(escrows[2]).compute_txid();
        assert_eq!(r.confirmed_spent(&escrows[1]), Ok(true));
        assert_eq!(r.spent_otherwise(&escrows[1], &id, since), Ok(false));
        assert_eq!(r.spent_otherwise(&escrows[1], &other, None), Ok(true));
        assert_eq!(r.spent_otherwise(&escrows[2], &other, since), Ok(false), "not spent at all");
        // a fee is what a block since the certificate has; whatever else a message names is not one
        let cert = r.ledger(|l| l.unsigned[0].height);
        let paid = fee_height(r, &id.to_string(), cert).unwrap();
        assert!(paid.is_some_and(|h| h > cert));
        for bogus in ["00".repeat(32), "ab".repeat(32), other.to_string(), "no txid".into()] {
            assert_eq!(fee_height(r, &bogus, cert), Ok(None), "{bogus}");
        }
    }
    // spent before the first block the bare node reads: that it cannot tell
    let coin = full.call("getblock", json!([full.block_hash_at(deadline).unwrap(), 2])).unwrap()["tx"].as_array().unwrap().iter().find_map(|t| {
        let i = t["vin"][0].clone();
        Some(OutPoint::new(i["txid"].as_str()?.parse().ok()?, i["vout"].as_u64()? as u32))
    });
    let op = coin.expect("the last escrow was paid from the wallet");
    assert_eq!(l0.confirmed_spent(&op), Ok(true));
    assert!(l1.confirmed_spent(&op).is_err());

    // nodes that read the chain only now: the same certificates
    let (url_a, url_b) = (a.2.clone(), b.2.clone());
    let late = in_time("reading late", move || [read(&Rpc::new(&url_a, "w")), read(&Rpc::new(&url_b, "w"))]);
    assert_eq!(late[0], [Some(false), Some(true), Some(true)]);
    assert_eq!(late[1], late[0]);

    // a block taken back takes its spends back
    let tip = full.block_hash_at(full.try_height().unwrap()).unwrap();
    full.call("invalidateblock", json!([tip])).unwrap();
    full.call("generateblock", json!([addr, []])).unwrap();
    l0.sync_force();
    assert_eq!((l0.confirmed_spent(&escrows[1]), l0.spent_otherwise(&escrows[1], &id, since)), (Ok(false), Ok(false)));

    // a chain that does not answer is not a chain without blocks
    let dead = Rpc::new(&a.2.replace("u:p@", "u:wrong@"), "w");
    assert_eq!(dead.try_height(), None);
}
