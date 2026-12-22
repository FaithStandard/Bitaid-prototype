//! End-to-end Bitcoin Core regtest suite for Spec B.1 Backup Door Availability & Pool Health.
//!
//! Tests:
//! - Empty state returns `unknown` doors and `has_data: false` (never `available` or `0%`).
//! - Local HTTP security guards: bad `Host`, missing token, missing `Origin`, cross-origin `Origin`,
//!   and strictly read-only `GET /api/pool-health`.
//! - Real confirmed regtest two-door spends across two epochs and two purposes (`stall`,
//!   `entry-holding`) via both `GET /api/pool-health` and `bitaid-node --role pool-health`.
//! - Excludes legacy one-door holdings, cold recovery spends, unconfirmed mempool spends, and
//!   counts duplicate outpoints exactly once.
//! - Backup door availability: `stall_exit_unbacked`, `needs_refresh_before_next_alert`,
//!   `ordinary_incident_intact`, and `available` with 3 of 5 active archivists.

use bitaid_core::outputs::funding_leaf;
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::stall::{self, ArchivistStatus, COMMITTEE_SIZE};
use bitaid_core::txbuild;
use bitaid_node::arb;
use bitaid_node::chain::Rpc;
use bitaid_node::core_app::{self, CoreAppConfig, DeviceProfile};
use bitaid_node::pool_health::{
    DoorAvailability, PoolHealthReport, PoolHealthWatchFile, WatchedTemplate, WATCH_FILE_NAME,
};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, Sequence, Transaction, Witness};
use serde_json::{json, Value};
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct RegtestNode {
    child: Child,
    dir: PathBuf,
    url: String,
    rpc: Rpc,
    mine_addr: String,
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

fn find_bitcoind() -> PathBuf {
    if let Ok(b) = std::env::var("BITCOIN_BIN") {
        let p = PathBuf::from(b).join("bitcoind");
        if p.exists() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join("bitcoin-31.1/bin/bitcoind");
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("bitcoind")
}

impl RegtestNode {
    fn start(tag: &str) -> Self {
        let bin = find_bitcoind();
        let dir = std::env::temp_dir().join(format!(
            "bitaid-ph-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).expect("create regtest datadir");
        let rpc_port = free_port();
        let p2p_port = free_port();
        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-server",
                "-txindex=1",
                "-fallbackfee=0.0001",
                &format!("-datadir={}", dir.display()),
                &format!("-rpcport={rpc_port}"),
                &format!("-port={p2p_port}"),
                "-rpcuser=u",
                "-rpcpassword=p",
                "-printtoconsole=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to start {:?}: {e}", bin));

        let url = format!("http://u:p@127.0.0.1:{rpc_port}");
        let rpc = Rpc::new(&url, "w");
        let start = Instant::now();
        loop {
            if rpc.call("getblockcount", json!([])).is_ok() {
                break;
            }
            assert!(start.elapsed() < Duration::from_secs(20), "bitcoind did not start in 20s");
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = rpc.call("createwallet", json!(["w"]));
        let mine_addr = rpc
            .wcall("getnewaddress", json!(["", "bech32m"]))
            .expect("getnewaddress")
            .as_str()
            .unwrap()
            .to_string();
        let node = Self {
            child,
            dir,
            url,
            rpc,
            mine_addr,
        };
        node.mine(110);
        node
    }

    fn mine(&self, n: u32) {
        self.rpc
            .call("generatetoaddress", json!([n, self.mine_addr]))
            .expect("generatetoaddress");
    }

    fn height(&self) -> u32 {
        self.rpc.call("getblockcount", json!([])).unwrap().as_u64().unwrap() as u32
    }

    fn new_spk(&self) -> ScriptBuf {
        let addr_s = self
            .rpc
            .wcall("getnewaddress", json!(["", "bech32m"]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        let addr: bitcoin::Address<bitcoin::address::NetworkUnchecked> = addr_s.parse().unwrap();
        addr.assume_checked().script_pubkey()
    }

    fn fund_spk(&self, spk: &ScriptBuf, sats: u64) -> OutPoint {
        let addr = bitcoin::Address::from_script(spk, bitcoin::Network::Regtest).unwrap();
        let btc = format!("{:.8}", sats as f64 / 1e8);
        let txid: String = self
            .rpc
            .wcall("sendtoaddress", json!([addr.to_string(), btc]))
            .unwrap()
            .as_str()
            .unwrap()
            .to_string();
        self.mine(1);
        let raw = self.rpc.call("getrawtransaction", json!([txid, true])).unwrap();
        let want = spk.to_hex_string();
        let vout = raw["vout"]
            .as_array()
            .unwrap()
            .iter()
            .position(|o| o["scriptPubKey"]["hex"].as_str() == Some(&want))
            .expect("funded output not found") as u32;
        OutPoint::new(txid.parse().unwrap(), vout)
    }
}

fn kp(seed: u8) -> Keypair {
    let mut b = [0u8; 32];
    b[31] = seed.max(1);
    b[0] = 0x55;
    let sk = SecretKey::from_slice(&b).unwrap();
    Keypair::from_secret_key(&Secp256k1::new(), &sk)
}

fn xo(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn h32(k: &Keypair) -> String {
    hex::encode(xo(k).serialize())
}

fn sign(k: &Keypair, digest: &[u8; 32]) -> [u8; 64] {
    *Secp256k1::new()
        .sign_schnorr(&Message::from_digest(*digest), k)
        .as_ref()
}

fn raw_http(port: u16, method: &str, path: &str, headers: &[(&str, &str)], body: &str) -> (u16, String) {
    let mut stream = TcpStream::connect(("127.0.0.1", port)).expect("connect core_app");
    stream.set_read_timeout(Some(Duration::from_secs(10))).unwrap();
    let mut req = format!("{method} {path} HTTP/1.1\r\n");
    for (k, v) in headers {
        req.push_str(&format!("{k}: {v}\r\n"));
    }
    if !body.is_empty() {
        req.push_str(&format!("Content-Length: {}\r\n", body.len()));
    }
    req.push_str("Connection: close\r\n\r\n");
    req.push_str(body);
    stream.write_all(req.as_bytes()).unwrap();
    let mut resp = String::new();
    stream.read_to_string(&mut resp).unwrap();
    let status = resp
        .lines()
        .next()
        .and_then(|l| l.split_whitespace().nth(1))
        .and_then(|s| s.parse::<u16>().ok())
        .unwrap_or(0);
    let body_part = resp.split_once("\r\n\r\n").map(|x| x.1).unwrap_or("").to_string();
    (status, body_part)
}

fn start_core_app(data_dir: PathBuf, rpc_url: &str) -> (core_app::CoreAppHandle, u16, String) {
    let port = free_port();
    let handle = core_app::spawn_background(CoreAppConfig {
        data_dir,
        http_bind: format!("127.0.0.1:{port}"),
        lan_code: None,
        rpc_url: Some(rpc_url.to_string()),
        wallet: "w".into(),
        onion_peer: String::new(),
        tip_sources: String::new(),
        tier2_bind: None,
        pinned_pool_key: None,
        include_test_wallet_in_pairing: false,
        profile: DeviceProfile::Pc,
    })
    .expect("spawn core_app");
    let code = handle.lan_code.clone().expect("auth code");
    (handle, port, code)
}

#[test]
fn p01_empty_state_unknown_doors_and_http_guards() {
    let rt = RegtestNode::start("p01");
    let data_dir = rt.dir.join("core-data");
    std::fs::create_dir_all(&data_dir).unwrap();
    let (_handle, port, code) = start_core_app(data_dir.clone(), &rt.url);
    let host = format!("127.0.0.1:{port}");
    let origin = format!("http://{host}");

    let before_entries: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();

    // Bad Host -> 403
    let (st, _) = raw_http(port, "GET", "/api/pool-health", &[("Host", "evil.com"), ("X-Bitaid-Code", &code)], "");
    assert_eq!(st, 403, "bad Host must be refused");

    // Missing auth token -> 401
    let (st, _) = raw_http(port, "GET", "/api/pool-health", &[("Host", &host)], "");
    assert_eq!(st, 401, "missing per-run token must be refused");

    // POST without Origin -> 403
    let (st, _) = raw_http(
        port,
        "POST",
        "/api/phones",
        &[("Host", &host), ("X-Bitaid-Code", &code), ("Content-Type", "application/json")],
        r#"{"pubkey":"bad"}"#,
    );
    assert_eq!(st, 403, "POST without Origin must be refused");

    // POST with cross-origin Origin -> 403
    let (st, _) = raw_http(
        port,
        "POST",
        "/api/phones",
        &[
            ("Host", &host),
            ("Origin", "http://evil.example"),
            ("X-Bitaid-Code", &code),
            ("Content-Type", "application/json"),
        ],
        r#"{"pubkey":"bad"}"#,
    );
    assert_eq!(st, 403, "cross-origin POST must be refused");

    // DELETE without Origin -> 403
    let (st, _) = raw_http(
        port,
        "DELETE",
        "/api/phones/aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        &[("Host", &host), ("X-Bitaid-Code", &code)],
        "",
    );
    assert_eq!(st, 403, "DELETE without Origin must be refused");

    // Valid read-only GET /api/pool-health -> 200 empty "no data" + "unknown" doors
    let (st, body) = raw_http(
        port,
        "GET",
        "/api/pool-health",
        &[("Host", &host), ("Origin", &origin), ("X-Bitaid-Code", &code)],
        "",
    );
    assert_eq!(st, 200, "body: {body}");
    let rep: PoolHealthReport = serde_json::from_str(&body).unwrap();
    assert!(!rep.has_data);
    assert_eq!(rep.total_spends, 0);
    assert!(rep.rows.is_empty());
    assert!(rep.generations.is_empty());
    assert_eq!(rep.backup_doors.preferred, DoorAvailability::Unknown);
    assert_eq!(rep.backup_doors.fallback, DoorAvailability::Unknown);
    assert_eq!(rep.backup_doors.stall_exit_state, "unknown");
    assert_eq!(rep.current_height, Some(rt.height()));

    // Strictly read-only: no new files created in data_dir.
    let after_entries: Vec<_> = std::fs::read_dir(&data_dir)
        .unwrap()
        .map(|e| e.unwrap().file_name())
        .collect();
    assert_eq!(before_entries, after_entries, "GET /api/pool-health must not mutate state");
}

#[test]
fn p02_real_regtest_spends_epochs_purposes_exclusions_and_backup_doors() {
    let rt = RegtestNode::start("p02");
    let secp = Secp256k1::new();
    let epoch_blocks = 20u32;

    // Align to the start of a fresh 20-block epoch so E0 and E1 are exact.
    let h0 = rt.height();
    let rem = h0 % epoch_blocks;
    if rem > 0 {
        rt.mine(epoch_blocks - rem);
    }
    let e0_start = rt.height();
    let e0 = e0_start / epoch_blocks;
    assert_eq!(e0_start % epoch_blocks, 0);

    let wallet = kp(1);
    let scoped = kp(2);
    let oracle = kp(3);
    let pref = kp(4);
    let cold = kp(5);
    let archs = [kp(11), kp(12), kp(13), kp(14), kp(15)];
    let arch_xos: Vec<XOnlyPublicKey> = archs.iter().map(xo).collect();
    let arch_hexes: Vec<String> = archs.iter().map(h32).collect();
    assert_eq!(arch_xos.len(), COMMITTEE_SIZE);

    let scoped_pol = KeyPolicy::of(1, vec![xo(&scoped)]);
    let fb_height = e0_start + 1; // already reached for testing the cold recovery exclusion
    let a_tree = stall::funding_a(
        &secp,
        &xo(&wallet),
        &scoped_pol,
        &xo(&oracle),
        &xo(&pref),
        fb_height,
        &arch_xos,
    );
    let dest = rt.new_spk();
    let val = 50_000u64;

    let spend_a_pref = |mine: bool| -> (OutPoint, String) {
        let op = rt.fund_spk(&a_tree.script_pubkey(), val);
        let mut tx = txbuild::payout(op, &[(val, dest.clone())]);
        let prev = [txbuild::txout(val, a_tree.script_pubkey())];
        let leaf = &a_tree.scripts[stall::PREFERRED_LEAF];
        let d = txbuild::scriptspend_digest(&tx, 0, &prev, leaf);
        tx.input[0].witness = Witness::from_slice(&[
            sign(&pref, &d).to_vec(),
            leaf.to_bytes(),
            a_tree.control(stall::PREFERRED_LEAF).serialize(),
        ]);
        let txid = rt.rpc.package(&tx).expect("broadcast funding_a preferred");
        if mine {
            rt.mine(1);
        }
        (op, txid.to_string())
    };

    let spend_a_fallback = |picks: &[usize]| -> (OutPoint, String) {
        let op = rt.fund_spk(&a_tree.script_pubkey(), val);
        let mut tx = txbuild::payout(op, &[(val, dest.clone())]);
        let prev = [txbuild::txout(val, a_tree.script_pubkey())];
        let leaf = &a_tree.scripts[stall::STALL_LEAF];
        let d = txbuild::scriptspend_digest(&tx, 0, &prev, leaf);
        let mut w = vec![sign(&oracle, &d).to_vec()];
        for i in (0..COMMITTEE_SIZE).rev() {
            w.push(if picks.contains(&i) {
                sign(&archs[i], &d).to_vec()
            } else {
                vec![]
            });
        }
        w.push(leaf.to_bytes());
        w.push(a_tree.control(stall::STALL_LEAF).serialize());
        tx.input[0].witness = Witness::from_slice(&w);
        let txid = rt.rpc.package(&tx).expect("broadcast funding_a fallback");
        rt.mine(1);
        (op, txid.to_string())
    };

    // Epoch E0: 2 confirmed "stall" Preferred spends (0% fallback)
    let (op_e0_p1, tx_e0_p1) = spend_a_pref(true);
    let (op_e0_p2, tx_e0_p2) = spend_a_pref(true);
    let h_e0_p2 = rt.rpc.tx_height(&tx_e0_p2).unwrap();
    assert_eq!(h_e0_p2 / epoch_blocks, e0);

    // Advance into Epoch E1
    while rt.height() < (e0 + 1) * epoch_blocks {
        rt.mine(1);
    }
    let e1 = e0 + 1;

    // Epoch E1: 1 "stall" Preferred + 2 "stall" Fallback (3 of 5 archivists)
    let (op_e1_p1, tx_e1_p1) = spend_a_pref(true);
    let (op_e1_f1, tx_e1_f1) = spend_a_fallback(&[0, 1, 2]);
    let (op_e1_f2, tx_e1_f2) = spend_a_fallback(&[0, 2, 4]);
    assert_eq!(rt.rpc.tx_height(&tx_e1_f2).unwrap() / epoch_blocks, e1);

    // Excluded #1: confirmed recovery spend of funding_a (after(fallback_height))
    let op_recovery = rt.fund_spk(&a_tree.script_pubkey(), val);
    let mut tx_rec: Transaction = txbuild::payout(op_recovery, &[(val, dest.clone())]);
    tx_rec.lock_time = bitcoin::absolute::LockTime::from_height(fb_height).unwrap();
    tx_rec.input[0].sequence = Sequence::ENABLE_LOCKTIME_NO_RBF;
    let prev_a = [txbuild::txout(val, a_tree.script_pubkey())];
    let rec_leaf = &a_tree.scripts[funding_leaf::FALLBACK];
    let rec_d = txbuild::scriptspend_digest(&tx_rec, 0, &prev_a, rec_leaf);
    tx_rec.input[0].witness = Witness::from_slice(&[
        sign(&wallet, &rec_d).to_vec(),
        rec_leaf.to_bytes(),
        a_tree.control(funding_leaf::FALLBACK).serialize(),
    ]);
    let tx_recovery = rt.rpc.package(&tx_rec).expect("broadcast recovery spend").to_string();
    rt.mine(1);

    // Epoch E1: 2-door entry-holding (3 archivists => ceil(3/2) = 2)
    let holders3 = arch_xos[..3].to_vec();
    let holders3_hex = arch_hexes[..3].to_vec();
    let (h_tree, _) = arb::holding_tree_with(&xo(&oracle), Some(&xo(&pref)), &holders3, &xo(&cold)).unwrap();

    // 1 Preferred holding move
    let op_h_pref = rt.fund_spk(&h_tree.script_pubkey(), val);
    let mut h_tx_pref = txbuild::payout(op_h_pref, &[(val, dest.clone())]);
    let prev_h = [txbuild::txout(val, h_tree.script_pubkey())];
    let leaf_hp = &h_tree.scripts[arb::HOLDING_PREFERRED_LEAF];
    let d_hp = txbuild::scriptspend_digest(&h_tx_pref, 0, &prev_h, leaf_hp);
    h_tx_pref.input[0].witness = Witness::from_slice(&[
        sign(&pref, &d_hp).to_vec(),
        leaf_hp.to_bytes(),
        h_tree.control(arb::HOLDING_PREFERRED_LEAF).serialize(),
    ]);
    let tx_h_pref = rt.rpc.package(&h_tx_pref).expect("broadcast holding preferred").to_string();
    rt.mine(1);

    // 1 Fallback holding move (ordinary + 2 of 3 archivists)
    let op_h_fb = rt.fund_spk(&h_tree.script_pubkey(), val);
    let mut h_tx_fb = txbuild::payout(op_h_fb, &[(val, dest.clone())]);
    let prev_h = [txbuild::txout(val, h_tree.script_pubkey())];
    let d_fb = txbuild::scriptspend_digest(&h_tx_fb, 0, &prev_h, &h_tree.scripts[0]);
    let arch_sigs = HashMap::from([
        (arch_xos[0], sign(&archs[0], &d_fb).to_vec()),
        (arch_xos[1], sign(&archs[1], &d_fb).to_vec()),
    ]);
    arb::holding_witness(
        &xo(&oracle),
        Some(&xo(&pref)),
        &holders3,
        &xo(&cold),
        &mut h_tx_fb,
        &sign(&oracle, &d_fb),
        &arch_sigs,
    )
    .unwrap();
    let tx_h_fb = rt.rpc.package(&h_tx_fb).expect("broadcast holding fallback").to_string();
    rt.mine(1);

    // Excluded #2: confirmed legacy one-door entry-holding spend
    let (plain_tree, _) = arb::holding_tree_with(&xo(&oracle), None, &holders3, &xo(&cold)).unwrap();
    let op_legacy = rt.fund_spk(&plain_tree.script_pubkey(), val);
    let mut tx_leg = txbuild::payout(op_legacy, &[(val, dest.clone())]);
    let prev_leg = [txbuild::txout(val, plain_tree.script_pubkey())];
    let d_leg = txbuild::scriptspend_digest(&tx_leg, 0, &prev_leg, &plain_tree.scripts[0]);
    let leg_sigs = HashMap::from([
        (arch_xos[0], sign(&archs[0], &d_leg).to_vec()),
        (arch_xos[1], sign(&archs[1], &d_leg).to_vec()),
    ]);
    arb::holding_witness(&xo(&oracle), None, &holders3, &xo(&cold), &mut tx_leg, &sign(&oracle, &d_leg), &leg_sigs).unwrap();
    let tx_legacy = rt.rpc.package(&tx_leg).expect("broadcast legacy holding").to_string();
    rt.mine(1);

    // Excluded #3: unconfirmed mempool two-door spend (must NOT enter confirmed pool health)
    let (op_mempool, tx_mempool) = spend_a_pref(false);

    assert_eq!(rt.rpc.tx_height(&tx_h_fb).unwrap() / epoch_blocks, e1);

    // Helper to build WatchedTemplate::Stall
    let mk_stall = |op: OutPoint, txid: String| WatchedTemplate::Stall {
        outpoint: op.to_string(),
        spend_txid: txid,
        key_generation: 1,
        wallet_key: h32(&wallet),
        scoped_keys: vec![h32(&scoped)],
        scoped_threshold: 1,
        oracle_key: h32(&oracle),
        preferred_key: h32(&pref),
        fallback_height: fb_height,
        committee: arch_hexes.clone(),
    };

    let now_h = rt.height();
    let two_active: Vec<ArchivistStatus> = arch_hexes
        .iter()
        .enumerate()
        .map(|(i, k)| ArchivistStatus {
            key: k.clone(),
            registered: true,
            bonded: i < 2,
            exited: false,
            suspended: false,
            labor: 100,
            last_available: Some(now_h),
        })
        .collect();
    let three_active: Vec<ArchivistStatus> = arch_hexes
        .iter()
        .enumerate()
        .map(|(i, k)| ArchivistStatus {
            key: k.clone(),
            registered: true,
            bonded: i < 3,
            exited: false,
            suspended: false,
            labor: 100,
            last_available: Some(now_h),
        })
        .collect();

    let data_dir = rt.dir.join("core-data-p02");
    std::fs::create_dir_all(&data_dir).unwrap();
    let watch_path = data_dir.join(WATCH_FILE_NAME);
    let mut watch = PoolHealthWatchFile {
        epoch_blocks: Some(epoch_blocks),
        window_epochs: Some(1),
        backup_doors: bitaid_node::pool_health::BackupDoorInput {
            has_preferred_key: Some(true),
            preferred_quorum_ready: Some(false),
            two_door_output_confirmed: Some(true),
            committee_keys: Some(arch_hexes.clone()),
            committee_threshold: Some(3),
            archivist_statuses: Some(two_active),
            current_height: Some(now_h),
            recovery_fallback_height: Some(now_h + 1000),
        },
        watched: vec![
            mk_stall(op_e0_p1, tx_e0_p1),
            mk_stall(op_e0_p2, tx_e0_p2),
            mk_stall(op_e1_p1, tx_e1_p1),
            mk_stall(op_e1_f1, tx_e1_f1.clone()),
            mk_stall(op_e1_f1, tx_e1_f1), // duplicate outpoint: counted once
            mk_stall(op_e1_f2, tx_e1_f2),
            mk_stall(op_recovery, tx_recovery), // excluded recovery spend
            mk_stall(op_mempool, tx_mempool),   // excluded unconfirmed mempool spend
            WatchedTemplate::EntryHolding {
                outpoint: op_h_pref.to_string(),
                spend_txid: tx_h_pref,
                key_generation: 1,
                oracle_key: h32(&oracle),
                preferred_key: h32(&pref),
                holders: holders3_hex.clone(),
                cold_key: h32(&cold),
            },
            WatchedTemplate::EntryHolding {
                outpoint: op_h_fb.to_string(),
                spend_txid: tx_h_fb,
                key_generation: 1,
                oracle_key: h32(&oracle),
                preferred_key: h32(&pref),
                holders: holders3_hex.clone(),
                cold_key: h32(&cold),
            },
            WatchedTemplate::EntryHolding {
                outpoint: op_legacy.to_string(),
                spend_txid: tx_legacy,
                key_generation: 1,
                oracle_key: h32(&oracle),
                preferred_key: String::new(), // excluded legacy one-door holding
                holders: holders3_hex,
                cold_key: h32(&cold),
            },
        ],
    };
    std::fs::write(&watch_path, serde_json::to_string_pretty(&watch).unwrap()).unwrap();

    // 1. Verify live HTTP GET /api/pool-health
    let (_handle, port, code) = start_core_app(data_dir.clone(), &rt.url);
    let host = format!("127.0.0.1:{port}");
    let (st, body) = raw_http(
        port,
        "GET",
        "/api/pool-health?epoch_blocks=20&window=1",
        &[("Host", &host), ("X-Bitaid-Code", &code)],
        "",
    );
    assert_eq!(st, 200, "body: {body}");
    let rep: PoolHealthReport = serde_json::from_str(&body).unwrap();
    assert!(rep.has_data);
    assert_eq!(rep.total_spends, 7, "expected 7 eligible confirmed spends, got {:?}", rep.rows);
    assert_eq!(rep.rows.len(), 3, "rows: {:?}", rep.rows);

    let r0 = &rep.rows[0];
    assert_eq!((r0.key_generation, r0.epoch, r0.purpose.as_str(), r0.preferred, r0.fallback), (1, e0, "stall", 2, 0));
    assert_eq!(r0.fallback_share, Some(0.0));

    let r_e1_hold = rep.rows.iter().find(|r| r.epoch == e1 && r.purpose == "entry-holding").unwrap();
    assert_eq!((r_e1_hold.preferred, r_e1_hold.fallback, r_e1_hold.sample_size), (1, 1, 2));
    assert!((r_e1_hold.fallback_share.unwrap() - 0.5).abs() < 1e-9);

    let r_e1_stall = rep.rows.iter().find(|r| r.epoch == e1 && r.purpose == "stall").unwrap();
    assert_eq!((r_e1_stall.preferred, r_e1_stall.fallback, r_e1_stall.sample_size), (1, 2, 3));
    assert!((r_e1_stall.fallback_share.unwrap() - (2.0 / 3.0)).abs() < 1e-9);

    assert_eq!(rep.generations.len(), 1);
    assert_eq!(rep.generations[0].trend, "rising");
    assert!(rep.generations[0].insurer_warning);

    // Backup doors: 2 of 5 active + preferred unavailable => stall_exit_unbacked
    assert_eq!(rep.backup_doors.preferred, DoorAvailability::Unavailable);
    assert_eq!(rep.backup_doors.fallback, DoorAvailability::Unavailable);
    assert_eq!(rep.backup_doors.stall_exit_state, "stall_exit_unbacked");
    assert_eq!(rep.backup_doors.stall_exit_label, "Stall exit unbacked");
    assert!(rep.backup_doors.needs_refresh_before_next_alert);
    assert!(rep.backup_doors.ordinary_incident_intact);
    assert_eq!(rep.backup_doors.blocks_until_recovery, Some(1000));

    // 2. Verify CLI `bitaid-node --role pool-health` matches identically
    let bin = env!("CARGO_BIN_EXE_bitaid-node");
    let out = Command::new(bin)
        .args([
            "--role",
            "pool-health",
            "--data-dir",
            data_dir.to_str().unwrap(),
            "--epoch-blocks",
            "20",
            "--window",
            "1",
        ])
        .env("BITAID_RPC", &rt.url)
        .output()
        .expect("run bitaid-node --role pool-health");
    assert!(out.status.success(), "stderr: {}", String::from_utf8_lossy(&out.stderr));
    let cli_rep: PoolHealthReport = serde_json::from_slice(&out.stdout).expect("parse cli json");
    assert_eq!(cli_rep.total_spends, rep.total_spends);
    assert_eq!(cli_rep.rows, rep.rows);
    assert_eq!(cli_rep.backup_doors, rep.backup_doors);
    // CLI stdout must not leak RPC credentials
    let stdout_s = String::from_utf8_lossy(&out.stdout);
    assert!(!stdout_s.contains(&rt.url), "pool-health output must not contain RPC URL");

    // 3. Flip backup doors to 3 of 5 active + preferred ready => both available
    watch.backup_doors.preferred_quorum_ready = Some(true);
    watch.backup_doors.archivist_statuses = Some(three_active);
    std::fs::write(&watch_path, serde_json::to_string_pretty(&watch).unwrap()).unwrap();
    let (st2, body2) = raw_http(
        port,
        "GET",
        "/api/pool-health?epoch_blocks=20&window=1",
        &[("Host", &host), ("X-Bitaid-Code", &code)],
        "",
    );
    assert_eq!(st2, 200);
    let v2: Value = serde_json::from_str(&body2).unwrap();
    assert_eq!(v2["backup_doors"]["preferred"], "available");
    assert_eq!(v2["backup_doors"]["fallback"], "available");
    assert_eq!(v2["backup_doors"]["stall_exit_state"], "available");
    assert_eq!(v2["backup_doors"]["needs_refresh_before_next_alert"], false);
}
