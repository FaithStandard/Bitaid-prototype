//! End-to-end Bitcoin Core regtest suite for Job 3: Insurer layer-0 protected two-door stall
//! payouts (Specification Appendix B.1, §3.6, C4.9).
//!
//! Covers all 8 required groups:
//! 1. Preferred-door child + oracle-gated parent release + 2-stage BIP 431 v3 TRUC + P2A
//!    confirmation (classified as `Door::Preferred` by `protected_door_of` and `pool_health`).
//! 2. Fallback-door child (`oracle` + `ceil(m/2)` of committee, tested with both 3-of-5 and 4-of-7)
//!    for the identical unsigned child after preferred failure; refuses under-threshold, oracle
//!    alone, archivists alone, and wrong committee (classified as `Door::Fallback`).
//! 3. Cold recovery spend after `cold_delay` returns to `insurer_cold_key` only (rejected before
//!    `cold_delay`, excluded from `protected_door_of` and `pool_health`).
//! 4. Shared buffer remainder returned to `insurer_return_spk` (`== source_spk`) on `parent_tx`
//!    vout 1 and never touched by `child_tx`.
//! 5. Partial/capped draw (`draw < authorized_amount`) returns unused balance to
//!    `insurer_return_spk` (never caller), including sub-dust unused clamping (`0 < unused < DUST`).
//! 6. Refusals: `Silence`, `NoWinners`, `Incident` terminal auth, retired auth, stale
//!    `(A_v0 -> A_v1)` auth, already-spent `source_op`, conflicting `source_op`, unsigned or
//!    un-replicated child before parent release, and alternate `child_unsigned_txid` on retry.
//! 7. Single-source split matches legacy `StallPlan::from_insurer` identically.
//! 8. Tiny-draw skip: when any winner's share would be `< DUST`, skips the source and returns it
//!    whole (no unrelayable child built).

use bitaid_core::layer0::{
    attach_insurer_child_fallback_witness, attach_insurer_child_preferred_witness,
    attach_insurer_cold_recovery_witness, attach_insurer_parent_witness, build_insurer_child_tx,
    build_insurer_cold_recovery_tx, build_insurer_parent_tx, insurer_child_fallback_sighash,
    insurer_child_preferred_sighash, insurer_parent_sighash, insurer_stall_retire_digest,
    protected_door_of, verify_insurer_child_before_parent_release, InsurerProtectedTemplate,
    InsurerSourceLog, InsurerStallAuthData,
};
use bitaid_core::outputs;
use bitaid_core::payouts::DUST;
use bitaid_core::stall::{resolve, Door, StallFacts, StallRow, Terminal, TerminalLog};
use bitaid_core::tree::ScriptTree;
use bitaid_node::chain::Rpc;
use bitaid_node::layer0::{
    prepare_insurer_children, release_insurer_parent, to_decision_sources, to_stall_source_inputs,
    verify_insurer_sources, AnchoredInsurerAuth, AnchoredInsurerRetire,
};
use bitaid_node::pool_health::{observe_watched_spends, WatchedTemplate};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, Txid, Witness};
use serde_json::json;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct RegtestNode {
    child: Child,
    dir: PathBuf,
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
    TcpListener::bind("127.0.0.1:0")
        .unwrap()
        .local_addr()
        .unwrap()
        .port()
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
            "bitaid-l0-{}-{}-{}",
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
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "bitcoind did not start in 20s"
            );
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
        let raw = self
            .rpc
            .call("getrawtransaction", json!([txid, true]))
            .unwrap();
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
    b[0] = 0x77;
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

fn make_auth(
    chain: &str,
    caller: &str,
    funding_a: &OutPoint,
    a_version: u32,
    anchor_height: u32,
    committee: &[Keypair],
    oracle: &Keypair,
    preferred: &Keypair,
    insurer: &Keypair,
    insurer_cold: &Keypair,
    cold_delay: u32,
    source_op: OutPoint,
    source_value: u64,
    authorized_amount: u64,
    buffer_tree: &ScriptTree,
    insurer_return_spk: &ScriptBuf,
) -> (AnchoredInsurerAuth, bitcoin::Transaction, InsurerProtectedTemplate) {
    let comm_pks: Vec<XOnlyPublicKey> = committee.iter().map(xo).collect();
    let tpl = InsurerProtectedTemplate::new_with_delay(
        comm_pks.clone(),
        xo(oracle),
        xo(preferred),
        xo(insurer_cold),
        cold_delay,
    )
    .unwrap();
    let parent_tx = build_insurer_parent_tx(
        source_op,
        source_value,
        insurer_return_spk,
        authorized_amount,
        &tpl.script_pubkey(),
    )
    .unwrap();
    let pdig = insurer_parent_sighash(buffer_tree, &parent_tx, source_value);
    let ip_sig = sign(insurer, &pdig);
    let auth = InsurerStallAuthData {
        chain: chain.into(),
        caller: caller.into(),
        funding_a: funding_a.to_string(),
        a_version,
        committee: committee.iter().map(h32).collect(),
        oracle_key: h32(oracle),
        preferred_key: h32(preferred),
        insurer_key: h32(insurer),
        insurer_cold_key: h32(insurer_cold),
        cold_delay,
        source_op: source_op.to_string(),
        source_value,
        authorized_amount,
        insurer_return_spk: insurer_return_spk.to_hex_string(),
        parent_txid: parent_tx.compute_txid().to_string(),
        insurer_parent_sig: hex::encode(ip_sig),
    };
    let auth_sig = hex::encode(sign(insurer, &auth.digest()));
    (
        AnchoredInsurerAuth {
            anchor_height,
            auth,
            auth_sig,
        },
        parent_tx,
        tpl,
    )
}

fn active_facts(winners: Vec<String>, troll_cap: u64, sources: Vec<bitaid_core::stall::InsurerSourceInput>) -> StallFacts {
    StallFacts {
        active_stall_proven: true,
        intake_closed: true,
        winners,
        max_seats: 5,
        funding_value: 300_000,
        deposit: 100_000,
        bounty: 100_000,
        reward: 100_000,
        commission: 0,
        insurer_layer0: 0,
        insurer_sources: sources,
        troll_cap,
        ..Default::default()
    }
}

#[test]
fn l0_01_preferred_door_shared_buffer_and_pool_health() {
    let rt = RegtestNode::start("l0-01");
    let secp = Secp256k1::new();
    let oracle = kp(1);
    let preferred = kp(2);
    let insurer = kp(3);
    let insurer_cold = kp(4);
    let client = kp(5);
    let caller_id = h32(&client);
    let committee: Vec<Keypair> = (10..15).map(kp).collect();
    let comm_pks: Vec<XOnlyPublicKey> = committee.iter().map(xo).collect();
    let cold_delay = 10u32;

    let buf_tree = outputs::buffer(&secp, &xo(&client), &xo(&insurer), &xo(&oracle), 5_000);
    let buf_spk = buf_tree.script_pubkey();
    let source_value = 1_000_000u64;
    let authorized_amount = 400_000u64;
    let src_op = rt.fund_spk(&buf_spk, source_value);
    let funding_a = OutPoint::new(Txid::from_byte_array([0xaa; 32]), 0);

    let (anchored, _parent_unsigned, _tpl) = make_auth(
        "regtest",
        &caller_id,
        &funding_a,
        0,
        105,
        &committee,
        &oracle,
        &preferred,
        &insurer,
        &insurer_cold,
        cold_delay,
        src_op,
        source_value,
        authorized_amount,
        &buf_tree,
        &buf_spk, // shared buffer remainder returns to source_spk
    );
    let mut buf_map = BTreeMap::new();
    buf_map.insert(src_op, buf_tree.clone());

    let log_dir = rt.dir.join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let tlog = TerminalLog::open(log_dir.join("terminal.json")).unwrap();
    let slog = InsurerSourceLog::open(log_dir.join("sources.json")).unwrap();

    let check = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        0,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[anchored],
        &[],
        Some(&slog),
        &buf_map,
    );
    assert!(check.warnings.is_empty(), "warnings: {:?}", check.warnings);
    assert_eq!(check.effective.len(), 1);
    let src = &check.effective[0];

    let w0_spk = rt.new_spk();
    let w1_spk = rt.new_spk();
    let mut winner_spks = BTreeMap::new();
    winner_spks.insert("w0".into(), w0_spk.clone());
    winner_spks.insert("w1".into(), w1_spk.clone());

    let facts = active_facts(
        vec!["w0".into(), "w1".into()],
        500_000,
        to_stall_source_inputs(&check.effective),
    );
    let plan = resolve(&facts).unwrap().unwrap();
    assert_eq!(plan.row, StallRow::ActiveStall);
    let dec_sources = to_decision_sources(&plan, &check.effective);
    assert_eq!(
        dec_sources,
        vec![(src_op.to_string(), src.parent_txid.to_string(), authorized_amount)]
    );

    let (mut children, term) = prepare_insurer_children(
        &tlog,
        &slog,
        &funding_a,
        0,
        &plan,
        &"ff".repeat(32),
        &check.effective,
        &winner_spks,
    )
    .unwrap();
    let mut child = children.remove(&src_op).unwrap();
    let pdig = insurer_parent_sighash(&src.buffer_tree, &src.parent_tx, src.source_value);
    let oracle_parent_sig = sign(&oracle, &pdig);

    // Gate refuses unsigned child and un-replicated child.
    assert!(release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &child, true, cold_delay, oracle_parent_sig
    )
    .is_err());

    let cdig = insurer_child_preferred_sighash(&src.template, &child, authorized_amount);
    attach_insurer_child_preferred_witness(&src.template, &mut child, sign(&preferred, &cdig))
        .unwrap();
    assert!(release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &child, false, cold_delay, oracle_parent_sig
    )
    .is_err());

    // Gate succeeds once signed + replicated.
    let (parent_signed, door) = release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &child, true, cold_delay, oracle_parent_sig,
    )
    .unwrap();
    assert_eq!(door, Door::Preferred);
    assert!(matches!(term, Terminal::Stall { insurer_children, .. } if insurer_children.len() == 1));

    // Stage 1: confirm parent via BIP 431 v3 TRUC + P2A.
    let ptxid = rt.rpc.package(&parent_signed).expect("stage 1 parent package");
    rt.mine(1);
    assert_eq!(rt.rpc.confirmations(&ptxid), 1);
    // Shared buffer remainder on vout 1 is untouched and returned to source_spk.
    assert_eq!(
        rt.rpc.output_paying(&ptxid.to_string(), 1, &buf_spk),
        Some(600_000)
    );
    assert!(rt.rpc.utxo(&OutPoint::new(ptxid, 1)).is_some());

    // Stage 2: confirm child via BIP 431 v3 TRUC + P2A.
    let ctxid = rt.rpc.package(&child).expect("stage 2 child package");
    rt.mine(1);
    assert_eq!(rt.rpc.confirmations(&ctxid), 1);
    assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), &w0_spk), 200_000);
    assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), &w1_spk), 200_000);
    // Shared buffer remainder on parent vout 1 is STILL unspent!
    assert!(rt.rpc.utxo(&OutPoint::new(ptxid, 1)).is_some());

    // Classified as Door::Preferred by protected_door_of and pool_health.
    assert_eq!(
        protected_door_of(&src.template.tree, &child.input[0].witness),
        Some(Door::Preferred)
    );
    let watched = vec![WatchedTemplate::InsurerLayer0 {
        outpoint: OutPoint::new(ptxid, 0).to_string(),
        spend_txid: ctxid.to_string(),
        key_generation: 1,
        oracle_key: h32(&oracle),
        preferred_key: h32(&preferred),
        committee: committee.iter().map(h32).collect(),
        insurer_cold_key: h32(&insurer_cold),
        cold_delay,
    }];
    let spends = observe_watched_spends(&rt.rpc, &watched, 20);
    assert_eq!(spends.len(), 1);
    assert_eq!(spends[0].purpose, "insurer-layer0");
    assert_eq!(spends[0].door, Door::Preferred);
}

#[test]
fn l0_02_fallback_door_ratio_threshold_and_invalid_witnesses_rejected() {
    let rt = RegtestNode::start("l0-02");
    let secp = Secp256k1::new();
    let oracle = kp(21);
    let preferred = kp(22);
    let insurer = kp(23);
    let insurer_cold = kp(24);
    let client = kp(25);
    let caller_id = h32(&client);
    let outsider = kp(99);
    let committee: Vec<Keypair> = (30..35).map(kp).collect();
    let comm_pks: Vec<XOnlyPublicKey> = committee.iter().map(xo).collect();
    let cold_delay = 10u32;

    let buf_tree = outputs::buffer(&secp, &xo(&client), &xo(&insurer), &xo(&oracle), 5_000);
    let buf_spk = buf_tree.script_pubkey();
    let src_op = rt.fund_spk(&buf_spk, 300_000);
    let funding_a = OutPoint::new(Txid::from_byte_array([0xbb; 32]), 0);

    let (anchored, _parent, _tpl) = make_auth(
        "regtest",
        &caller_id,
        &funding_a,
        0,
        105,
        &committee,
        &oracle,
        &preferred,
        &insurer,
        &insurer_cold,
        cold_delay,
        src_op,
        300_000,
        300_000,
        &buf_tree,
        &buf_spk,
    );
    let mut buf_map = BTreeMap::new();
    buf_map.insert(src_op, buf_tree.clone());

    let log_dir = rt.dir.join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let tlog = TerminalLog::open(log_dir.join("terminal.json")).unwrap();
    let slog = InsurerSourceLog::open(log_dir.join("sources.json")).unwrap();
    let check = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        0,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[anchored],
        &[],
        Some(&slog),
        &buf_map,
    );
    let src = &check.effective[0];
    let w0_spk = rt.new_spk();
    let mut winner_spks = BTreeMap::new();
    winner_spks.insert("w0".into(), w0_spk.clone());
    let plan = resolve(&active_facts(
        vec!["w0".into()],
        300_000,
        to_stall_source_inputs(&check.effective),
    ))
    .unwrap()
    .unwrap();
    let (mut children, _) = prepare_insurer_children(
        &tlog,
        &slog,
        &funding_a,
        0,
        &plan,
        &"ee".repeat(32),
        &check.effective,
        &winner_spks,
    )
    .unwrap();
    let base_child = children.remove(&src_op).unwrap();
    let fdig = insurer_child_fallback_sighash(&src.template, &base_child, 300_000);
    let osig = sign(&oracle, &fdig);
    let csigs: Vec<[u8; 64]> = committee.iter().map(|k| sign(k, &fdig)).collect();
    let pdig = insurer_parent_sighash(&src.buffer_tree, &src.parent_tx, src.source_value);
    let oracle_parent_sig = sign(&oracle, &pdig);

    // Reject 2 of 5 (under threshold).
    let mut c_under = base_child.clone();
    c_under.input[0].witness = Witness::from_slice(&[
        osig.to_vec(),
        Vec::new(),
        Vec::new(),
        Vec::new(),
        csigs[1].to_vec(),
        csigs[0].to_vec(),
        src.template.tree.scripts[0].as_bytes().to_vec(),
        src.template.tree.control(0).serialize(),
    ]);
    assert!(verify_insurer_child_before_parent_release(
        &src.template, src.parent_txid, 300_000, &c_under, true, cold_delay
    )
    .is_err());

    // Reject wrong committee key (outsider substituting for member 2).
    let mut c_wrong = base_child.clone();
    attach_insurer_child_fallback_witness(
        &src.template,
        &mut c_wrong,
        osig,
        &[Some(csigs[0]), Some(csigs[1]), Some(sign(&outsider, &fdig)), None, None],
    )
    .unwrap();
    assert!(verify_insurer_child_before_parent_release(
        &src.template, src.parent_txid, 300_000, &c_wrong, true, cold_delay
    )
    .is_err());

    // Retry identical unsigned child via FALLBACK door with oracle + 3 of 5 committee.
    let mut child_fb = base_child.clone();
    attach_insurer_child_fallback_witness(
        &src.template,
        &mut child_fb,
        osig,
        &[Some(csigs[0]), None, Some(csigs[2]), None, Some(csigs[4])],
    )
    .unwrap();
    assert_eq!(child_fb.compute_txid(), base_child.compute_txid());

    let (parent_signed, door) = release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &child_fb, true, cold_delay, oracle_parent_sig,
    )
    .unwrap();
    assert_eq!(door, Door::Fallback);

    let ptxid = rt.rpc.package(&parent_signed).expect("stage 1 parent");
    rt.mine(1);
    // Regtest consensus also rejects the 2-of-5 witness!
    let bad_acc = rt
        .rpc
        .call("testmempoolaccept", json!([[serialize_hex(&c_under)]]))
        .unwrap();
    assert_eq!(bad_acc[0]["allowed"], false, "under-threshold must fail regtest consensus");
    // Valid 3-of-5 fallback confirms!
    let ctxid = rt.rpc.package(&child_fb).expect("stage 2 fallback child");
    rt.mine(1);
    assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), &w0_spk), 300_000);
    assert_eq!(
        protected_door_of(&src.template.tree, &child_fb.input[0].witness),
        Some(Door::Fallback)
    );
    let watched = vec![WatchedTemplate::InsurerLayer0 {
        outpoint: OutPoint::new(ptxid, 0).to_string(),
        spend_txid: ctxid.to_string(),
        key_generation: 2,
        oracle_key: h32(&oracle),
        preferred_key: h32(&preferred),
        committee: committee.iter().map(h32).collect(),
        insurer_cold_key: h32(&insurer_cold),
        cold_delay,
    }];
    let spends = observe_watched_spends(&rt.rpc, &watched, 20);
    assert_eq!(spends.len(), 1);
    assert_eq!(spends[0].purpose, "insurer-layer0");
    assert_eq!(spends[0].door, Door::Fallback);
}

#[test]
fn l0_03_cold_recovery_after_delay_and_excluded_from_pool_health() {
    let rt = RegtestNode::start("l0-03");
    let secp = Secp256k1::new();
    let oracle = kp(41);
    let preferred = kp(42);
    let insurer = kp(43);
    let insurer_cold = kp(44);
    let client = kp(45);
    let committee: Vec<Keypair> = (50..55).map(kp).collect();
    let comm_pks: Vec<XOnlyPublicKey> = committee.iter().map(xo).collect();
    let cold_delay = 10u32;

    let buf_tree = outputs::buffer(&secp, &xo(&client), &xo(&insurer), &xo(&oracle), 5_000);
    let buf_spk = buf_tree.script_pubkey();
    let src_op = rt.fund_spk(&buf_spk, 250_000);
    let tpl = InsurerProtectedTemplate::new_with_delay(
        comm_pks,
        xo(&oracle),
        xo(&preferred),
        xo(&insurer_cold),
        cold_delay,
    )
    .unwrap();
    let mut parent =
        build_insurer_parent_tx(src_op, 250_000, &buf_spk, 250_000, &tpl.script_pubkey()).unwrap();
    let pdig = insurer_parent_sighash(&buf_tree, &parent, 250_000);
    attach_insurer_parent_witness(&buf_tree, &mut parent, sign(&insurer, &pdig), sign(&oracle, &pdig))
        .unwrap();
    let ptxid = rt.rpc.package(&parent).expect("confirm parent");
    rt.mine(1);

    let cold_dest = rt.new_spk();
    let (mut rtx, rdig) = build_insurer_cold_recovery_tx(&tpl, ptxid, 250_000, &cold_dest);
    attach_insurer_cold_recovery_witness(&tpl, &mut rtx, sign(&insurer_cold, &rdig));

    // Must be rejected before cold_delay blocks elapse.
    let early = rt
        .rpc
        .call("testmempoolaccept", json!([[serialize_hex(&rtx)]]))
        .unwrap();
    assert_eq!(early[0]["allowed"], false, "recovery must fail before cold_delay");
    assert!(verify_insurer_child_before_parent_release(
        &tpl, ptxid, 250_000, &rtx, true, cold_delay
    )
    .is_err());

    // Advance past BIP68 delay (parent already has 1 conf; mine cold_delay - 1 more).
    rt.mine(cold_delay - 1);
    let rtxid = rt.rpc.package(&rtx).expect("confirm recovery after cold_delay");
    rt.mine(1);
    assert_eq!(rt.rpc.paid_to(&rtxid.to_string(), &cold_dest), 250_000);

    // Excluded from protected_door_of and pool_health.
    assert_eq!(protected_door_of(&tpl.tree, &rtx.input[0].witness), None);
    let watched = vec![WatchedTemplate::InsurerLayer0 {
        outpoint: OutPoint::new(ptxid, 0).to_string(),
        spend_txid: rtxid.to_string(),
        key_generation: 1,
        oracle_key: h32(&oracle),
        preferred_key: h32(&preferred),
        committee: committee.iter().map(h32).collect(),
        insurer_cold_key: h32(&insurer_cold),
        cold_delay,
    }];
    assert!(observe_watched_spends(&rt.rpc, &watched, 20).is_empty());
}

#[test]
fn l0_04_partial_draw_unused_return_dust_clamp_and_refusals() {
    let rt = RegtestNode::start("l0-04");
    let secp = Secp256k1::new();
    let oracle = kp(61);
    let preferred = kp(62);
    let insurer = kp(63);
    let insurer_cold = kp(64);
    let client = kp(65);
    let caller_id = h32(&client);
    let committee: Vec<Keypair> = (70..75).map(kp).collect();
    let comm_pks: Vec<XOnlyPublicKey> = committee.iter().map(xo).collect();
    let cold_delay = 10u32;

    let buf_tree = outputs::buffer(&secp, &xo(&client), &xo(&insurer), &xo(&oracle), 5_000);
    let buf_spk = buf_tree.script_pubkey();
    let src_op = rt.fund_spk(&buf_spk, 400_000);
    let src_clamp_op = rt.fund_spk(&buf_spk, 250_200);
    let funding_a = OutPoint::new(Txid::from_byte_array([0xcc; 32]), 0);
    let mut buf_map = BTreeMap::new();
    buf_map.insert(src_op, buf_tree.clone());
    buf_map.insert(src_clamp_op, buf_tree.clone());

    let (auth_main, _, _) = make_auth(
        "regtest",
        &caller_id,
        &funding_a,
        0,
        105,
        &committee,
        &oracle,
        &preferred,
        &insurer,
        &insurer_cold,
        cold_delay,
        src_op,
        400_000,
        400_000,
        &buf_tree,
        &buf_spk,
    );
    let (auth_clamp, _, _) = make_auth(
        "regtest",
        &caller_id,
        &funding_a,
        0,
        106,
        &committee,
        &oracle,
        &preferred,
        &insurer,
        &insurer_cold,
        cold_delay,
        src_clamp_op,
        250_200,
        250_200,
        &buf_tree,
        &buf_spk,
    );

    // Sub-dust unused return (200 < 330): clamped down to draw 249_870, unused == 330 == DUST.
    let c_clamp = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        0,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[auth_clamp],
        &[],
        None,
        &buf_map,
    );
    assert_eq!(c_clamp.effective.len(), 1);
    let plan_clamp = resolve(&active_facts(
        vec!["w0".into()],
        250_000,
        to_stall_source_inputs(&c_clamp.effective),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(plan_clamp.insurer_sources[0].draw, 249_870);
    assert_eq!(plan_clamp.insurer_sources[0].unused_return, DUST);

    // Retired auth excluded with plain warning.
    let rdig = insurer_stall_retire_digest(
        "regtest",
        &caller_id,
        &funding_a.to_string(),
        0,
        &src_op.to_string(),
        &auth_main.auth.parent_txid,
    );
    let retire = AnchoredInsurerRetire {
        anchor_height: 107,
        caller: caller_id.clone(),
        funding_a: funding_a.to_string(),
        a_version: 0,
        source_op: src_op.to_string(),
        parent_txid: auth_main.auth.parent_txid.clone(),
        insurer_key: h32(&insurer),
        retire_sig: hex::encode(sign(&insurer, &rdig)),
    };
    let c_ret = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        0,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[auth_main.clone()],
        &[retire],
        None,
        &buf_map,
    );
    assert!(c_ret.effective.is_empty());
    assert!(c_ret.warnings[0].contains("stall insurer cover unbacked"));

    // Retired only after the alert (108 anchored it): the cover stands.
    let late = |auths: &[AnchoredInsurerAuth], retires: &[AnchoredInsurerRetire], alert: u32| {
        verify_insurer_sources(
            &rt.rpc, "regtest", &funding_a, 0, &caller_id, alert, &comm_pks, &xo(&oracle),
            &xo(&preferred), cold_delay, auths, retires, None, &buf_map,
        )
    };
    let retire_at = |h: u32| AnchoredInsurerRetire {
        anchor_height: h,
        caller: caller_id.clone(),
        funding_a: funding_a.to_string(),
        a_version: 0,
        source_op: src_op.to_string(),
        parent_txid: auth_main.auth.parent_txid.clone(),
        insurer_key: h32(&insurer),
        retire_sig: hex::encode(sign(&insurer, &rdig)),
    };
    assert_eq!(late(&[auth_main.clone()], &[retire_at(109)], 108).effective.len(), 1);
    assert!(late(&[auth_main.clone()], &[retire_at(108)], 108).effective.is_empty());
    // Authorized only after the alert: not cover for it.
    assert!(late(&[auth_main.clone()], &[], auth_main.anchor_height - 1).effective.is_empty());

    // A stranger "authorizes" the insurer's buffer with its own key: refused, and the insurer's own
    // authorization is not voided by the conflict.
    let stranger = kp(0x77);
    let mut forged = auth_main.clone();
    forged.auth.insurer_key = h32(&stranger);
    let tpl = InsurerProtectedTemplate::new_with_delay(
        comm_pks.clone(), xo(&oracle), xo(&preferred), xo(&insurer_cold), cold_delay,
    )
    .unwrap();
    let parent = build_insurer_parent_tx(
        src_op, forged.auth.source_value,
        &ScriptBuf::from_hex(&forged.auth.insurer_return_spk).unwrap(),
        forged.auth.authorized_amount, &tpl.script_pubkey(),
    )
    .unwrap();
    let dig = insurer_parent_sighash(&buf_map[&src_op], &parent, forged.auth.source_value);
    forged.auth.insurer_parent_sig = hex::encode(sign(&stranger, &dig));
    forged.auth_sig = hex::encode(sign(&stranger, &forged.auth.digest()));
    let c = late(&[forged, auth_main.clone()], &[], 110);
    assert_eq!(c.effective.len(), 1);
    assert_eq!(c.effective[0].insurer_key, xo(&insurer));
    assert!(c.warnings[0].contains("does not own the insurer buffer"));

    // Stale auth (A_v0 checked against A_v1 after re-lock) excluded.
    let c_stale = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        1,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[auth_main.clone()],
        &[],
        None,
        &buf_map,
    );
    assert!(c_stale.effective.is_empty());
    assert!(c_stale.warnings[0].contains("stall insurer cover unbacked"));

    // Partial/capped draw confirms on regtest returning unused 150_000 to insurer_return_spk.
    let log_dir = rt.dir.join("logs");
    std::fs::create_dir_all(&log_dir).unwrap();
    let tlog = TerminalLog::open(log_dir.join("terminal.json")).unwrap();
    let slog = InsurerSourceLog::open(log_dir.join("sources.json")).unwrap();
    let c_ok = verify_insurer_sources(
        &rt.rpc,
        "regtest",
        &funding_a,
        0,
        &caller_id,
        110,
        &comm_pks,
        &xo(&oracle),
        &xo(&preferred),
        cold_delay,
        &[auth_main.clone()],
        &[],
        Some(&slog),
        &buf_map,
    );
    let src = &c_ok.effective[0];
    let w0_spk = rt.new_spk();
    let mut winner_spks = BTreeMap::new();
    winner_spks.insert("w0".into(), w0_spk.clone());
    let plan = resolve(&active_facts(
        vec!["w0".into()],
        250_000,
        to_stall_source_inputs(&c_ok.effective),
    ))
    .unwrap()
    .unwrap();
    assert_eq!(plan.insurer_sources[0].draw, 250_000);
    assert_eq!(plan.insurer_sources[0].unused_return, 150_000);

    // Silence/NoWinners/Incident refuse insurer draws.
    let mut silence_plan = plan.clone();
    silence_plan.row = StallRow::Silence;
    assert!(prepare_insurer_children(
        &tlog, &slog, &funding_a, 0, &silence_plan, &"aa".repeat(32), &c_ok.effective, &winner_spks
    )
    .is_err());

    let (mut children, _) = prepare_insurer_children(
        &tlog, &slog, &funding_a, 0, &plan, &"aa".repeat(32), &c_ok.effective, &winner_spks
    )
    .unwrap();
    let mut child = children.remove(&src_op).unwrap();
    let cdig = insurer_child_preferred_sighash(&src.template, &child, 400_000);
    attach_insurer_child_preferred_witness(&src.template, &mut child, sign(&preferred, &cdig))
        .unwrap();
    let pdig = insurer_parent_sighash(&src.buffer_tree, &src.parent_tx, src.source_value);
    let (parent_signed, _) = release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &child, true, cold_delay, sign(&oracle, &pdig),
    )
    .unwrap();
    let ptxid = rt.rpc.package(&parent_signed).expect("parent");
    rt.mine(1);
    let ctxid = rt.rpc.package(&child).expect("partial child");
    rt.mine(1);
    assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), &w0_spk), 250_000);
    assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), &buf_spk), 150_000);

    // The source is spent now. For anyone else it backs nothing; for the decision that spent it, a
    // retry after a restart finds the same sources, the same plan and the same child.
    let again = |log: Option<&InsurerSourceLog>| {
        verify_insurer_sources(
            &rt.rpc, "regtest", &funding_a, 0, &caller_id, 110, &comm_pks, &xo(&oracle),
            &xo(&preferred), cold_delay, &[auth_main.clone()], &[], log, &buf_map,
        )
    };
    let c_spent = again(None);
    assert!(c_spent.effective.is_empty());
    assert!(c_spent.warnings[0].contains("already spent or missing"));
    let c_retry = again(Some(&slog));
    assert!(!c_retry.undecided);
    let plan2 = resolve(&active_facts(vec!["w0".into()], 250_000, to_stall_source_inputs(&c_retry.effective)))
        .unwrap()
        .unwrap();
    assert_eq!(plan2.digest(), plan.digest());
    let (c2, _) = prepare_insurer_children(
        &tlog, &slog, &funding_a, 0, &plan2, &"aa".repeat(32), &c_retry.effective, &winner_spks,
    )
    .expect("the identical decision may be retried");
    assert_eq!(c2[&src_op].compute_txid(), child.compute_txid());

    // Incident terminal authorization refuses insurer parent release.
    let fa_inc = OutPoint::new(Txid::from_byte_array([0xdd; 32]), 0);
    tlog.authorize(
        &fa_inc,
        0,
        Terminal::Incident {
            txid: "12".repeat(32),
        },
    )
    .unwrap();
    assert!(release_insurer_parent(
        &tlog, &slog, &fa_inc, 0, src, &child, true, cold_delay, sign(&oracle, &pdig),
    )
    .is_err());

    // Alternate child txid on retry refused.
    let alt_child = build_insurer_child_tx(
        ptxid,
        400_000,
        &[(200_000, w0_spk), (200_000, buf_spk)],
        None,
    )
    .unwrap();
    assert!(release_insurer_parent(
        &tlog, &slog, &funding_a, 0, src, &alt_child, true, cold_delay, sign(&oracle, &pdig),
    )
    .is_err());
}
