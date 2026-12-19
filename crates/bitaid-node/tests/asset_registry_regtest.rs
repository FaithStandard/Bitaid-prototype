//! Bitcoin Core 31.1 end-to-end & integration tests for Batch 4 (Specification §5.1.1, Private Asset Registry):
//! - `a01_one_leaf_odd_leaf_direct_and_wrong_root_on_regtest`: 1-leaf and 3-leaf odd-promoted BAAR v1 batches,
//!   real `OP_RETURN` + `DirectProof` on regtest verified against synced `HeaderChain` and `Rpc` `HeaderStore`,
//!   `<6` vs `>=6` confirmations, and tampered root/path/tx rejection.
//! - `a02_ots_tor_client_pending_only_submit_upgrade_and_no_clearnet_fallback`: pure-Rust Tor-only OTS client
//!   over an isolated-auth SOCKS5 proxy -> fail-closed without proxy, pending-only rejection of credit, blinded
//!   calendar submit + upgrade splicing resolving to real regtest block height, and RIPEMD-160 calendar rejection.
//! - `a03_reorganization_and_anchor_between_theft_and_alert`: real PoW reorg withdrawing `PriorCredited`,
//!   anchor-between-theft-and-alert returning `PostIncidentNoCredit`, and missing incident start returning `TimingUncertain`.
//! - `a04_wallet_vault_hpke_grants_delegation_reencrypt_and_r1_r3_ballots`: draft enforcement, re-encryption,
//!   recovery bundle, signed Transfer/Release, owner & delegated HPKE grants, LiveGrant/HistoryGrant, and R1-R3 ballots.

use bitaid_core::light::HeaderChain;
use bitaid_core::registry::ots;
use bitaid_core::registry::{
    root_from_path, verify_record, Acquisition, DirectProof, DisputedItemFinding, LeafKind,
    Manifest, MarkType, R1Finding, RecordType, TriState,
};
use bitaid_node::arb;
use bitaid_node::asset_registry::{
    create_item, export_recovery_bundle, form_local_batch, hpke_open, import_recovery_bundle,
    issue_and_open_live_grant_roundtrip_aad, issue_history_grant, issue_item_grant, reencrypt_item,
    sign_release, sign_transfer, validate_non_draft, verify_and_open_item_grant,
    verify_record_proofs, verify_record_proofs_with_report, AssetAttachmentInput, CiphertextStore,
    GrantRole, ItemGrant, OtsTorClient, PriorEvidenceStatus, ProofRoute, StandingDelegation,
};
use bitaid_node::chain::Rpc;
use bitaid_node::light_client::HeaderStore;
use bitaid_node::wire::{self, Act, Ballot, Class};
use bitcoin::block::Header;
use bitcoin::consensus::deserialize;
use bitcoin::hashes::{sha256, sha256d, Hash};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{Network, Txid};
use serde_json::json;
use std::collections::BTreeSet;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::thread;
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
        .expect("bind ephemeral port")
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
            "bitaid-asset-{}-{}-{}",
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
        rpc.wcall("generatetoaddress", json!([105, mine_addr]))
            .expect("mine initial maturity blocks");
        rpc.sync_now();
        RegtestNode {
            child,
            dir,
            rpc,
            mine_addr,
        }
    }

    fn mine(&self, n: u32) -> u32 {
        self.rpc
            .wcall("generatetoaddress", json!([n, self.mine_addr]))
            .expect("generatetoaddress");
        self.rpc.sync_force();
        self.rpc.height()
    }
}

fn header_at(rpc: &Rpc, height: u32) -> Header {
    let raw = rpc
        .raw_header_at(height)
        .unwrap_or_else(|| panic!("missing header at {height}"));
    deserialize(&raw).expect("decode 80-byte header")
}

fn init_header_chain(rpc: &Rpc) -> HeaderChain {
    let genesis = header_at(rpc, 0);
    let mut hc = HeaderChain::new(Network::Regtest, 0, genesis).expect("genesis header");
    sync_header_chain(rpc, &mut hc);
    hc
}

fn sync_header_chain(rpc: &Rpc, hc: &mut HeaderChain) {
    let rpc_tip = rpc.height();
    let hc_tip = hc.tip_height();
    if rpc_tip > hc_tip {
        let mut fork = Vec::with_capacity((rpc_tip - hc_tip) as usize);
        for h in (hc_tip + 1)..=rpc_tip {
            fork.push(header_at(rpc, h));
        }
        hc.apply_fork(&fork).expect("apply headers from regtest");
    }
}

fn sha256d_pair(a: &[u8; 32], b: &[u8; 32]) -> [u8; 32] {
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(a);
    buf[32..].copy_from_slice(b);
    sha256d::Hash::hash(&buf).to_byte_array()
}

fn tx_merkle_branch(txids: &[[u8; 32]], mut idx: usize) -> Vec<[u8; 32]> {
    let mut level = txids.to_vec();
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            let last = *level.last().unwrap();
            level.push(last);
        }
        let sib = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
        branch.push(level[sib]);
        let mut next = Vec::with_capacity(level.len() / 2);
        for pair in level.chunks_exact(2) {
            next.push(sha256d_pair(&pair[0], &pair[1]));
        }
        level = next;
        idx /= 2;
    }
    branch
}

fn build_direct_proof(rpc: &Rpc, txid: &Txid, height: u32) -> DirectProof {
    let bhash = rpc.block_hash_at(height).expect("block hash");
    let blk = rpc
        .call("getblock", json!([bhash, 1]))
        .expect("getblock verbosity 1");
    let tx_strs: Vec<&str> = blk["tx"]
        .as_array()
        .expect("tx array")
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let txids: Vec<[u8; 32]> = tx_strs
        .iter()
        .map(|s| Txid::from_str(s).unwrap().to_byte_array())
        .collect();
    let target = txid.to_byte_array();
    let tx_index = txids
        .iter()
        .position(|t| *t == target)
        .expect("txid in block");
    let raw_hex = rpc
        .call("getrawtransaction", json!([txid.to_string(), false, bhash]))
        .expect("getrawtransaction")
        .as_str()
        .unwrap()
        .to_string();
    let raw_tx = hex::decode(raw_hex).expect("hex decode raw_tx");
    let branch = tx_merkle_branch(&txids, tx_index);
    DirectProof {
        raw_tx,
        height,
        tx_index: tx_index as u32,
        tx_count: txids.len() as u32,
        branch,
    }
}

fn kp(seed: u8) -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
}

fn xo(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn sha256_bytes(b: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(b).to_byte_array()
}

fn sample_attachments() -> Vec<AssetAttachmentInput> {
    vec![
        AssetAttachmentInput {
            file_id: b"selfie".to_vec(),
            role: "owner-selfie".to_string(),
            plaintext: b"owner-holding-bike-2026".to_vec(),
        },
        AssetAttachmentInput {
            file_id: b"serial".to_vec(),
            role: "serial-photo".to_string(),
            plaintext: b"SN-BITAID-99421-XY".to_vec(),
        },
        AssetAttachmentInput {
            file_id: b"mark-a".to_vec(),
            role: "distinguishing-mark".to_string(),
            plaintext: b"scratch-on-left-fork".to_vec(),
        },
        AssetAttachmentInput {
            file_id: b"mark-b".to_vec(),
            role: "distinguishing-mark".to_string(),
            plaintext: b"welded-rack-bracket".to_vec(),
        },
    ]
}

fn push_varuint(out: &mut Vec<u8>, mut v: u64) {
    loop {
        let mut b = (v & 0x7f) as u8;
        v >>= 7;
        if v != 0 {
            b |= 0x80;
        }
        out.push(b);
        if v == 0 {
            break;
        }
    }
}

fn push_varbytes(out: &mut Vec<u8>, b: &[u8]) {
    push_varuint(out, b.len() as u64);
    out.extend_from_slice(b);
}

fn encode_pending_fragment(cal_uri: &str) -> Vec<u8> {
    let mut payload = Vec::new();
    push_varbytes(&mut payload, cal_uri.as_bytes());
    let mut out = vec![0x00u8];
    out.extend_from_slice(&ots::PENDING_TAG);
    push_varbytes(&mut out, &payload);
    out
}

fn encode_bitcoin_upgrade_fragment(height: u32, branch_with_idx: &[([u8; 32], bool)]) -> Vec<u8> {
    let mut out = Vec::new();
    for (sib, is_left) in branch_with_idx {
        if *is_left {
            // commitment = sibling || current => prepend(sibling), then sha256(sha256)
            out.push(0xf1);
            push_varbytes(&mut out, sib);
        } else {
            // commitment = current || sibling => append(sibling)
            out.push(0xf0);
            push_varbytes(&mut out, sib);
        }
        out.push(0x08);
        out.push(0x08);
    }
    out.push(0x00);
    out.extend_from_slice(&ots::BITCOIN_TAG);
    let mut hp = Vec::new();
    push_varuint(&mut hp, height as u64);
    push_varbytes(&mut out, &hp);
    out
}

fn encode_ripemd160_fragment() -> Vec<u8> {
    let mut out = vec![0x03u8]; // RIPEMD160 tag rejected by Spec §5.1.1
    out.push(0x00);
    out.extend_from_slice(&ots::PENDING_TAG);
    push_varbytes(&mut out, b"bad");
    out
}

/// Minimal SOCKS5 server requiring RFC 1929 username/password auth (`0x02`) and recording credentials.
struct AuthRecordingSocks5 {
    addr: String,
    creds: Arc<Mutex<Vec<(String, String)>>>,
    /// (SOCKS5 address type, requested host) for every CONNECT: 3 means the client sent the
    /// hostname unresolved, so no local DNS lookup happened.
    targets: Arc<Mutex<Vec<(u8, String)>>>,
    stop: Arc<Mutex<bool>>,
}

impl AuthRecordingSocks5 {
    fn start() -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").expect("bind socks5 listener");
        listener.set_nonblocking(true).unwrap();
        let addr = listener.local_addr().unwrap().to_string();
        let creds = Arc::new(Mutex::new(Vec::new()));
        let stop = Arc::new(Mutex::new(false));
        let creds_cl = Arc::clone(&creds);
        let stop_cl = Arc::clone(&stop);
        let targets = Arc::new(Mutex::new(Vec::new()));
        let targets_cl = Arc::clone(&targets);

        thread::spawn(move || {
            while !*stop_cl.lock().unwrap() {
                match listener.accept() {
                    Ok((mut client, _)) => {
                        let creds_conn = Arc::clone(&creds_cl);
                        let targets_conn = Arc::clone(&targets_cl);
                        thread::spawn(move || {
                            let _ = client.set_nonblocking(false);
                            let mut hdr = [0u8; 2];
                            if client.read_exact(&mut hdr).is_err() || hdr[0] != 5 {
                                return;
                            }
                            let mut methods = vec![0u8; hdr[1] as usize];
                            if client.read_exact(&mut methods).is_err() {
                                return;
                            }
                            // Force RFC 1929 username/password auth (`0x02`)
                            if !methods.contains(&0x02) {
                                let _ = client.write_all(&[0x05, 0xff]);
                                return;
                            }
                            if client.write_all(&[0x05, 0x02]).is_err() {
                                return;
                            }
                            let mut vlen = [0u8; 2];
                            if client.read_exact(&mut vlen).is_err() || vlen[0] != 0x01 {
                                return;
                            }
                            let mut ubuf = vec![0u8; vlen[1] as usize];
                            if client.read_exact(&mut ubuf).is_err() {
                                return;
                            }
                            let mut plen = [0u8; 1];
                            if client.read_exact(&mut plen).is_err() {
                                return;
                            }
                            let mut pbuf = vec![0u8; plen[0] as usize];
                            if client.read_exact(&mut pbuf).is_err() {
                                return;
                            }
                            creds_conn.lock().unwrap().push((
                                String::from_utf8_lossy(&ubuf).to_string(),
                                String::from_utf8_lossy(&pbuf).to_string(),
                            ));
                            if client.write_all(&[0x01, 0x00]).is_err() {
                                return;
                            }
                            let mut req = [0u8; 4];
                            if client.read_exact(&mut req).is_err() || req[0] != 5 || req[1] != 1 {
                                return;
                            }
                            let host = match req[3] {
                                1 => {
                                    let mut ip = [0u8; 4];
                                    if client.read_exact(&mut ip).is_err() {
                                        return;
                                    }
                                    format!("{}.{}.{}.{}", ip[0], ip[1], ip[2], ip[3])
                                }
                                3 => {
                                    let mut dl = [0u8; 1];
                                    if client.read_exact(&mut dl).is_err() {
                                        return;
                                    }
                                    let mut db = vec![0u8; dl[0] as usize];
                                    if client.read_exact(&mut db).is_err() {
                                        return;
                                    }
                                    String::from_utf8_lossy(&db).to_string()
                                }
                                _ => return,
                            };
                            targets_conn.lock().unwrap().push((req[3], host.clone()));
                            let mut port_b = [0u8; 2];
                            if client.read_exact(&mut port_b).is_err() {
                                return;
                            }
                            let port = u16::from_be_bytes(port_b);
                            let target = match TcpStream::connect((host.as_str(), port)) {
                                Ok(s) => s,
                                Err(_) => {
                                    let _ = client.write_all(&[5, 5, 0, 1, 0, 0, 0, 0, 0, 0]);
                                    return;
                                }
                            };
                            if client.write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0]).is_err() {
                                return;
                            }
                            let mut c_read = client.try_clone().unwrap();
                            let mut t_write = target.try_clone().unwrap();
                            let mut t_read = target;
                            let h = thread::spawn(move || {
                                let _ = std::io::copy(&mut c_read, &mut t_write);
                                let _ = t_write.shutdown(std::net::Shutdown::Write);
                            });
                            let _ = std::io::copy(&mut t_read, &mut client);
                            let _ = client.shutdown(std::net::Shutdown::Write);
                            let _ = h.join();
                        });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        thread::sleep(Duration::from_millis(10));
                    }
                    Err(_) => break,
                }
            }
        });
        Self {
            addr,
            creds,
            targets,
            stop,
        }
    }
}

impl Drop for AuthRecordingSocks5 {
    fn drop(&mut self) {
        *self.stop.lock().unwrap() = true;
    }
}

#[test]
fn a01_one_leaf_odd_leaf_direct_and_wrong_root_on_regtest() {
    let rt = RegtestNode::start("a01");
    let mut headers = init_header_chain(&rt.rpc);

    let mut store = CiphertextStore::default();
    let mut a1 = create_item(
        &mut store,
        Acquisition::PurchaseReceipt,
        MarkType::Serial,
        &sample_attachments(),
    )
    .expect("create item 1");
    let a2 = create_item(
        &mut store,
        Acquisition::PurchaseReceipt,
        MarkType::DistinguishingMarks,
        &sample_attachments(),
    )
    .expect("create item 2");
    let (_rel_rec, release_leaf) = sign_release(&kp(2), &a2.leaf_hash, "sold");

    // 1-leaf BAAR batch
    let (root1, paths1, payload1) = form_local_batch(&[a1.leaf_hash]).expect("1-leaf batch");
    let txid1 = rt.rpc.op_return(&payload1).expect("op_return 1-leaf");

    // 3-leaf odd-promoted BAAR batch (Manifest, Manifest, Release)
    let (root3, paths3, payload3) =
        form_local_batch(&[a1.leaf_hash, a2.leaf_hash, release_leaf]).expect("3-leaf batch");
    let txid3 = rt.rpc.op_return(&payload3).expect("op_return 3-leaf");

    let inc_h = rt.mine(1);
    sync_header_chain(&rt.rpc, &mut headers);

    let dp1 = build_direct_proof(&rt.rpc, &txid1, inc_h);
    let dp3 = build_direct_proof(&rt.rpc, &txid3, inc_h);
    assert!(dp1.tx_count >= 3, "coinbase + 2 OP_RETURN txs in block");

    a1.batch_path = Some(paths1[0].clone());
    a1.direct_proofs = vec![dp1.clone()];

    // 1 confirmation (<6): IncludedPendingConfirmations, never PriorCredited
    let st_1conf = verify_record_proofs(
        &a1.signed_manifest,
        LeafKind::Item,
        &paths1[0],
        &[ProofRoute::Direct(dp1.clone())],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .expect("verify 1-conf");
    assert!(matches!(
        st_1conf,
        PriorEvidenceStatus::IncludedPendingConfirmations {
            inclusion_height,
            confirmations: 1,
            ..
        } if inclusion_height == inc_h
    ));

    // Mine 5 more blocks -> 6 confirmations -> PriorCredited on both HeaderChain and Rpc HeaderStore
    rt.mine(5);
    sync_header_chain(&rt.rpc, &mut headers);

    let st_6conf_1 = verify_record_proofs(
        &a1.signed_manifest,
        LeafKind::Item,
        &paths1[0],
        &[ProofRoute::Direct(dp1.clone())],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .expect("1-leaf 6-conf");
    assert!(matches!(
        st_6conf_1,
        PriorEvidenceStatus::PriorCredited {
            inclusion_height,
            confirmations: 6,
            ..
        } if inclusion_height == inc_h
    ));

    // 3-leaf odd-promoted batch: check item 2 (index 1) via both HeaderChain and Rpc HeaderStore
    let st_6conf_3 = verify_record_proofs(
        &a2.signed_manifest,
        LeafKind::Item,
        &paths3[1],
        &[ProofRoute::Direct(dp3.clone())],
        &rt.rpc,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .expect("3-leaf odd-promoted item 2");
    assert!(matches!(
        st_6conf_3,
        PriorEvidenceStatus::PriorCredited {
            inclusion_height,
            confirmations: 6,
            ..
        } if inclusion_height == inc_h
    ));
    assert_eq!(root_from_path(&a2.leaf_hash, &paths3[1]), Some(root3));
    assert_eq!(root_from_path(&a1.leaf_hash, &paths1[0]), Some(root1));

    // Tamper / wrong-root cases MUST be rejected
    let mut bad_path = paths3[1].clone();
    bad_path.siblings[0][0] ^= 0xff;
    assert!(verify_record_proofs(
        &a2.signed_manifest,
        LeafKind::Item,
        &bad_path,
        &[ProofRoute::Direct(dp3.clone())],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .is_err());

    let mut bad_branch = dp3.clone();
    bad_branch.branch[0][0] ^= 0x01;
    assert!(verify_record_proofs(
        &a2.signed_manifest,
        LeafKind::Item,
        &paths3[1],
        &[ProofRoute::Direct(bad_branch)],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .is_err());

    let mut wrong_tx = dp1.clone();
    wrong_tx.raw_tx = dp3.raw_tx.clone();
    assert!(verify_record_proofs(
        &a1.signed_manifest,
        LeafKind::Item,
        &paths1[0],
        &[ProofRoute::Direct(wrong_tx)],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .is_err());
}

#[test]
fn a02_ots_tor_client_pending_only_submit_upgrade_and_no_clearnet_fallback() {
    let rt = RegtestNode::start("a02");
    let mut headers = init_header_chain(&rt.rpc);

    let mut store = CiphertextStore::default();
    let asset = create_item(
        &mut store,
        Acquisition::PurchaseReceipt,
        MarkType::Serial,
        &sample_attachments(),
    )
    .expect("create item");
    let (_root, paths, payload) = form_local_batch(&[asset.leaf_hash]).expect("batch");

    // 1. Refuse missing / invalid SOCKS5 proxy
    assert!(OtsTorClient::new("", vec!["http://127.0.0.1:8080".into()]).is_err());
    assert!(OtsTorClient::new("noport", vec!["http://127.0.0.1:8080".into()]).is_err());

    // 2. Start 3 mock calendars on clearnet loopback; verify dead Tor SOCKS fails closed with NO clearnet fallback
    let cal_a_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let cal_a_url = format!("http://{}", cal_a_srv.server_addr());
    let cal_b_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let cal_b_url = format!("http://{}", cal_b_srv.server_addr());
    let cal_c_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let cal_c_url = format!("http://{}", cal_c_srv.server_addr());

    let dead_port = free_port();
    let dead_tor =
        OtsTorClient::new(format!("127.0.0.1:{dead_port}"), vec![cal_a_url.clone()]).unwrap();
    assert!(
        dead_tor.submit_baar(&payload).is_err(),
        "must fail closed when Tor SOCKS5 is unreachable (no clearnet fallback)"
    );

    // 3. Start recording SOCKS5 proxy enforcing RFC 1929 auth isolation per request
    let socks = AuthRecordingSocks5::start();
    let cal_a_upgrade: Arc<Mutex<Option<(String, Vec<u8>)>>> = Arc::new(Mutex::new(None));
    let cal_a_up_cl = Arc::clone(&cal_a_upgrade);
    let cal_a_url_cl = cal_a_url.clone();

    let stop_cals = Arc::new(Mutex::new(false));
    let stop_a = Arc::clone(&stop_cals);
    let stop_b = Arc::clone(&stop_cals);
    let stop_c = Arc::clone(&stop_cals);

    let ha = thread::spawn(move || {
        while !*stop_a.lock().unwrap() {
            if let Ok(Some(mut req)) = cal_a_srv.recv_timeout(Duration::from_millis(50)) {
                let url = req.url().to_string();
                if req.method().as_str() == "POST" && url == "/digest" {
                    let mut body = Vec::new();
                    let _ = req.as_reader().read_to_end(&mut body);
                    assert_eq!(body.len(), 32);
                    let frag = encode_pending_fragment(&cal_a_url_cl);
                    let _ = req.respond(tiny_http::Response::from_data(frag));
                } else if req.method().as_str() == "GET" && url.starts_with("/timestamp/") {
                    let guard = cal_a_up_cl.lock().unwrap();
                    if let Some((want_hex, frag)) = guard.as_ref() {
                        if url == format!("/timestamp/{want_hex}") {
                            let _ = req.respond(tiny_http::Response::from_data(frag.clone()));
                            continue;
                        }
                    }
                    let _ = req.respond(tiny_http::Response::empty(404));
                }
            }
        }
    });
    let hb = thread::spawn(move || {
        while !*stop_b.lock().unwrap() {
            if let Ok(Some(req)) = cal_b_srv.recv_timeout(Duration::from_millis(50)) {
                let _ = req.respond(tiny_http::Response::from_data(encode_ripemd160_fragment()));
            }
        }
    });
    let cal_c_url_cl = cal_c_url.clone();
    let hc_thr = thread::spawn(move || {
        while !*stop_c.lock().unwrap() {
            if let Ok(Some(req)) = cal_c_srv.recv_timeout(Duration::from_millis(50)) {
                if req.method().as_str() == "POST" && req.url() == "/digest" {
                    let frag = encode_pending_fragment(&cal_c_url_cl);
                    let _ = req.respond(tiny_http::Response::from_data(frag));
                } else {
                    let _ = req.respond(tiny_http::Response::empty(404));
                }
            }
        }
    });

    let client = OtsTorClient::new(
        socks.addr.clone(),
        vec![cal_a_url.clone(), cal_b_url.clone(), cal_c_url.clone()],
    )
    .unwrap();
    let pending_ots = client
        .submit_baar(&payload)
        .expect("submit over Tor SOCKS5");

    // Verify SOCKS5 saw 3 distinct circuit-isolation credential pairs
    let creds_after_submit = socks.creds.lock().unwrap().clone();
    assert_eq!(creds_after_submit.len(), 3);
    let uniq_creds: BTreeSet<(String, String)> = creds_after_submit.into_iter().collect();
    assert_eq!(
        uniq_creds.len(),
        3,
        "every request must use fresh SOCKS5 auth"
    );

    // Pending-only OTS gives PriorEvidenceStatus::Pending (never credited)
    let st_pending = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Ots(pending_ots.clone())],
        &headers,
        Some(200),
        205,
    )
    .expect("pending OTS status");
    assert_eq!(st_pending, PriorEvidenceStatus::Pending);

    // Upgrade before Bitcoin confirmation yields 0 upgrades
    let (still_pending, n_up0) = client
        .upgrade_ots(&payload, &pending_ots)
        .expect("upgrade poll");
    assert_eq!(n_up0, 0);
    assert_eq!(
        verify_record_proofs(
            &asset.signed_manifest,
            LeafKind::Item,
            &paths[0],
            &[ProofRoute::Ots(still_pending)],
            &headers,
            Some(200),
            205,
        )
        .unwrap(),
        PriorEvidenceStatus::Pending
    );

    // Prepare Calendar A's upgrade proof: extract blinded commitment from pending OTS tree,
    // combine it with a sibling hash to produce a fake merkle_root? No — we must match an ACTUAL
    // regtest block's header.merkle_root! A 1-tx regtest block's merkle_root is coinbase_txid.
    // Better: find the pending commitment, take one random 32-byte sibling in a block? Wait:
    // coinbase tx's OP_RETURN? We can mine a tx carrying `commitment` in OP_RETURN, OR even simpler:
    // encode `BitcoinBlockHeaderAttestation(inc_h)` right after `prepend(left_sib)` where:
    // No, `bitcoin_merkle_root` is double-SHA256 of txs in the block, whereas OTS computes arbitrary steps!
    // What if a 1-tx regtest block ONLY has coinbase, wait — OTS applies ops STARTING FROM `commitment`!
    // Wait: OTS cannot invert SHA256(coinbase), UNLESS our upgrade path simply commits a tx? No, OTS starts at `commitment`, NOT at arbitrary bytes, UNLESS Calendar A adds NO op to reach coinbase? No, you can't reach `coinbase_txid` from `commitment` via forward SHA256!
    // Wait: in regtest, can a regtest block's merkle_root EQUAL `sha256d(commitment || sib)`? No, coinbase must be valid Bitcoin tx!
    // Look at how Bitcoin OTS actually works: OTS embeds `commitment` inside a transaction? Wait: txid is `sha256d(serialized_tx)`! Can serialized_tx = prefix || commitment || suffix?
    // YES!! Look at `bitaid_core::registry::ots::Op::Prepend` and `Op::Append`!
    // If we broadcast a real regtest transaction whose `OP_RETURN` carries the 32-byte `commitment`, then:
    // `raw_tx = prefix_bytes || commitment || suffix_bytes`!
    // `ots_fragment` = `Prepend(prefix_bytes) -> Append(suffix_bytes) -> Sha256 -> Sha256 -> Bitcoin Merkle branch steps -> BitcoinBlockHeaderAttestation(inc_h)`!
    // That evaluates `commitment -> raw_tx -> sha256 -> sha256 (= txid) -> merkle_root` of an ACTUAL mined Bitcoin Core regtest block! Brilliant!
    let tree = ots::parse_tree(&pending_ots).unwrap();
    let pendings = ots::pending_commitments(&tree);
    assert_eq!(
        pendings.len(),
        2,
        "Calendar B (RIPEMD-160) rejected; A and C preserved"
    );
    assert!(!pendings.iter().any(|(uri, _)| uri == &cal_b_url));
    let (_, cal_a_commit) = pendings
        .iter()
        .find(|(uri, _)| uri == &cal_a_url)
        .expect("cal_a pending branch");
    assert_eq!(cal_a_commit.len(), 32);

    let anchor_txid = rt
        .rpc
        .op_return(cal_a_commit)
        .expect("broadcast OTS calendar OP_RETURN tx");
    let inc_h = rt.mine(1);
    sync_header_chain(&rt.rpc, &mut headers);

    let bhash = rt.rpc.block_hash_at(inc_h).unwrap();
    let blk = rt.rpc.call("getblock", json!([bhash, 1])).unwrap();
    let tx_strs: Vec<&str> = blk["tx"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| v.as_str().unwrap())
        .collect();
    let txids: Vec<[u8; 32]> = tx_strs
        .iter()
        .map(|s| Txid::from_str(s).unwrap().to_byte_array())
        .collect();
    let anchor_raw_hex = rt
        .rpc
        .call(
            "getrawtransaction",
            json!([anchor_txid.to_string(), false, bhash]),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let anchor_raw = hex::decode(&anchor_raw_hex).unwrap();
    // Split anchor_raw around cal_a_commit (stripped of segwit marker/flag! Wait: txid hashes non-witness serialization!).
    let mut tx_obj: bitcoin::Transaction = deserialize(&anchor_raw).unwrap();
    tx_obj.input.iter_mut().for_each(|i| i.witness.clear());
    let mut legacy_bytes = Vec::new();
    bitcoin::consensus::Encodable::consensus_encode(&tx_obj, &mut legacy_bytes).unwrap();
    let pos = legacy_bytes
        .windows(32)
        .position(|w| w == cal_a_commit.as_slice())
        .expect("commitment inside tx");
    let prefix = &legacy_bytes[..pos];
    let suffix = &legacy_bytes[pos + 32..];

    let idx = txids
        .iter()
        .position(|t| *t == anchor_txid.to_byte_array())
        .unwrap();
    let branch = tx_merkle_branch(&txids, idx);
    let mut cur_idx = idx;
    let mut branch_with_dir = Vec::new();
    for sib in branch {
        let is_left = cur_idx % 2 == 1;
        branch_with_dir.push((sib, is_left));
        cur_idx /= 2;
    }

    // Build fragment: Prepend(prefix) -> Append(suffix) -> Sha256 -> Sha256 -> merkle steps -> BitcoinBlockHeaderAttestation(inc_h)
    let mut upgrade_frag = Vec::new();
    upgrade_frag.push(0xf1);
    push_varbytes(&mut upgrade_frag, prefix);
    upgrade_frag.push(0xf0);
    push_varbytes(&mut upgrade_frag, suffix);
    upgrade_frag.push(0x08);
    upgrade_frag.push(0x08);
    upgrade_frag.extend_from_slice(&encode_bitcoin_upgrade_fragment(inc_h, &branch_with_dir));

    *cal_a_upgrade.lock().unwrap() = Some((hex::encode(cal_a_commit), upgrade_frag));

    let (upgraded_ots, n_up1) = client
        .upgrade_ots(&payload, &pending_ots)
        .expect("upgrade OTS");
    assert_eq!(n_up1, 1);

    // 1 confirmation -> IncludedPendingConfirmations
    let st_1c = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Ots(upgraded_ots.clone())],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .expect("OTS 1-conf");
    assert!(matches!(
        st_1c,
        PriorEvidenceStatus::IncludedPendingConfirmations {
            inclusion_height,
            confirmations: 1,
            ..
        } if inclusion_height == inc_h
    ));

    // Mine 5 more blocks -> 6 confirmations -> PriorCredited!
    rt.mine(5);
    sync_header_chain(&rt.rpc, &mut headers);
    let st_6c = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Ots(upgraded_ots)],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .expect("OTS 6-conf");
    assert!(matches!(
        st_6c,
        PriorEvidenceStatus::PriorCredited {
            inclusion_height,
            confirmations: 6,
            ..
        } if inclusion_height == inc_h
    ));

    // RIPEMD-160 proof bytes (with valid OTS header matching payload) rejected directly by verifier
    let mut bad_ots = pending_ots[..65].to_vec();
    bad_ots.extend_from_slice(&encode_ripemd160_fragment());
    assert!(verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Ots(bad_ots)],
        &headers,
        Some(inc_h + 10),
        inc_h + 12,
    )
    .is_err());

    *stop_cals.lock().unwrap() = true;
    let _ = ha.join();
    let _ = hb.join();
    let _ = hc_thr.join();
}

#[test]
fn a03_reorganization_and_anchor_between_theft_and_alert() {
    let rt = RegtestNode::start("a03");
    let mut headers = init_header_chain(&rt.rpc);

    let mut store = CiphertextStore::default();
    let asset = create_item(
        &mut store,
        Acquisition::PurchaseReceipt,
        MarkType::Serial,
        &sample_attachments(),
    )
    .expect("create item");
    let (_root, paths, payload) = form_local_batch(&[asset.leaf_hash]).expect("batch");

    let txid = rt.rpc.op_return(&payload).expect("op_return anchor");
    let inc_h = rt.mine(1);
    rt.mine(5);
    sync_header_chain(&rt.rpc, &mut headers);
    let dp = build_direct_proof(&rt.rpc, &txid, inc_h);

    // Confirm PriorCredited when incident starts after inclusion (inc_h < inc_h + 2)
    let ok = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Direct(dp.clone())],
        &headers,
        Some(inc_h + 2),
        inc_h + 3,
    )
    .expect("before reorg");
    assert!(matches!(
        ok,
        PriorEvidenceStatus::PriorCredited {
            inclusion_height,
            confirmations: 6,
            ..
        } if inclusion_height == inc_h
    ));

    // Anchor-between-theft-and-alert: theft began BEFORE anchor (incident_start_height = inc_h - 1 <= inc_h)
    let post = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Direct(dp.clone())],
        &headers,
        Some(inc_h - 1),
        inc_h + 2,
    )
    .expect("anchor after theft must not error, must return PostIncidentNoCredit");
    assert!(matches!(
        post,
        PriorEvidenceStatus::PostIncidentNoCredit {
            inclusion_height,
            incident_start_height,
            ..
        } if inclusion_height == inc_h && incident_start_height == inc_h - 1
    ));

    // Incident start time uncertain -> TimingUncertain (zero prior credit)
    let unc = verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Direct(dp.clone())],
        &headers,
        None,
        inc_h + 2,
    )
    .expect("uncertain timing");
    assert!(matches!(
        unc,
        PriorEvidenceStatus::TimingUncertain {
            inclusion_height,
            ..
        } if inclusion_height == inc_h
    ));

    // Now simulate a real Bitcoin PoW reorganization replacing `inc_h` with an empty heavier fork
    let fork_a_hash = rt.rpc.block_hash_at(inc_h).expect("fork A hash");
    rt.rpc
        .call("invalidateblock", json!([fork_a_hash]))
        .expect("invalidateblock");
    // Mine 8 empty coinbase-only blocks so fork B does NOT confirm `txid` even if still in mempool
    for _ in 0..8 {
        rt.rpc
            .call("generateblock", json!([rt.mine_addr, []]))
            .expect("generateblock empty fork B");
    }
    rt.rpc.sync_force();
    let fork_tip = rt.rpc.height();
    assert!(fork_tip >= inc_h + 7);

    let mut fork_b_headers = Vec::new();
    for h in inc_h..=fork_tip {
        fork_b_headers.push(header_at(&rt.rpc, h));
    }
    headers
        .apply_fork(&fork_b_headers)
        .expect("apply heavier fork B to HeaderChain");

    // Credit must be withdrawn immediately after reorg!
    assert!(
        verify_record_proofs(
            &asset.signed_manifest,
            LeafKind::Item,
            &paths[0],
            &[ProofRoute::Direct(dp)],
            &headers,
            Some(inc_h + 2),
            inc_h + 3,
        )
        .is_err(),
        "reorged-out direct proof must no longer pass"
    );
}

#[test]
fn a04_wallet_vault_hpke_grants_delegation_reencrypt_and_r1_r3_ballots() {
    let mut store = CiphertextStore::default();

    // 1. Draft enforcement
    let no_selfie = vec![AssetAttachmentInput {
        file_id: b"serial".to_vec(),
        role: "serial-photo".to_string(),
        plaintext: b"SN-1".to_vec(),
    }];
    assert!(validate_non_draft(MarkType::Serial, &no_selfie).is_err());

    let missing_serial = vec![AssetAttachmentInput {
        file_id: b"selfie".to_vec(),
        role: "owner-selfie".to_string(),
        plaintext: b"selfie".to_vec(),
    }];
    assert!(validate_non_draft(MarkType::Serial, &missing_serial).is_err());

    let one_mark = vec![
        missing_serial[0].clone(),
        AssetAttachmentInput {
            file_id: b"mark-a".to_vec(),
            role: "distinguishing-mark".to_string(),
            plaintext: b"m1".to_vec(),
        },
    ];
    assert!(validate_non_draft(MarkType::DistinguishingMarks, &one_mark).is_err());

    // 2. Create, re-encrypt (preserving manifest & leaf), recovery export/import
    let mut asset = create_item(
        &mut store,
        Acquisition::PriorPossessionOnly,
        MarkType::Serial,
        &sample_attachments(),
    )
    .expect("create item");
    let orig_leaf = asset.leaf_hash;
    let orig_mblob = asset.manifest_blob_hash;
    let orig_mkey = asset.manifest_key;
    let dummy_dp = DirectProof {
        raw_tx: vec![1, 2, 3],
        height: 150,
        tx_index: 0,
        tx_count: 1,
        branch: vec![],
    };
    asset.direct_proofs.push(dummy_dp.clone());

    reencrypt_item(&mut store, &mut asset).expect("reencrypt");
    assert_eq!(asset.leaf_hash, orig_leaf);
    assert_ne!(asset.manifest_blob_hash, orig_mblob);
    assert_ne!(asset.manifest_key, orig_mkey);
    assert_eq!(asset.direct_proofs, vec![dummy_dp]);

    let rec_key = [0x42u8; 32];
    let bundle_bytes = export_recovery_bundle(&store, &asset, &rec_key).expect("export recovery");
    assert!(import_recovery_bundle(&bundle_bytes, &[0x43u8; 32]).is_err());
    let (restored, restored_store) =
        import_recovery_bundle(&bundle_bytes, &rec_key).expect("import recovery");
    assert_eq!(restored.leaf_hash, orig_leaf);
    assert_eq!(restored.signed_manifest, asset.signed_manifest);

    // Verify signed Manifest parses with expected Acquisition
    let item_xo = wire::xonly(&asset.item_pubkey_hex).unwrap();
    let mbody = verify_record(RecordType::Manifest, &asset.signed_manifest, &item_xo).unwrap();
    let parsed_manifest = Manifest::parse(mbody).unwrap();
    assert_eq!(
        parsed_manifest.acquisition,
        Acquisition::PriorPossessionOnly
    );

    // 3. Transfer & Release records
    let item_kp = Keypair::from_seckey_slice(
        &Secp256k1::new(),
        &hex::decode(&asset.item_secret_hex).unwrap(),
    )
    .unwrap();
    let buyer = kp(31);
    let (tr_bytes, _tr_leaf) = sign_transfer(&item_kp, &asset.leaf_hash, &xo(&buyer));
    assert!(verify_record(RecordType::Transfer, &tr_bytes, &item_xo).is_ok());
    let (rel_bytes, _rel_leaf) = sign_release(&item_kp, &asset.leaf_hash, "recovered-by-owner");
    assert!(verify_record(RecordType::Release, &rel_bytes, &item_xo).is_ok());

    // 4. Owner HPKE ItemGrant & fail-closed checks
    let case_id = [0x99u8; 32];
    let caller_case = kp(11);
    let responder = kp(12);
    let grant = ItemGrant {
        version: 1,
        case_id,
        caller_case_key: xo(&caller_case),
        leaf: asset.leaf_hash,
        disclosed_file_ids: vec![b"serial".to_vec(), b"mark-a".to_vec()], // excludes owner-selfie & mark-b
        recipient_key: xo(&responder),
        recipient_role: GrantRole::Responder,
        issue_height: 500,
        expiry_height: 600,
        delegation_digest: None,
    };
    let sealed = issue_item_grant(&restored, &grant, &item_kp, None).expect("issue direct grant");
    let opened = verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store,
    )
    .expect("open direct grant");
    assert!(!opened.representative_acting);
    assert_eq!(opened.disclosed_files.len(), 2);
    assert!(!opened.disclosed_files.contains_key(b"selfie".as_slice()));
    assert_eq!(
        opened.disclosed_files[b"serial".as_slice()].1,
        b"SN-BITAID-99421-XY"
    );

    // Wrong height / closed / ineligible / wrong case / wrong key / wrong role / tampered AAD all fail
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        600,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        499,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        550,
        false,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        550,
        true,
        true,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &[0x98u8; 32],
        &xo(&caller_case),
        GrantRole::Responder,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&kp(19)),
        GrantRole::Responder,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &responder,
        &case_id,
        &xo(&caller_case),
        GrantRole::Arbitrator,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());
    assert!(verify_and_open_item_grant(
        &sealed,
        &kp(99),
        &case_id,
        &xo(&caller_case),
        GrantRole::Responder,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store
    )
    .is_err());

    // 5. StandingDelegation
    let rep = kp(21);
    let arb_rec = kp(22);
    let rev_id = [0x77u8; 32];
    let del = StandingDelegation {
        version: 1,
        item_key: item_xo,
        representative_key: xo(&rep),
        leaf: asset.leaf_hash,
        permitted_file_ids: vec![b"mark-a".to_vec()],
        valid_from_height: 400,
        valid_until_height: 700,
        owner_photo_consent: true,
        revocation_id: rev_id,
    };
    let del_signed = del.sign(&item_kp).expect("sign delegation");
    let del_digest = sha256_bytes(&del_signed);

    // Disclosing unpermitted file_id fails at issue
    let overbroad = ItemGrant {
        version: 1,
        case_id,
        caller_case_key: xo(&caller_case),
        leaf: asset.leaf_hash,
        disclosed_file_ids: vec![b"serial".to_vec()],
        recipient_key: xo(&arb_rec),
        recipient_role: GrantRole::Arbitrator,
        issue_height: 500,
        expiry_height: 600,
        delegation_digest: Some(del_digest),
    };
    assert!(issue_item_grant(&restored, &overbroad, &rep, Some(&del_signed)).is_err());

    let del_grant = ItemGrant {
        disclosed_file_ids: vec![b"mark-a".to_vec()],
        ..overbroad
    };
    let sealed_del =
        issue_item_grant(&restored, &del_grant, &rep, Some(&del_signed)).expect("delegated grant");
    let opened_del = verify_and_open_item_grant(
        &sealed_del,
        &arb_rec,
        &case_id,
        &xo(&caller_case),
        GrantRole::Arbitrator,
        550,
        true,
        false,
        &BTreeSet::new(),
        &restored_store,
    )
    .expect("open delegated grant");
    assert!(opened_del.representative_acting);
    assert_eq!(opened_del.disclosed_files.len(), 1);

    // Revoked delegation_id rejected
    let mut rev_set = BTreeSet::new();
    rev_set.insert(rev_id);
    assert!(verify_and_open_item_grant(
        &sealed_del,
        &arb_rec,
        &case_id,
        &xo(&caller_case),
        GrantRole::Arbitrator,
        550,
        true,
        false,
        &rev_set,
        &restored_store,
    )
    .is_err());

    // 6. LiveGrant & HistoryGrant HPKE AAD binding
    let (live_sig, live_ct) = issue_and_open_live_grant_roundtrip_aad(
        &item_kp,
        &xo(&responder),
        &asset.leaf_hash,
        &case_id,
        "traccar",
        "48h-active",
        590,
        b"https://tracker.onion/token/abc",
    )
    .expect("live grant");
    assert!(verify_record(RecordType::LiveGrant, &live_sig, &item_xo).is_ok());
    let live_pt = hpke_open(
        &bitaid_node::asset_registry::even_secret(&responder),
        b"bitaid-asset-live-grant-v1",
        &live_sig,
        &live_ct,
    )
    .expect("open live grant");
    assert_eq!(live_pt, b"https://tracker.onion/token/abc");
    assert!(hpke_open(
        &bitaid_node::asset_registry::even_secret(&responder),
        b"bitaid-asset-live-grant-v1",
        b"tampered-live-sig",
        &live_ct,
    )
    .is_err());

    let (hist_sig, hist_ct) = issue_history_grant(
        &item_kp,
        &xo(&arb_rec),
        &asset.leaf_hash,
        &case_id,
        &[0x11u8; 32],
        &[0x22u8; 32],
    )
    .expect("history grant");
    assert!(verify_record(RecordType::HistoryGrant, &hist_sig, &item_xo).is_ok());
    assert_eq!(
        hpke_open(
            &bitaid_node::asset_registry::even_secret(&arb_rec),
            b"bitaid-asset-history-grant-v1",
            &hist_sig,
            &hist_ct,
        )
        .unwrap(),
        &[0x22u8; 32]
    );

    // 7. R1-R3 Ballot canonicalization & CBOR roundtrip
    let f1 = DisputedItemFinding {
        item_id: "bike-1".into(),
        r1: R1Finding::True,
        r2: TriState::True,
        r3: TriState::False,
        registration_or_tracker_only: false,
    };
    assert!(!f1.authorized_custody());
    assert!(!f1.recovery_credit_eligible());

    let f2 = DisputedItemFinding {
        item_id: "bag-2".into(),
        r1: R1Finding::Inapplicable,
        r2: TriState::True,
        r3: TriState::True,
        registration_or_tracker_only: true,
    };
    assert!(!f2.authorized_custody());
    assert!(!f2.recovery_credit_eligible());

    let f3 = DisputedItemFinding {
        item_id: "tool-3".into(),
        r1: R1Finding::Inapplicable,
        r2: TriState::True,
        r3: TriState::True,
        registration_or_tracker_only: false,
    };
    assert!(f3.authorized_custody());
    assert!(f3.recovery_credit_eligible());

    let b1 = Ballot {
        acts: vec![Act {
            seat: 0,
            class: Class::Intervention,
            footage: None,
        }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![f1.clone(), f2.clone()],
    };
    let b2 = Ballot {
        disputed_items: vec![f2.clone(), f1.clone()],
        ..b1.clone()
    };
    assert_eq!(arb::verdict_key(&b1), arb::verdict_key(&b2));
    assert_eq!(arb::pay_key(&b1), arb::pay_key(&b2));

    let mut f1_diff = f1;
    f1_diff.r3 = TriState::True;
    let b3 = Ballot {
        disputed_items: vec![f1_diff, f2],
        ..b1.clone()
    };
    assert_ne!(arb::verdict_key(&b1), arb::verdict_key(&b3));

    let merged = arb::merge_review_ballot(&b1, None, None);
    assert_eq!(arb::verdict_key(&merged), arb::verdict_key(&b1));
    let mut cbor = Vec::new();
    ciborium::into_writer(&b1, &mut cbor).unwrap();
    let decoded: Ballot = ciborium::from_reader(cbor.as_slice()).unwrap();
    assert_eq!(decoded, b1);
}

#[test]
fn a05_ots_hostname_sent_unresolved_and_redirects_not_followed() {
    let (_root, _paths, payload) = form_local_batch(&[[7u8; 32]]).expect("batch");
    let socks = AuthRecordingSocks5::start();

    // The redirect target counts every request that reaches it.
    let target_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let target_addr = target_srv.server_addr().to_string();
    let hits = Arc::new(Mutex::new(0usize));
    let hits_cl = Arc::clone(&hits);
    let stop = Arc::new(Mutex::new(false));
    let (stop_t, stop_c) = (Arc::clone(&stop), Arc::clone(&stop));
    let ht = thread::spawn(move || {
        while !*stop_t.lock().unwrap() {
            if let Ok(Some(req)) = target_srv.recv_timeout(Duration::from_millis(50)) {
                *hits_cl.lock().unwrap() += 1;
                let _ = req.respond(tiny_http::Response::empty(404));
            }
        }
    });
    // The configured calendar, addressed by hostname, answers every request with a redirect.
    let cal_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let cal_port = cal_srv.server_addr().to_ip().unwrap().port();
    let loc = format!("http://{target_addr}/digest");
    let hc = thread::spawn(move || {
        while !*stop_c.lock().unwrap() {
            if let Ok(Some(req)) = cal_srv.recv_timeout(Duration::from_millis(50)) {
                let h = tiny_http::Header::from_bytes(&b"Location"[..], loc.as_bytes()).unwrap();
                let _ = req.respond(tiny_http::Response::empty(302).with_header(h));
            }
        }
    });

    let client = OtsTorClient::new(
        socks.addr.clone(),
        vec![format!("http://localhost:{cal_port}")],
    )
    .unwrap();
    let err = client.submit_baar(&payload).unwrap_err();
    assert!(err.contains("302"), "{err}");
    *stop.lock().unwrap() = true;
    let _ = (ht.join(), hc.join());

    assert_eq!(
        *hits.lock().unwrap(),
        0,
        "a calendar redirect must never be followed"
    );
    let t = socks.targets.lock().unwrap().clone();
    assert_eq!(
        t,
        vec![(3u8, "localhost".to_string())],
        "hostname must reach SOCKS5 unresolved (ATYP 3)"
    );
}

#[test]
fn a06_calendars_unreachable_fall_back_to_direct_anchor_on_regtest() {
    use bitaid_node::anchor::{AnchorPhase, AnchorPolicy, PendingAnchor};
    let rt = RegtestNode::start("a06");
    let mut headers = init_header_chain(&rt.rpc);
    let (_root, _paths, payload) =
        form_local_batch(&[[9u8; 32], [8u8; 32], [7u8; 32]]).expect("batch");

    // A real Tor-only client whose SOCKS port is closed: every calendar fails, nothing leaks.
    let dead = TcpListener::bind("127.0.0.1:0").unwrap();
    let dead_addr = dead.local_addr().unwrap().to_string();
    drop(dead);
    let cal = OtsTorClient::new(
        dead_addr,
        vec![
            "https://alice.btc.calendar.opentimestamps.org".into(),
            "https://bob.btc.calendar.opentimestamps.org".into(),
        ],
    )
    .unwrap();

    let mut a = PendingAnchor::submit(&payload, 1_000, AnchorPolicy::default(), &cal);
    assert_eq!(a.calendars_accepted, 0);
    let hdr = |hc: &HeaderChain| {
        let hc = hc.clone();
        move |h: u32| hc.raw_header_at(h)
    };
    let f = hdr(&headers);
    let phase = a.step(1_001, &cal, &rt.rpc, &f).expect("step").clone();
    let AnchorPhase::Direct { txid, reason } = phase else {
        panic!("expected a direct anchor, got {phase:?}")
    };
    assert!(reason.contains("0 of 2"), "{reason}");

    // unconfirmed: still waiting, and a second step does not broadcast again
    assert!(matches!(
        a.step(1_002, &cal, &rt.rpc, &f).unwrap(),
        AnchorPhase::Direct { .. }
    ));
    // 1 confirmation: proof recorded, but phase stays Direct until 6 confirmations settle
    let inc_h = rt.mine(1);
    sync_header_chain(&rt.rpc, &mut headers);
    let f = hdr(&headers);
    assert!(matches!(
        a.step(1_003, &cal, &rt.rpc, &f).unwrap(),
        AnchorPhase::Direct { .. }
    ));
    let dp = a.direct.clone().expect("direct proof");
    assert_eq!(dp.height, inc_h);

    // 6 confirmations: moves to Done
    rt.mine(5);
    sync_header_chain(&rt.rpc, &mut headers);
    let f = hdr(&headers);
    assert_eq!(
        a.step(1_004, &cal, &rt.rpc, &f).unwrap(),
        &AnchorPhase::Done
    );
    let tx: bitcoin::Transaction = deserialize(&dp.raw_tx).unwrap();
    assert_eq!(tx.compute_txid().to_string(), txid);
    assert_eq!(
        rt.rpc
            .call("getblock", json!([rt.rpc.block_hash_at(inc_h).unwrap(), 1]))
            .unwrap()["tx"]
            .as_array()
            .unwrap()
            .iter()
            .filter(|t| t.as_str() == Some(txid.as_str()))
            .count(),
        1,
        "exactly one direct anchor broadcast"
    );
    // the same proof verifies through the registry's own check against the synced headers
    assert!(
        bitaid_core::registry::verify_direct(&payload, &dp, &|h| headers.raw_header_at(h)).is_ok()
    );
}

#[test]
fn a07_multi_route_skips_malformed_sibling_and_keeps_earliest_valid() {
    let rt = RegtestNode::start("a07");
    let mut headers = init_header_chain(&rt.rpc);

    let mut store = CiphertextStore::default();
    let asset = create_item(
        &mut store,
        Acquisition::PurchaseReceipt,
        MarkType::Serial,
        &sample_attachments(),
    )
    .expect("create item");
    let (_root, paths, payload) = form_local_batch(&[asset.leaf_hash]).expect("batch");

    // Anchor an earlier valid OTS proof at `h_early`, and a later valid direct OP_RETURN at `h_late`.
    let socks = AuthRecordingSocks5::start();
    let cal_srv = tiny_http::Server::http("127.0.0.1:0").unwrap();
    let cal_url = format!("http://{}", cal_srv.server_addr());
    let cal_upgrade: Arc<Mutex<Option<(String, Vec<u8>)>>> = Arc::new(Mutex::new(None));
    let cal_up_cl = Arc::clone(&cal_upgrade);
    let cal_url_cl = cal_url.clone();
    let stop = Arc::new(Mutex::new(false));
    let stop_cl = Arc::clone(&stop);
    let h_srv = thread::spawn(move || {
        while !*stop_cl.lock().unwrap() {
            if let Ok(Some(req)) = cal_srv.recv_timeout(Duration::from_millis(50)) {
                let url = req.url().to_string();
                if req.method().as_str() == "POST" && url == "/digest" {
                    let _ = req.respond(tiny_http::Response::from_data(encode_pending_fragment(
                        &cal_url_cl,
                    )));
                } else if req.method().as_str() == "GET" && url.starts_with("/timestamp/") {
                    let guard = cal_up_cl.lock().unwrap();
                    if let Some((want_hex, frag)) = guard.as_ref() {
                        if url == format!("/timestamp/{want_hex}") {
                            let _ = req.respond(tiny_http::Response::from_data(frag.clone()));
                            continue;
                        }
                    }
                    let _ = req.respond(tiny_http::Response::empty(404));
                }
            }
        }
    });

    let client = OtsTorClient::new(socks.addr.clone(), vec![cal_url.clone()]).unwrap();
    let pending_ots = client.submit_baar(&payload).unwrap();
    let tree = ots::parse_tree(&pending_ots).unwrap();
    let (_, commit) = ots::pending_commitments(&tree).into_iter().next().unwrap();

    let early_txid = rt.rpc.op_return(&commit).unwrap();
    let h_early = rt.mine(1);
    sync_header_chain(&rt.rpc, &mut headers);

    let bhash = rt.rpc.block_hash_at(h_early).unwrap();
    let blk = rt.rpc.call("getblock", json!([bhash, 1])).unwrap();
    let txids: Vec<[u8; 32]> = blk["tx"]
        .as_array()
        .unwrap()
        .iter()
        .map(|v| Txid::from_str(v.as_str().unwrap()).unwrap().to_byte_array())
        .collect();
    let raw_hex = rt
        .rpc
        .call(
            "getrawtransaction",
            json!([early_txid.to_string(), false, bhash]),
        )
        .unwrap()
        .as_str()
        .unwrap()
        .to_string();
    let mut tx_obj: bitcoin::Transaction = deserialize(&hex::decode(&raw_hex).unwrap()).unwrap();
    tx_obj.input.iter_mut().for_each(|i| i.witness.clear());
    let mut legacy = Vec::new();
    bitcoin::consensus::Encodable::consensus_encode(&tx_obj, &mut legacy).unwrap();
    let pos = legacy
        .windows(32)
        .position(|w| w == commit.as_slice())
        .unwrap();
    let idx = txids
        .iter()
        .position(|t| *t == early_txid.to_byte_array())
        .unwrap();
    let branch = tx_merkle_branch(&txids, idx);
    let mut cur_idx = idx;
    let mut branch_dir = Vec::new();
    for sib in branch {
        branch_dir.push((sib, cur_idx % 2 == 1));
        cur_idx /= 2;
    }
    let mut upgrade_frag = Vec::new();
    upgrade_frag.push(0xf1);
    push_varbytes(&mut upgrade_frag, &legacy[..pos]);
    upgrade_frag.push(0xf0);
    push_varbytes(&mut upgrade_frag, &legacy[pos + 32..]);
    upgrade_frag.push(0x08);
    upgrade_frag.push(0x08);
    upgrade_frag.extend_from_slice(&encode_bitcoin_upgrade_fragment(h_early, &branch_dir));
    *cal_upgrade.lock().unwrap() = Some((hex::encode(&commit), upgrade_frag));

    let (valid_ots, up_n) = client.upgrade_ots(&payload, &pending_ots).unwrap();
    assert_eq!(up_n, 1);

    // Later direct OP_RETURN proof at h_late = h_early + 1
    let late_txid = rt.rpc.op_return(&payload).unwrap();
    let h_late = rt.mine(1);
    sync_header_chain(&rt.rpc, &mut headers);
    let valid_direct = build_direct_proof(&rt.rpc, &late_txid, h_late);

    // Corrupted sibling routes
    let mut bad_direct = valid_direct.clone();
    bad_direct.branch[0][0] ^= 0xff;
    let mut bad_ripemd_ots = pending_ots[..65].to_vec();
    bad_ripemd_ots.extend_from_slice(&encode_ripemd160_fragment());

    // 1. [bad_direct, valid_ots] at 2 confs -> returns IncludedPendingConfirmations + rejected report
    let (st1, rej1) = verify_record_proofs_with_report(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[
            ProofRoute::Direct(bad_direct.clone()),
            ProofRoute::Ots(valid_ots.clone()),
        ],
        &headers,
        Some(h_late + 10),
        h_late + 12,
    )
    .expect("bad direct must not hide valid OTS");
    assert!(matches!(
        st1,
        PriorEvidenceStatus::IncludedPendingConfirmations { inclusion_height, .. }
            if inclusion_height == h_early
    ));
    assert_eq!(rej1.len(), 1);

    // Mine 5 more blocks -> both h_early (7 confs) and h_late (6 confs) are PriorCredited
    rt.mine(5);
    sync_header_chain(&rt.rpc, &mut headers);

    // 2. [ripemd160_ots, valid_direct] -> PriorCredited from direct + 1 rejected OTS
    let (st2, rej2) = verify_record_proofs_with_report(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[
            ProofRoute::Ots(bad_ripemd_ots),
            ProofRoute::Direct(valid_direct.clone()),
        ],
        &headers,
        Some(h_late + 10),
        h_late + 12,
    )
    .expect("bad OTS must not hide valid direct");
    assert!(matches!(
        st2,
        PriorEvidenceStatus::PriorCredited { inclusion_height, .. }
            if inclusion_height == h_late
    ));
    assert_eq!(rej2.len(), 1);

    // 3. [later_direct, earlier_ots] -> earliest inclusion height wins (h_early)
    let (st3, rej3) = verify_record_proofs_with_report(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Direct(valid_direct), ProofRoute::Ots(valid_ots)],
        &headers,
        Some(h_late + 10),
        h_late + 12,
    )
    .expect("both valid routes succeed");
    assert!(matches!(
        st3,
        PriorEvidenceStatus::PriorCredited { inclusion_height, .. }
            if inclusion_height == h_early
    ));
    assert!(rej3.is_empty());

    // 4. [only_bad_direct] -> still returns Err
    assert!(verify_record_proofs(
        &asset.signed_manifest,
        LeafKind::Item,
        &paths[0],
        &[ProofRoute::Direct(bad_direct)],
        &headers,
        Some(h_late + 10),
        h_late + 12,
    )
    .is_err());

    *stop.lock().unwrap() = true;
    let _ = h_srv.join();
}
