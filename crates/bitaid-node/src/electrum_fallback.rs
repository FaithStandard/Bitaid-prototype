//! Tor-only Electrum Fallback 2 for pruned Bitaid Core nodes (`design/core_app.md`).
//!
//! Used ONLY on a rare pruned-block miss after both `ProofCache` and `getblockfrompeer` fail:
//! - Connects exclusively to `.onion:port` Electrum servers over SOCKS5 (`BITAID_SOCKS`),
//!   passing the onion hostname unresolved (ATYP=0x03, zero DNS leak).
//! - Issues ONLY `blockchain.transaction.get` + `blockchain.transaction.get_merkle` for one
//!   transaction at a time — never address or scripthash subscriptions.
//! - Verifies the returned raw transaction and Merkle branch against our own `bitcoind`'s
//!   80-byte block header (`merkle_root`): the Electrum server is a data source, never trusted.
//! - Hard rate limit (`MAX_PER_HOUR = 6`) with server rotation and exponential backoff on
//!   refusals; verified proofs are persisted forever in `ProofCache`.

use bitcoin::block::Header;
use bitcoin::consensus::{Decodable, Encodable};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::merkle_tree::PartialMerkleTree;
use bitcoin::{Transaction, TxMerkleNode, Txid};
use serde_json::{json, Value};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpStream;
use std::str::FromStr;
use std::sync::Mutex;
use std::time::{Duration, Instant};

/// Hard cap on Electrum fallback queries per rolling hour (`design/core_app.md`).
pub const ELECTRUM_MAX_PER_HOUR: usize = 6;
const ELECTRUM_IO_TIMEOUT: Duration = Duration::from_secs(20);
const ELECTRUM_BASE_BACKOFF_SECS: u64 = 60;
const ELECTRUM_MAX_BACKOFF_SECS: u64 = 3600;

#[derive(Clone, Debug)]
pub struct ElectrumProof {
    pub raw_tx: Vec<u8>,
    pub height: u32,
    pub merkle_root: TxMerkleNode,
    pub partial_merkle_tree: Vec<u8>,
}

/// Rate-limited, rotating Tor-only Electrum fallback client.
pub struct ElectrumFallback {
    servers: Vec<String>,
    socks_addr: Option<String>,
    state: Mutex<FallbackState>,
}

struct FallbackState {
    next_idx: usize,
    recent_queries: VecDeque<Instant>,
    /// Per-server `(failures, retry_after)`.
    backoff: HashMap<String, (u32, Instant)>,
}

impl ElectrumFallback {
    /// Builds a Tor-only Electrum fallback from `.onion:port` server entries and `socks_addr`.
    /// Non-`.onion` entries are silently ignored so cleartext Electrum servers are never dialed.
    pub fn new(servers: Vec<String>, socks_addr: Option<String>) -> Self {
        let onion_only: Vec<String> = servers
            .into_iter()
            .map(|s| s.trim().to_string())
            .filter(|s| is_onion_host_port(s))
            .collect();
        Self {
            servers: onion_only,
            socks_addr: socks_addr.filter(|s| !s.trim().is_empty()),
            state: Mutex::new(FallbackState {
                next_idx: 0,
                recent_queries: VecDeque::new(),
                backoff: HashMap::new(),
            }),
        }
    }

    pub fn from_env() -> Self {
        let servers = crate::config::var("BITAID_ELECTRUM_ONIONS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let socks = crate::config::var("BITAID_SOCKS").ok();
        Self::new(servers, socks)
    }

    pub fn configured_servers(&self) -> usize {
        self.servers.len()
    }

    /// Checks and consumes 1 slot from the rolling 1-hour hard rate limit (`ELECTRUM_MAX_PER_HOUR`).
    pub fn try_consume_budget(&self, now: Instant) -> Result<(), String> {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let cutoff = now.checked_sub(Duration::from_secs(3600));
        if let Some(c) = cutoff {
            while st.recent_queries.front().is_some_and(|&t| t < c) {
                st.recent_queries.pop_front();
            }
        }
        if st.recent_queries.len() >= ELECTRUM_MAX_PER_HOUR {
            return Err(format!(
                "Electrum fallback rate limit reached ({ELECTRUM_MAX_PER_HOUR}/hour)"
            ));
        }
        st.recent_queries.push_back(now);
        Ok(())
    }

    fn pick_server(&self, now: Instant) -> Option<String> {
        if self.servers.is_empty() {
            return None;
        }
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let n = self.servers.len();
        for offset in 0..n {
            let idx = (st.next_idx + offset) % n;
            let cand = &self.servers[idx];
            if st.backoff.get(cand).is_some_and(|(_, until)| now < *until) {
                continue;
            }
            st.next_idx = (idx + 1) % n;
            return Some(cand.clone());
        }
        None
    }

    fn note_failure(&self, server: &str, now: Instant) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        let fails = st
            .backoff
            .get(server)
            .map(|(f, _)| f.saturating_add(1))
            .unwrap_or(1);
        let secs = (ELECTRUM_BASE_BACKOFF_SECS
            .saturating_mul(1u64 << (fails.saturating_sub(1).min(6))))
        .min(ELECTRUM_MAX_BACKOFF_SECS);
        st.backoff
            .insert(server.to_string(), (fails, now + Duration::from_secs(secs)));
    }

    fn note_success(&self, server: &str) {
        let mut st = self.state.lock().unwrap_or_else(|e| e.into_inner());
        st.backoff.remove(server);
    }

    /// Fetches `txid` and its Merkle branch at `height` over Tor, verifies both against
    /// `raw_header` (our own `bitcoind`'s 80-byte block header) and `n_tx` (from `getblockheader`,
    /// still present on pruned nodes), and returns a verified `ElectrumProof` ready for `ProofCache`.
    pub fn fetch_verified_tx_proof(
        &self,
        txid: &str,
        height: u32,
        n_tx: u32,
        raw_header: &[u8],
    ) -> Result<ElectrumProof, String> {
        let socks = self
            .socks_addr
            .as_deref()
            .ok_or_else(|| "BITAID_SOCKS not set; refusing non-Tor Electrum fetch".to_string())?;
        let now = Instant::now();
        self.try_consume_budget(now)?;
        let server = self.pick_server(now).ok_or_else(|| {
            "no eligible Tor Electrum servers (none configured or all in backoff)".to_string()
        })?;

        let res = (|| -> Result<ElectrumProof, String> {
            let mut stream = socks5_connect(socks, &server)?;
            let raw_tx_hex = electrum_rpc(
                &mut stream,
                1,
                "blockchain.transaction.get",
                json!([txid, false]),
            )?
            .as_str()
            .ok_or("Electrum transaction.get did not return hex string")?
            .to_string();

            let merkle_val = electrum_rpc(
                &mut stream,
                2,
                "blockchain.transaction.get_merkle",
                json!([txid, height]),
            )?;
            let branch_hex: Vec<String> = merkle_val["merkle"]
                .as_array()
                .ok_or("Electrum get_merkle missing 'merkle' array")?
                .iter()
                .filter_map(|v| v.as_str().map(String::from))
                .collect();
            let pos = merkle_val["pos"]
                .as_u64()
                .ok_or("Electrum get_merkle missing 'pos'")? as u32;

            verify_electrum_proof(
                txid,
                height,
                n_tx,
                &raw_tx_hex,
                &branch_hex,
                pos,
                raw_header,
            )
        })();

        match &res {
            Ok(_) => self.note_success(&server),
            Err(_) => self.note_failure(&server, Instant::now()),
        }
        res
    }
}

pub fn merkle_tree_depth(n_tx: u32) -> usize {
    let mut d = 0usize;
    let mut w = n_tx;
    while w > 1 {
        w = w.div_ceil(2);
        d += 1;
    }
    d
}

/// Verifies an Electrum `(raw_tx_hex, branch_hex, pos)` response against our own 80-byte block
/// header and real `n_tx` (from `getblockheader`), closing CVE-2017-12842 (64-byte leaf-node
/// ambiguity), and builds a consensus `PartialMerkleTree` proving `txid` under `header.merkle_root`.
pub fn verify_electrum_proof(
    txid_hex: &str,
    height: u32,
    n_tx: u32,
    raw_tx_hex: &str,
    branch_hex: &[String],
    pos: u32,
    raw_header: &[u8],
) -> Result<ElectrumProof, String> {
    if raw_header.len() != 80 {
        return Err("block header must be 80 bytes".into());
    }
    if n_tx == 0 || pos >= n_tx {
        return Err(format!("pos {pos} out of range for block n_tx {n_tx}"));
    }
    let want_depth = merkle_tree_depth(n_tx);
    if branch_hex.len() != want_depth {
        return Err(format!(
            "Electrum Merkle branch length {} does not match expected depth {} for n_tx={n_tx}",
            branch_hex.len(),
            want_depth
        ));
    }
    let header = Header::consensus_decode(&mut &raw_header[..])
        .map_err(|e| format!("invalid block header: {e}"))?;
    let want_txid = Txid::from_str(txid_hex.trim()).map_err(|e| format!("bad txid: {e}"))?;

    let raw_tx = hex::decode(raw_tx_hex.trim()).map_err(|e| format!("bad raw_tx hex: {e}"))?;
    if raw_tx.len() == 64 {
        return Err("rejecting 64-byte raw transaction (CVE-2017-12842)".into());
    }
    let tx = Transaction::consensus_decode(&mut raw_tx.as_slice())
        .map_err(|e| format!("invalid raw tx: {e}"))?;
    if tx.compute_txid() != want_txid {
        return Err("Electrum returned wrong transaction for txid".into());
    }

    // Parse Electrum branch hashes (display hex -> internal 32-byte little-endian order).
    let mut branch: Vec<[u8; 32]> = Vec::with_capacity(branch_hex.len());
    for h_str in branch_hex {
        let mut b = hex::decode(h_str.trim()).map_err(|e| format!("bad branch hash hex: {e}"))?;
        if b.len() != 32 {
            return Err("branch hash must be 32 bytes".into());
        }
        b.reverse();
        let mut arr = [0u8; 32];
        arr.copy_from_slice(&b);
        branch.push(arr);
    }

    // Compute Merkle root from `(txid, branch, pos)` in Bitcoin internal byte order.
    let mut cur: [u8; 32] = want_txid.to_byte_array();
    let mut idx = pos;
    for sib in &branch {
        let mut buf = [0u8; 64];
        if (idx & 1) == 0 {
            buf[..32].copy_from_slice(&cur);
            buf[32..].copy_from_slice(sib);
        } else {
            buf[..32].copy_from_slice(sib);
            buf[32..].copy_from_slice(&cur);
        }
        cur = sha256d::Hash::hash(&buf).to_byte_array();
        idx >>= 1;
    }
    let computed_root = TxMerkleNode::from_byte_array(cur);
    if computed_root != header.merkle_root {
        return Err("Electrum Merkle branch does not match our block header merkle_root".into());
    }

    // Construct a consensus-valid PartialMerkleTree using the block's real `n_tx`.
    let pmt_bytes = build_pmt_from_branch(want_txid.to_byte_array(), &branch, pos, n_tx)?;
    let pmt = PartialMerkleTree::consensus_decode(&mut pmt_bytes.as_slice())
        .map_err(|e| format!("constructed PMT decode failed: {e}"))?;
    let mut matches = Vec::new();
    let mut indexes = Vec::new();
    let pmt_root = pmt
        .extract_matches(&mut matches, &mut indexes)
        .map_err(|e| format!("constructed PMT verify failed: {e:?}"))?;
    if pmt_root != header.merkle_root || !matches.contains(&want_txid) {
        return Err("constructed PMT root/txid mismatch".into());
    }

    Ok(ElectrumProof {
        raw_tx,
        height,
        merkle_root: computed_root,
        partial_merkle_tree: pmt_bytes,
    })
}

fn width_at(n_tx: u32, height: usize) -> u32 {
    (n_tx.saturating_add((1u32 << height) - 1)) >> height
}

/// Converts a single-tx Electrum Merkle branch `(txid_internal, branch_internal, pos, n_tx)` into a
/// consensus-serialized Bitcoin `PartialMerkleTree` using the block's real `n_tx`.
fn build_pmt_from_branch(
    txid_internal: [u8; 32],
    branch: &[[u8; 32]],
    pos: u32,
    n_tx: u32,
) -> Result<Vec<u8>, String> {
    let depth = branch.len();
    if depth >= 31 || n_tx == 0 || pos >= n_tx {
        return Err("invalid n_tx/pos/depth".into());
    }

    let mut flags: Vec<bool> = Vec::new();
    let mut hashes: Vec<[u8; 32]> = Vec::new();

    // Exact BIP37 pre-order DFS traversal from root (`height = depth`) down to leaf (`height = 0`).
    fn traverse(
        height: usize,
        node_pos: u32,
        target_pos: u32,
        n_tx: u32,
        txid: [u8; 32],
        branch: &[[u8; 32]],
        flags: &mut Vec<bool>,
        hashes: &mut Vec<[u8; 32]>,
    ) {
        let on_path = (target_pos >> height) == node_pos;
        flags.push(on_path);
        if height == 0 {
            hashes.push(if on_path { txid } else { branch[0] });
            return;
        }
        if !on_path {
            hashes.push(branch[height]);
            return;
        }
        traverse(
            height - 1,
            node_pos * 2,
            target_pos,
            n_tx,
            txid,
            branch,
            flags,
            hashes,
        );
        if node_pos * 2 + 1 < width_at(n_tx, height - 1) {
            traverse(
                height - 1,
                node_pos * 2 + 1,
                target_pos,
                n_tx,
                txid,
                branch,
                flags,
                hashes,
            );
        }
    }

    traverse(
        depth,
        0,
        pos,
        n_tx,
        txid_internal,
        branch,
        &mut flags,
        &mut hashes,
    );

    // Pack flags LSB-first into bytes as required by BIP37 / Bitcoin consensus.
    let flag_bytes_len = flags.len().div_ceil(8);
    let mut flag_bytes = vec![0u8; flag_bytes_len];
    for (i, &bit) in flags.iter().enumerate() {
        if bit {
            flag_bytes[i / 8] |= 1u8 << (i % 8);
        }
    }

    let mut out = Vec::new();
    n_tx.consensus_encode(&mut out)
        .map_err(|e| format!("encode n_tx: {e}"))?;
    bitcoin::VarInt(hashes.len() as u64)
        .consensus_encode(&mut out)
        .map_err(|e| format!("encode hashes len: {e}"))?;
    for h in &hashes {
        out.extend_from_slice(h);
    }
    bitcoin::VarInt(flag_bytes.len() as u64)
        .consensus_encode(&mut out)
        .map_err(|e| format!("encode flags len: {e}"))?;
    out.extend_from_slice(&flag_bytes);
    Ok(out)
}

fn electrum_rpc(
    stream: &mut TcpStream,
    id: u64,
    method: &str,
    params: Value,
) -> Result<Value, String> {
    let line = format!(
        "{}\n",
        json!({"jsonrpc": "2.0", "id": id, "method": method, "params": params})
    );
    stream
        .write_all(line.as_bytes())
        .map_err(|e| format!("electrum write {method}: {e}"))?;
    stream
        .flush()
        .map_err(|e| format!("electrum flush {method}: {e}"))?;

    let reader = BufReader::new(stream.try_clone().map_err(|e| e.to_string())?);
    let mut resp_line = String::new();
    reader
        .take(512 * 1024)
        .read_line(&mut resp_line)
        .map_err(|e| format!("electrum read {method}: {e}"))?;
    let val: Value = serde_json::from_str(&resp_line)
        .map_err(|e| format!("electrum bad JSON for {method}: {e}"))?;
    if !val["error"].is_null() {
        return Err(format!("electrum {method} error: {}", val["error"]));
    }
    Ok(val["result"].clone())
}

/// Connects to `host:port` through a local SOCKS5 proxy (`socks_addr`), passing the hostname
/// unresolved (ATYP=0x03) so `.onion` addresses never leak to DNS.
fn socks5_connect(socks_addr: &str, target: &str) -> Result<TcpStream, String> {
    let (host, port_str) = target
        .rsplit_once(':')
        .ok_or_else(|| format!("target '{target}' missing :port"))?;
    let port: u16 = port_str
        .parse()
        .map_err(|_| format!("bad port in '{target}'"))?;
    if host.len() > 255 {
        return Err("hostname too long for SOCKS5".into());
    }

    let mut stream =
        TcpStream::connect(socks_addr).map_err(|e| format!("connect SOCKS5 {socks_addr}: {e}"))?;
    let _ = stream.set_read_timeout(Some(ELECTRUM_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(ELECTRUM_IO_TIMEOUT));

    // Greeting: SOCKS5, 1 method, no-auth (0x00).
    stream
        .write_all(&[0x05, 0x01, 0x00])
        .map_err(|e| format!("SOCKS5 greeting: {e}"))?;
    let mut resp = [0u8; 2];
    stream
        .read_exact(&mut resp)
        .map_err(|e| format!("SOCKS5 greeting resp: {e}"))?;
    if resp != [0x05, 0x00] {
        return Err(format!("SOCKS5 auth rejected: {resp:?}"));
    }

    // Connect request with ATYP=0x03 (domain name).
    let mut req = Vec::with_capacity(7 + host.len());
    req.extend_from_slice(&[0x05, 0x01, 0x00, 0x03, host.len() as u8]);
    req.extend_from_slice(host.as_bytes());
    req.extend_from_slice(&port.to_be_bytes());
    stream
        .write_all(&req)
        .map_err(|e| format!("SOCKS5 connect req: {e}"))?;

    let mut hdr = [0u8; 4];
    stream
        .read_exact(&mut hdr)
        .map_err(|e| format!("SOCKS5 connect resp: {e}"))?;
    if hdr[0] != 0x05 || hdr[1] != 0x00 {
        return Err(format!("SOCKS5 connect failed (code {})", hdr[1]));
    }
    match hdr[3] {
        0x01 => {
            let mut skip = [0u8; 6];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        0x03 => {
            let mut len = [0u8; 1];
            stream.read_exact(&mut len).map_err(|e| e.to_string())?;
            let mut skip = vec![0u8; len[0] as usize + 2];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        0x04 => {
            let mut skip = [0u8; 18];
            stream.read_exact(&mut skip).map_err(|e| e.to_string())?;
        }
        other => return Err(format!("SOCKS5 unknown ATYP {other}")),
    }
    Ok(stream)
}

pub fn is_onion_host_port(s: &str) -> bool {
    let Some((host, port_str)) = s.trim().rsplit_once(':') else {
        return false;
    };
    host.to_ascii_lowercase().ends_with(".onion") && port_str.parse::<u16>().is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::Version;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, TxIn, TxOut, Witness,
    };

    fn make_tx(tag: u32) -> Transaction {
        Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::from_consensus(tag),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x04, (tag & 0xff) as u8, 0xaa, 0xbb, 0xcc]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(10_000 + tag as u64),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, (tag & 0xff) as u8, 0x01]),
            }],
        }
    }

    fn electrum_branch_for(txids: &[Txid], pos: usize) -> Vec<String> {
        let mut level: Vec<[u8; 32]> = txids.iter().map(|t| t.to_byte_array()).collect();
        let mut idx = pos;
        let mut branch = Vec::new();
        while level.len() > 1 {
            if level.len() % 2 == 1 {
                let last = *level.last().unwrap();
                level.push(last);
            }
            let sib_idx = if idx % 2 == 0 { idx + 1 } else { idx - 1 };
            let mut disp = level[sib_idx];
            disp.reverse();
            branch.push(hex::encode(disp));

            let mut next = Vec::with_capacity(level.len() / 2);
            for pair in level.chunks_exact(2) {
                let mut buf = [0u8; 64];
                buf[..32].copy_from_slice(&pair[0]);
                buf[32..].copy_from_slice(&pair[1]);
                next.push(sha256d::Hash::hash(&buf).to_byte_array());
            }
            level = next;
            idx /= 2;
        }
        branch
    }

    #[test]
    fn electrum_branch_verifies_and_builds_valid_pmt_across_block_sizes() {
        for count in [1usize, 2, 3, 4, 5, 7, 8] {
            let txs: Vec<Transaction> = (0..count as u32).map(make_tx).collect();
            let txids: Vec<Txid> = txs.iter().map(|t| t.compute_txid()).collect();
            let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied()).unwrap();
            let header = Header {
                version: Version::TWO,
                prev_blockhash: BlockHash::all_zeros(),
                merkle_root: TxMerkleNode::from_byte_array(root.to_byte_array()),
                time: 1_700_000_000,
                bits: CompactTarget::from_consensus(0x207fffff),
                nonce: 0,
            };
            let mut raw_hdr = Vec::new();
            header.consensus_encode(&mut raw_hdr).unwrap();

            for pos in 0..count {
                let mut raw_tx = Vec::new();
                txs[pos].consensus_encode(&mut raw_tx).unwrap();
                let branch = electrum_branch_for(&txids, pos);
                let proof = verify_electrum_proof(
                    &txids[pos].to_string(),
                    500,
                    count as u32,
                    &hex::encode(&raw_tx),
                    &branch,
                    pos as u32,
                    &raw_hdr,
                )
                .expect("valid Electrum proof should verify and build consensus PMT");
                assert_eq!(proof.merkle_root, header.merkle_root);
                assert_eq!(proof.raw_tx, raw_tx);
            }

            // Tampered header merkle_root must fail verification.
            let mut bad_hdr = raw_hdr.clone();
            bad_hdr[40] ^= 0xff;
            let mut raw_tx0 = Vec::new();
            txs[0].consensus_encode(&mut raw_tx0).unwrap();
            let branch0 = electrum_branch_for(&txids, 0);
            assert!(verify_electrum_proof(
                &txids[0].to_string(),
                500,
                count as u32,
                &hex::encode(&raw_tx0),
                &branch0,
                0,
                &bad_hdr,
            )
            .is_err());

            // Wrong n_tx / branch depth mismatch must fail.
            if count > 1 {
                assert!(verify_electrum_proof(
                    &txids[0].to_string(),
                    500,
                    1,
                    &hex::encode(&raw_tx0),
                    &branch0,
                    0,
                    &raw_hdr,
                )
                .is_err());
            }

            // 64-byte raw transaction must be rejected (CVE-2017-12842).
            let fake64 = "00".repeat(64);
            assert!(verify_electrum_proof(
                &txids[0].to_string(),
                500,
                count as u32,
                &fake64,
                &branch0,
                0,
                &raw_hdr,
            )
            .is_err());
        }
    }

    #[test]
    fn electrum_fallback_filters_clearnet_and_enforces_hourly_cap() {
        let fb = ElectrumFallback::new(
            vec![
                "clearnet.example.com:50001".into(),
                "electrum1.onion:50001".into(),
                "electrum2.onion:50001".into(),
            ],
            Some("127.0.0.1:9050".into()),
        );
        assert_eq!(fb.configured_servers(), 2);

        let now = Instant::now();
        for _ in 0..ELECTRUM_MAX_PER_HOUR {
            assert!(fb.try_consume_budget(now).is_ok());
        }
        assert!(fb.try_consume_budget(now).is_err());

        // Rotation skips servers in backoff.
        let s1 = fb.pick_server(now).unwrap();
        fb.note_failure(&s1, now);
        let s2 = fb.pick_server(now).unwrap();
        assert_ne!(s1, s2);
    }
}
