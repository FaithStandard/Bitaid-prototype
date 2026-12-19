//! Persistent confirmation proof cache for pruned Bitaid Core nodes (`design/core_app.md`).
//!
//! Pruned Bitcoin Core nodes (`prune=10000` on a recycled phone ≈ 34 days; `prune=20000` on a
//! PC/Pi ≈ 68 days) discard old block bodies, while Bitaid bonds and escrows can live for months.
//! This module caches `(raw_tx, block_hash, height, merkle_path)` (~1 KB per confirmed tx) on
//! disk as soon as it confirms, verifies every entry against consensus `PartialMerkleTree` +
//! block header `merkle_root`, and checks active-chain membership before serving so reorged
//! blocks are never served as active.
//!
//! When a proof is missing and `bitcoind` has pruned the block, `fetch_pruned_block_from_peer`
//! implements Fallback 1 from `design/core_app.md`: `getblockfrompeer <block_hash> <peer_id>`
//! against a `NODE_NETWORK` P2P peer (Bitcoin Core >= 24).

use crate::chain::Rpc;
use crate::light_server::LightBackend;
use bitcoin::block::Header;
use bitcoin::consensus::Decodable;
use bitcoin::merkle_tree::PartialMerkleTree;
use bitcoin::{OutPoint, Transaction, Txid};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::HashMap;
use std::fs;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::str::FromStr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct CachedProof {
    pub txid: String,
    pub raw_tx_hex: String,
    pub block_hash: String,
    pub height: u32,
    pub merkle_path_hex: String,
}

impl CachedProof {
    /// Verifies that `raw_tx_hex` hashes to `txid`, that `merkle_path_hex` proves `txid`,
    /// and (when `raw_header` is supplied) that the Merkle root matches the 80-byte block header.
    pub fn verify(&self, raw_header: Option<&[u8]>) -> Result<(Vec<u8>, Vec<u8>), String> {
        if !is_hex64(&self.txid) {
            return Err("invalid txid hex".into());
        }
        if !is_hex64(&self.block_hash) {
            return Err("invalid block_hash hex".into());
        }
        if self.height == 0 {
            return Err("unconfirmed or genesis height".into());
        }
        let raw_tx = hex::decode(&self.raw_tx_hex).map_err(|e| format!("bad raw_tx_hex: {e}"))?;
        let tx = Transaction::consensus_decode(&mut raw_tx.as_slice())
            .map_err(|e| format!("invalid raw tx: {e}"))?;
        let computed = tx.compute_txid();
        let want_txid = Txid::from_str(&self.txid).map_err(|e| format!("bad txid: {e}"))?;
        if computed != want_txid {
            return Err(format!(
                "txid mismatch: expected {want_txid}, got {computed}"
            ));
        }

        let merkle_path =
            hex::decode(&self.merkle_path_hex).map_err(|e| format!("bad merkle_path_hex: {e}"))?;
        let pmt = PartialMerkleTree::consensus_decode(&mut merkle_path.as_slice())
            .map_err(|e| format!("invalid PartialMerkleTree: {e}"))?;
        let mut matches = Vec::new();
        let mut indexes = Vec::new();
        let root = pmt
            .extract_matches(&mut matches, &mut indexes)
            .map_err(|e| format!("invalid merkle proof: {e:?}"))?;
        if !matches.contains(&want_txid) {
            return Err("merkle proof does not prove txid".into());
        }

        if let Some(hdr_bytes) = raw_header {
            if hdr_bytes.len() != 80 {
                return Err("header must be 80 bytes".into());
            }
            let hdr = Header::consensus_decode(&mut &hdr_bytes[..])
                .map_err(|e| format!("invalid header: {e}"))?;
            if hdr.block_hash().to_string() != self.block_hash {
                return Err("header hash mismatch".into());
            }
            if hdr.merkle_root != root {
                return Err("merkle root does not match block header".into());
            }
        }
        Ok((raw_tx, merkle_path))
    }
}

/// Disk-backed cache of confirmed transaction + Merkle proofs, one atomic JSON file per `txid`.
pub struct ProofCache {
    dir: PathBuf,
    mem: Mutex<HashMap<String, CachedProof>>,
}

impl ProofCache {
    /// Opens (creating if needed) a proof cache directory and loads valid cached entries.
    pub fn open(dir: impl AsRef<Path>) -> Result<Self, String> {
        let dir = dir.as_ref().to_path_buf();
        fs::create_dir_all(&dir).map_err(|e| format!("create proof cache dir: {e}"))?;
        let mut mem = HashMap::new();
        if let Ok(entries) = fs::read_dir(&dir) {
            for ent in entries.flatten() {
                let p = ent.path();
                if p.extension().and_then(|s| s.to_str()) != Some("json") {
                    continue;
                }
                if let Ok(text) = fs::read_to_string(&p) {
                    if let Ok(cp) = serde_json::from_str::<CachedProof>(&text) {
                        if cp.verify(None).is_ok() {
                            mem.insert(cp.txid.clone(), cp);
                        }
                    }
                }
            }
        }
        Ok(Self {
            dir,
            mem: Mutex::new(mem),
        })
    }

    pub fn len(&self) -> usize {
        self.mem.lock().unwrap_or_else(|e| e.into_inner()).len()
    }

    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    pub fn get(&self, txid: &str) -> Option<CachedProof> {
        let key = txid.trim().to_ascii_lowercase();
        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .get(&key)
            .cloned()
    }

    /// Verifies and atomically persists a confirmed proof to disk.
    pub fn put(
        &self,
        txid: &str,
        raw_tx: &[u8],
        block_hash: &str,
        height: u32,
        merkle_path: &[u8],
        raw_header: Option<&[u8]>,
    ) -> Result<(), String> {
        let entry = CachedProof {
            txid: txid.trim().to_ascii_lowercase(),
            raw_tx_hex: hex::encode(raw_tx),
            block_hash: block_hash.trim().to_ascii_lowercase(),
            height,
            merkle_path_hex: hex::encode(merkle_path),
        };
        entry.verify(raw_header)?;

        let json_bytes = serde_json::to_vec(&entry).map_err(|e| format!("encode proof: {e}"))?;
        let final_path = self.dir.join(format!("{}.json", entry.txid));
        let tmp_path = self.dir.join(format!("{}.json.tmp", entry.txid));
        {
            let mut f =
                fs::File::create(&tmp_path).map_err(|e| format!("create tmp proof file: {e}"))?;
            f.write_all(&json_bytes)
                .map_err(|e| format!("write tmp proof file: {e}"))?;
            let _ = f.sync_all();
        }
        fs::rename(&tmp_path, &final_path).map_err(|e| {
            let _ = fs::remove_file(&tmp_path);
            format!("rename proof file: {e}")
        })?;
        self.mem
            .lock()
            .unwrap_or_else(|e| e.into_inner())
            .insert(entry.txid.clone(), entry);
        Ok(())
    }
}

/// Wraps any `LightBackend` with a persistent `ProofCache`:
/// - Reads cached confirmed proofs first (after checking `active_header_height` so reorged blocks
///   are never served as active).
/// - On a live `bitcoind` hit, persists the raw tx + Merkle proof immediately while the block is
///   still unpruned.
pub struct CachedLightBackend<B: LightBackend> {
    inner: B,
    cache: Arc<ProofCache>,
}

impl<B: LightBackend> CachedLightBackend<B> {
    pub fn new(inner: B, cache: Arc<ProofCache>) -> Self {
        Self { inner, cache }
    }

    pub fn cache(&self) -> &Arc<ProofCache> {
        &self.cache
    }

    pub fn inner(&self) -> &B {
        &self.inner
    }

    /// Proactively fetches and caches a confirmed transaction's raw bytes + Merkle proof while
    /// its confirming block is still unpruned.
    pub fn pin_confirmed_tx(&self, txid: &str) -> bool {
        if let Some(cp) = self.cache.get(txid) {
            if self.inner.active_header_height(&cp.block_hash) == Some(cp.height) {
                return true;
            }
        }
        let Some((raw, bh, h)) = self.inner.raw_tx_and_block(txid) else {
            return false;
        };
        let Some(mp) = self.inner.merkle_proof(txid, &bh) else {
            return false;
        };
        let hdr = self.inner.raw_header(&bh);
        self.cache
            .put(txid, &raw, &bh, h, &mp, hdr.as_deref())
            .is_ok()
    }
}

impl<B: LightBackend> LightBackend for CachedLightBackend<B> {
    fn tip(&self) -> Result<(u32, String), String> {
        self.inner.tip()
    }

    fn active_header_height(&self, block_hash: &str) -> Option<u32> {
        self.inner.active_header_height(block_hash)
    }

    fn block_hash_at(&self, height: u32) -> Option<String> {
        self.inner.block_hash_at(height)
    }

    fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
        self.inner.raw_header(block_hash)
    }

    fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
        if let Some(cp) = self.cache.get(txid) {
            if self.inner.active_header_height(&cp.block_hash) == Some(cp.height) {
                if let Ok((raw, _)) = cp.verify(None) {
                    return Some((raw, cp.block_hash, cp.height));
                }
            }
        }
        let (raw, bh, h) = self.inner.raw_tx_and_block(txid)?;
        if let Some(mp) = self.inner.merkle_proof(txid, &bh) {
            let hdr = self.inner.raw_header(&bh);
            let _ = self.cache.put(txid, &raw, &bh, h, &mp, hdr.as_deref());
        }
        Some((raw, bh, h))
    }

    fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
        if let Some(cp) = self.cache.get(txid) {
            if cp.block_hash.eq_ignore_ascii_case(block_hash)
                && self.inner.active_header_height(&cp.block_hash) == Some(cp.height)
            {
                if let Ok((_, mp)) = cp.verify(None) {
                    return Some(mp);
                }
            }
        }
        let mp = self.inner.merkle_proof(txid, block_hash)?;
        if let Some((raw, bh, h)) = self.inner.raw_tx_and_block(txid) {
            if bh.eq_ignore_ascii_case(block_hash) {
                let hdr = self.inner.raw_header(&bh);
                let _ = self.cache.put(txid, &raw, &bh, h, &mp, hdr.as_deref());
            }
        }
        Some(mp)
    }

    fn output_state(&self, op: &OutPoint) -> Result<Option<u32>, String> {
        self.inner.output_state(op)
    }

    fn case_record_txs(&self, case_id: &str, from_height: u32) -> Vec<(String, u32, u32)> {
        self.inner.case_record_txs(case_id, from_height)
    }

    fn anchor_record_txs(&self, from_height: u32) -> Vec<(String, u32, u32)> {
        self.inner.anchor_record_txs(from_height)
    }
}

/// Fallback 1 (`design/core_app.md`): when a pruned `bitcoind` no longer has `block_hash` on disk,
/// ask a connected `NODE_NETWORK` peer for that single block via `getblockfrompeer` (Core >= 24)
/// and wait up to `timeout` for the block to become readable.
pub fn fetch_pruned_block_from_peer(
    rpc: &Rpc,
    block_hash: &str,
    timeout: Duration,
) -> Result<bool, String> {
    if !is_hex64(block_hash) {
        return Err("invalid block_hash".into());
    }
    let peers = rpc.call("getpeerinfo", json!([]))?;
    let Some(arr) = peers.as_array() else {
        return Ok(false);
    };
    // Service bit 0 (0x1) = NODE_NETWORK (full historical blocks).
    let peer_ids: Vec<i64> = arr
        .iter()
        .filter_map(|p| {
            let id = p["id"].as_i64()?;
            let services_hex = p["services"].as_str().unwrap_or("");
            let bits = u64::from_str_radix(services_hex, 16).unwrap_or(0);
            ((bits & 1) != 0).then_some(id)
        })
        .collect();
    if peer_ids.is_empty() {
        return Ok(false);
    }
    let mut requested = false;
    for pid in peer_ids.into_iter().take(3) {
        if rpc
            .call("getblockfrompeer", json!([block_hash, pid]))
            .is_ok()
        {
            requested = true;
            break;
        }
    }
    if !requested {
        return Ok(false);
    }
    let deadline = Instant::now() + timeout;
    while Instant::now() < deadline {
        if rpc.call("getblock", json!([block_hash, 0])).is_ok() {
            return Ok(true);
        }
        std::thread::sleep(Duration::from_millis(500));
    }
    Ok(false)
}

fn is_hex64(s: &str) -> bool {
    s.len() == 64 && s.bytes().all(|b| b.is_ascii_hexdigit())
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::Version;
    use bitcoin::consensus::Encodable;
    use bitcoin::hashes::Hash;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, BlockHash, CompactTarget, ScriptBuf, Sequence, TxIn, TxMerkleNode, TxOut, Witness,
    };
    use std::sync::atomic::{AtomicBool, Ordering};

    const REGTEST_BITS: u32 = 0x207fffff;

    fn encode_tx(tx: &Transaction) -> Vec<u8> {
        let mut raw = Vec::new();
        tx.consensus_encode(&mut raw).unwrap();
        raw
    }

    fn encode_header(h: &Header) -> Vec<u8> {
        let mut raw = Vec::new();
        h.consensus_encode(&mut raw).unwrap();
        raw
    }

    fn mine_block(prev: BlockHash, txs: &[Transaction], time: u32) -> (Header, BlockHash) {
        let txids: Vec<_> = txs.iter().map(|t| t.compute_txid()).collect();
        let root = bitcoin::merkle_tree::calculate_root(txids.iter().copied()).unwrap();
        let mut h = Header {
            version: Version::TWO,
            prev_blockhash: prev,
            merkle_root: TxMerkleNode::from_byte_array(root.to_byte_array()),
            time,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        };
        let target = h.target();
        while h.validate_pow(target).is_err() {
            h.nonce = h.nonce.wrapping_add(1);
        }
        let bh = h.block_hash();
        (h, bh)
    }

    fn make_tx(tag: u32) -> Transaction {
        Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::from_consensus(tag),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x04, (tag & 0xff) as u8, 0x11, 0x22, 0x33]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(100_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 0x01, 0x02]),
            }],
        }
    }

    struct PrunableBackend {
        height: u32,
        header: Header,
        hash: BlockHash,
        tx: Transaction,
        pruned: AtomicBool,
        reorged: AtomicBool,
    }

    impl LightBackend for PrunableBackend {
        fn tip(&self) -> Result<(u32, String), String> {
            Ok((self.height, self.hash.to_string()))
        }

        fn active_header_height(&self, block_hash: &str) -> Option<u32> {
            if self.reorged.load(Ordering::Relaxed) {
                return None;
            }
            (block_hash == self.hash.to_string()).then_some(self.height)
        }

        fn block_hash_at(&self, height: u32) -> Option<String> {
            (height == self.height).then(|| self.hash.to_string())
        }

        fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
            (block_hash == self.hash.to_string()).then(|| encode_header(&self.header))
        }

        fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
            if self.pruned.load(Ordering::Relaxed) {
                return None;
            }
            if txid == self.tx.compute_txid().to_string() {
                Some((encode_tx(&self.tx), self.hash.to_string(), self.height))
            } else {
                None
            }
        }

        fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
            if self.pruned.load(Ordering::Relaxed) {
                return None;
            }
            if block_hash != self.hash.to_string() || txid != self.tx.compute_txid().to_string() {
                return None;
            }
            let pmt = PartialMerkleTree::from_txids(&[self.tx.compute_txid()], &[true]);
            Some(bitcoin::consensus::encode::serialize(&pmt))
        }

        fn output_state(&self, _op: &OutPoint) -> Result<Option<u32>, String> {
            Ok(Some(1))
        }

        fn case_record_txs(&self, _case_id: &str, _from_height: u32) -> Vec<(String, u32, u32)> {
            Vec::new()
        }
    }

    #[test]
    fn cached_backend_serves_after_prune_and_rejects_after_reorg() {
        let dir = std::env::temp_dir().join(format!(
            "bitaid_proof_cache_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let tx = make_tx(7);
        let txid = tx.compute_txid().to_string();
        let (header, hash) = mine_block(BlockHash::all_zeros(), &[tx.clone()], 1_700_000_000);

        let cache = Arc::new(ProofCache::open(&dir).unwrap());
        let backend = CachedLightBackend::new(
            PrunableBackend {
                height: 100,
                header,
                hash,
                tx: tx.clone(),
                pruned: AtomicBool::new(false),
                reorged: AtomicBool::new(false),
            },
            cache.clone(),
        );

        // 1. First read populates the disk cache.
        assert!(backend.pin_confirmed_tx(&txid));
        assert_eq!(cache.len(), 1);

        // 2. Re-open cache from disk and simulate bitcoind pruning the block body.
        let reloaded = Arc::new(ProofCache::open(&dir).unwrap());
        assert_eq!(reloaded.len(), 1);
        backend.inner().pruned.store(true, Ordering::Relaxed);

        let (raw, bh, h) = backend
            .raw_tx_and_block(&txid)
            .expect("served from proof cache after prune");
        assert_eq!(raw, encode_tx(&tx));
        assert_eq!(bh, hash.to_string());
        assert_eq!(h, 100);
        assert!(backend.merkle_proof(&txid, &bh).is_some());

        // 3. Simulate a reorg: block is no longer on the active chain -> cache must refuse.
        backend.inner().reorged.store(true, Ordering::Relaxed);
        assert!(backend.raw_tx_and_block(&txid).is_none());
        assert!(backend.merkle_proof(&txid, &bh).is_none());

        let _ = fs::remove_dir_all(&dir);
    }
}
