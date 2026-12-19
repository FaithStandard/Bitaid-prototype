//! Stateless Tier-2 `LightAsk` listener (`design/core_app.md`, Specification §7.2).
//!
//! Runs on its own dedicated TCP port (intended to sit behind its own Tor onion service port),
//! completely separate from `gossip.rs`'s 64-slot bonded gossip port so Tier-2 phone queries
//! can never occupy or evict a worker's bonded consensus/alert links.
//!
//! Protocol (1 request, 1 answer, close):
//! - Client sends `[u32 big-endian length <= TIER2_MAX_ASK_BYTES][payload]`, where `payload` is
//!   either a CBOR-encoded `wire::Msg::LightAsk` (anonymous Tier-2 caller with no identity key)
//!   or a signed `wire::Envelope` carrying `Msg::LightAsk`.
//! - Server enforces an independent concurrent-connection cap and a strict global stranger token
//!   bucket, answers from `LightBackend`, writes `[u32 big-endian length][signed LightAnswer]`,
//!   and closes the connection immediately.

use crate::light_server::{answer_ask, LightBackend};
use crate::wire::{self, Msg};
use bitcoin::secp256k1::Keypair;
use std::io::{Read, Write};
use std::net::{SocketAddr, TcpListener, TcpStream};
use std::sync::atomic::{AtomicBool, AtomicU64, AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// Maximum incoming Tier-2 `LightAsk` frame size (32 KiB).
pub const TIER2_MAX_ASK_BYTES: usize = 32 * 1024;
/// Default concurrent short-lived connections allowed on the stateless Tier-2 port.
pub const TIER2_DEFAULT_MAX_CONCURRENT: usize = 16;
/// Socket read/write timeout per stateless request (fits Tor while blocking slowloris).
const TIER2_IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Clone, Debug)]
pub struct Tier2Config {
    pub max_concurrent: usize,
    /// Sustained stranger asks per second across the whole stateless listener.
    pub rate_per_sec: f64,
    /// Burst capacity for stranger asks.
    pub burst: f64,
}

impl Default for Tier2Config {
    fn default() -> Self {
        Self {
            max_concurrent: TIER2_DEFAULT_MAX_CONCURRENT,
            rate_per_sec: 2.0,
            burst: 8.0,
        }
    }
}

impl Tier2Config {
    /// Tighter budget for active arbitrators / oracle pool members so Tier-2 queries never
    /// compete with FROST co-signing or panel commit/reveal deadlines.
    pub fn tight_for_arbitrator() -> Self {
        Self {
            max_concurrent: 8,
            rate_per_sec: 0.5,
            burst: 2.0,
        }
    }
}

#[derive(Default)]
pub struct Tier2Stats {
    pub served: AtomicU64,
    pub rate_limited: AtomicU64,
    pub rejected: AtomicU64,
    pub active: AtomicUsize,
}

#[derive(Clone, Debug, serde::Serialize)]
pub struct Tier2StatsSnapshot {
    pub served: u64,
    pub rate_limited: u64,
    pub rejected: u64,
    pub active: usize,
}

impl Tier2Stats {
    pub fn snapshot(&self) -> Tier2StatsSnapshot {
        Tier2StatsSnapshot {
            served: self.served.load(Ordering::Relaxed),
            rate_limited: self.rate_limited.load(Ordering::Relaxed),
            rejected: self.rejected.load(Ordering::Relaxed),
            active: self.active.load(Ordering::Relaxed),
        }
    }
}

struct TokenBucket {
    tokens: f64,
    last: Instant,
    rate: f64,
    burst: f64,
}

impl TokenBucket {
    fn new(rate: f64, burst: f64) -> Self {
        Self {
            tokens: burst,
            last: Instant::now(),
            rate,
            burst,
        }
    }

    fn take(&mut self) -> bool {
        let now = Instant::now();
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        self.tokens = (self.tokens + elapsed * self.rate).min(self.burst);
        self.last = now;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        true
    }
}

struct Tier2Buckets {
    anon: TokenBucket,
    /// every signed ask from a key this port does not know shares ONE bucket: a key costs nothing
    /// to mint, so a bucket per key would let one asker sign each ask with a fresh key and never
    /// be limited. Signed and anonymous asks are kept apart, so neither flood starves the other.
    signed: TokenBucket,
}

impl Tier2Buckets {
    fn new(rate: f64, burst: f64) -> Self {
        Self {
            anon: TokenBucket::new(rate, burst),
            signed: TokenBucket::new(rate, burst),
        }
    }

    fn take(&mut self, sender_key: Option<&str>) -> bool {
        match sender_key {
            Some(_) => self.signed.take(),
            None => self.anon.take(),
        }
    }
}

pub struct Tier2Handle {
    addr: SocketAddr,
    stop: Arc<AtomicBool>,
    stats: Arc<Tier2Stats>,
}

impl Tier2Handle {
    pub fn local_addr(&self) -> SocketAddr {
        self.addr
    }

    pub fn stats(&self) -> Tier2StatsSnapshot {
        self.stats.snapshot()
    }

    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for Tier2Handle {
    fn drop(&mut self) {
        self.stop();
    }
}

/// Starts the stateless Tier-2 `LightAsk` listener on `bind_addr` (e.g. `"127.0.0.1:7482"`).
pub fn spawn<B: LightBackend + 'static>(
    bind_addr: &str,
    backend: Arc<B>,
    keys: Keypair,
    cfg: Tier2Config,
) -> Result<Tier2Handle, String> {
    let listener =
        TcpListener::bind(bind_addr).map_err(|e| format!("tier2 bind {bind_addr} failed: {e}"))?;
    let addr = listener
        .local_addr()
        .map_err(|e| format!("tier2 local_addr failed: {e}"))?;
    listener
        .set_nonblocking(true)
        .map_err(|e| format!("tier2 set_nonblocking failed: {e}"))?;

    let stop = Arc::new(AtomicBool::new(false));
    let stats = Arc::new(Tier2Stats::default());
    let buckets = Arc::new(Mutex::new(Tier2Buckets::new(cfg.rate_per_sec, cfg.burst)));

    let stop_bg = stop.clone();
    let stats_bg = stats.clone();
    std::thread::Builder::new()
        .name("bitaid-tier2-light".into())
        .spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match listener.accept() {
                    Ok((stream, _)) => {
                        let prev = stats_bg.active.fetch_add(1, Ordering::AcqRel);
                        if prev >= cfg.max_concurrent {
                            stats_bg.active.fetch_sub(1, Ordering::AcqRel);
                            stats_bg.rate_limited.fetch_add(1, Ordering::Relaxed);
                            drop(stream);
                            continue;
                        }
                        let b = backend.clone();
                        let s = stats_bg.clone();
                        let bk = buckets.clone();
                        let _ = std::thread::Builder::new()
                            .name("bitaid-tier2-req".into())
                            .spawn(move || {
                                handle_one(stream, &*b, &keys, &s, &bk);
                                s.active.fetch_sub(1, Ordering::AcqRel);
                            });
                    }
                    Err(ref e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                        std::thread::sleep(Duration::from_millis(25));
                    }
                    Err(_) => {
                        std::thread::sleep(Duration::from_millis(100));
                    }
                }
            }
        })
        .map_err(|e| format!("spawn tier2 listener thread: {e}"))?;

    Ok(Tier2Handle { addr, stop, stats })
}

fn handle_one<B: LightBackend>(
    mut stream: TcpStream,
    backend: &B,
    keys: &Keypair,
    stats: &Tier2Stats,
    buckets: &Mutex<Tier2Buckets>,
) {
    let _ = stream.set_nonblocking(false);
    let _ = stream.set_read_timeout(Some(TIER2_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIER2_IO_TIMEOUT));

    let mut len_buf = [0u8; 4];
    if stream.read_exact(&mut len_buf).is_err() {
        stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > TIER2_MAX_ASK_BYTES {
        stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }
    let mut payload = vec![0u8; len];
    if stream.read_exact(&mut payload).is_err() {
        stats.rejected.fetch_add(1, Ordering::Relaxed);
        return;
    }

    let (sender_key, ask_msg) = match decode_tier2_ask(&payload) {
        Ok(pair) => pair,
        Err(_) => {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
            return;
        }
    };

    let allowed = buckets
        .lock()
        .unwrap_or_else(|e| e.into_inner())
        .take(sender_key.as_deref());
    if !allowed {
        stats.rate_limited.fetch_add(1, Ordering::Relaxed);
        return;
    }

    match answer_ask(backend, keys, &ask_msg) {
        Ok((_, signed)) => {
            let out_len = (signed.len() as u32).to_be_bytes();
            if stream.write_all(&out_len).is_ok()
                && stream.write_all(&signed).is_ok()
                && stream.flush().is_ok()
            {
                stats.served.fetch_add(1, Ordering::Relaxed);
            } else {
                stats.rejected.fetch_add(1, Ordering::Relaxed);
            }
        }
        Err(_) => {
            stats.rejected.fetch_add(1, Ordering::Relaxed);
        }
    }
}

/// Decodes either an anonymous CBOR `Msg::LightAsk` (`None`) or a signed `wire::Envelope`
/// carrying one (`Some(sender_pubkey_hex)`).
pub fn decode_tier2_ask(bytes: &[u8]) -> Result<(Option<String>, Msg), String> {
    if let Ok(msg) = ciborium::from_reader::<Msg, _>(bytes) {
        if matches!(msg, Msg::LightAsk { .. }) {
            return Ok((None, msg));
        }
        return Err("expected Msg::LightAsk".into());
    }
    let env = wire::verify(bytes)?;
    if matches!(env.msg, Msg::LightAsk { .. }) {
        Ok((Some(env.sender), env.msg))
    } else {
        Err("envelope does not contain Msg::LightAsk".into())
    }
}

/// Client helper: sends one anonymous `Msg::LightAsk` over a stateless TCP stream and returns
/// the verified `wire::Envelope` containing `Msg::LightAnswer`.
pub fn ask_once(addr: SocketAddr, ask: &Msg) -> Result<wire::Envelope, String> {
    let mut raw = Vec::new();
    ciborium::into_writer(ask, &mut raw).map_err(|e| format!("encode LightAsk: {e}"))?;
    let mut stream =
        TcpStream::connect_timeout(&addr, TIER2_IO_TIMEOUT).map_err(|e| format!("connect: {e}"))?;
    let _ = stream.set_read_timeout(Some(TIER2_IO_TIMEOUT));
    let _ = stream.set_write_timeout(Some(TIER2_IO_TIMEOUT));
    stream
        .write_all(&(raw.len() as u32).to_be_bytes())
        .map_err(|e| format!("write len: {e}"))?;
    stream
        .write_all(&raw)
        .map_err(|e| format!("write ask: {e}"))?;
    stream.flush().map_err(|e| format!("flush: {e}"))?;

    let mut len_buf = [0u8; 4];
    stream
        .read_exact(&mut len_buf)
        .map_err(|e| format!("read answer len: {e}"))?;
    let len = u32::from_be_bytes(len_buf) as usize;
    if len == 0 || len > wire::LIGHT_MAX_ANSWER_BYTES {
        return Err(format!("invalid answer length {len}"));
    }
    let mut ans_bytes = vec![0u8; len];
    stream
        .read_exact(&mut ans_bytes)
        .map_err(|e| format!("read answer: {e}"))?;
    wire::verify(&ans_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version};
    use bitcoin::consensus::Encodable;
    use bitcoin::hashes::Hash;
    use bitcoin::merkle_tree::PartialMerkleTree;
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, BlockHash, CompactTarget, OutPoint, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Witness,
    };

    const REGTEST_BITS: u32 = 0x207fffff;

    struct SingleBlockBackend {
        header: Header,
        hash: BlockHash,
        tx: Transaction,
    }

    impl LightBackend for SingleBlockBackend {
        fn tip(&self) -> Result<(u32, String), String> {
            Ok((1, self.hash.to_string()))
        }
        fn active_header_height(&self, block_hash: &str) -> Option<u32> {
            (block_hash == self.hash.to_string()).then_some(1)
        }
        fn block_hash_at(&self, height: u32) -> Option<String> {
            (height == 1).then(|| self.hash.to_string())
        }
        fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
            if block_hash != self.hash.to_string() {
                return None;
            }
            let mut raw = Vec::new();
            self.header.consensus_encode(&mut raw).unwrap();
            Some(raw)
        }
        fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
            if txid != self.tx.compute_txid().to_string() {
                return None;
            }
            let mut raw = Vec::new();
            self.tx.consensus_encode(&mut raw).unwrap();
            Some((raw, self.hash.to_string(), 1))
        }
        fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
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
    fn stateless_tier2_serves_anonymous_ask_and_enforces_rate_limit() {
        let secp = Secp256k1::new();
        let kp = Keypair::new(&secp, &mut rand::thread_rng());
        let tx = Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::ZERO,
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x04, 1, 2, 3, 4]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: vec![TxOut {
                value: Amount::from_sat(50_000),
                script_pubkey: ScriptBuf::from_bytes(vec![0x51, 0x20, 0xaa, 0xbb]),
            }],
        };
        let root = bitcoin::merkle_tree::calculate_root([tx.compute_txid()].into_iter()).unwrap();
        let mut header = Header {
            version: Version::TWO,
            prev_blockhash: BlockHash::all_zeros(),
            merkle_root: TxMerkleNode::from_byte_array(root.to_byte_array()),
            time: 1_700_000_000,
            bits: CompactTarget::from_consensus(REGTEST_BITS),
            nonce: 0,
        };
        let target = header.target();
        while header.validate_pow(target).is_err() {
            header.nonce = header.nonce.wrapping_add(1);
        }
        let hash = header.block_hash();
        let txid = tx.compute_txid().to_string();

        let backend = Arc::new(SingleBlockBackend { header, hash, tx });
        let handle = spawn(
            "127.0.0.1:0",
            backend,
            kp,
            Tier2Config {
                max_concurrent: 4,
                rate_per_sec: 0.01,
                burst: 1.0,
            },
        )
        .unwrap();

        let ask = Msg::LightAsk {
            id: "t2-1".into(),
            locator: vec![],
            txids: vec![txid.clone()],
            outpoints: vec![],
            case_id: None,
            from_height: 0,
            from_index: 0,
            anchor_hash: Some(hash.to_string()),
        };

        // First anonymous ask succeeds and returns a valid signed LightAnswer.
        let env = ask_once(handle.local_addr(), &ask).expect("first ask served");
        assert_eq!(env.sender, kp.x_only_public_key().0.to_string());
        match env.msg {
            Msg::LightAnswer {
                id,
                tip_height,
                txs,
                ..
            } => {
                assert_eq!(id, "t2-1");
                assert_eq!(tip_height, 1);
                assert_eq!(txs.len(), 1);
            }
            other => panic!("expected LightAnswer, got {other:?}"),
        }

        // Immediate second anonymous ask hits the anon burst=1.0 rate limit and is shed.
        assert!(ask_once(handle.local_addr(), &ask).is_err());

        // A signed ask still succeeds: signed asks have their own bucket, apart from anonymous ones.
        let caller_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let signed_ask = wire::sign(&caller_kp, 1, ask.clone());
        let mut stream =
            TcpStream::connect_timeout(&handle.local_addr(), TIER2_IO_TIMEOUT).unwrap();
        stream
            .write_all(&(signed_ask.len() as u32).to_be_bytes())
            .unwrap();
        stream.write_all(&signed_ask).unwrap();
        stream.flush().unwrap();
        let mut lb = [0u8; 4];
        stream.read_exact(&mut lb).unwrap();
        let mut ab = vec![0u8; u32::from_be_bytes(lb) as usize];
        stream.read_exact(&mut ab).unwrap();
        let keyed_env = wire::verify(&ab).expect("keyed ask must not be starved by anon flood");
        assert_eq!(keyed_env.sender, kp.x_only_public_key().0.to_string());

        // A second signed ask under a FRESH key is still shed: keys are free to mint, so signed
        // asks share one bucket instead of getting one each.
        let other_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let signed_again = wire::sign(&other_kp, 1, ask.clone());
        let mut s2 = TcpStream::connect_timeout(&handle.local_addr(), TIER2_IO_TIMEOUT).unwrap();
        s2.write_all(&(signed_again.len() as u32).to_be_bytes())
            .unwrap();
        s2.write_all(&signed_again).unwrap();
        s2.flush().unwrap();
        let mut lb2 = [0u8; 4];
        assert!(
            s2.read_exact(&mut lb2).is_err(),
            "a fresh key must not buy a fresh budget"
        );

        let st = handle.stats();
        assert_eq!(st.served, 2);
        assert!(st.rate_limited >= 1);
    }
}
