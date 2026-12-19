//! Core-side handler for link-local `LightAsk` requests (Specification §7.2, `design/phone_light.md`).
//!
//! Answers each `LightAsk` from the Core's own `bitcoind` (`Rpc`), signs the `LightAnswer` with
//! the Core's identity key, and returns it on the same link (never flooded, never stored in the
//! gossip replay log).

use crate::chain::Rpc;
use crate::gossip::LocalLink;
use crate::wire::{
    self, light_ask_hash, LightCover, LightOutput, LightRecord, LightTxProof, Msg,
    LIGHT_MAX_ANSWER_BYTES, LIGHT_MAX_HEADERS, LIGHT_MAX_OUTPUTS, LIGHT_MAX_RECORDS, LIGHT_MAX_TXS,
};
use bitcoin::secp256k1::Keypair;
use bitcoin::OutPoint;
use std::collections::{HashMap, HashSet, VecDeque};
use std::str::FromStr;
use std::sync::Arc;
use std::time::{Duration, Instant};

/// Per-link rate limit for strangers' `LightAsk`s: 1 ask/s with a burst of 4.
/// Excess asks are dropped with no answer (withholding, which §7.2 already accounts for).
pub const ASK_RATE: f64 = 1.0;
pub const ASK_BURST: f64 = 4.0;
/// Generous budget for the Core owner's own registered device keys (`BITAID_OWN_KEYS`).
pub const OWN_ASK_RATE: f64 = 4.0;
pub const OWN_ASK_BURST: f64 = 16.0;
const MAX_PENDING_OWN: usize = 64;
/// An ask older than this is dropped unanswered: its asker waits this long
/// (`light_client::REFRESH_TIMEOUT_SECS`) and then asks again.
const STALE_ASK: Duration = Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS);

/// What the Core's light server did with the asks it got, logged once a minute.
#[derive(Default, Debug, Clone)]
pub struct AskStats {
    pub received: u64,
    pub over_budget: u64,
    pub queue_full: u64,
    pub stale: u64,
    pub answered: u64,
    pub failed: u64,
    pub answer_ms_total: u64,
    pub answer_ms_max: u64,
}
const MAX_PENDING_STRANGER: usize = 64;

/// Per-link token bucket + priority queue for `LightAsk`s:
/// - Bounds what any single link can cost the Core's `bitcoind` (strangers: 1/s, burst 4).
/// - Prioritizes asks signed by the Core owner's own device keys (`BITAID_OWN_KEYS`, comma-separated
///   x-only hex pubkeys) ahead of strangers' asks without filtering strangers out.
pub struct AskScheduler {
    own_keys: HashSet<String>,
    /// `BITAID_OWN_KEYS_FILE`: comma-separated paths, each holding device pubkeys (one per line or
    /// comma-separated), re-read at most once a second when an ask comes from an unknown key, so a
    /// device paired after the Core started gets its own budget without a restart
    own_files: Vec<String>,
    own_read: Option<Instant>,
    buckets: HashMap<u64, (f64, Instant)>,
    own_queue: VecDeque<(u64, wire::Envelope, Instant)>,
    stranger_queue: VecDeque<(u64, wire::Envelope, Instant)>,
    /// counters for the Core's periodic `light-server stats` line
    pub stats: AskStats,
}

impl AskScheduler {
    pub fn new(own_keys: HashSet<String>) -> Self {
        let normalized = own_keys
            .into_iter()
            .map(|k| k.trim().to_ascii_lowercase())
            .filter(|k| !k.is_empty())
            .collect();
        Self {
            own_keys: normalized,
            own_files: Vec::new(),
            own_read: None,
            buckets: HashMap::new(),
            own_queue: VecDeque::new(),
            stranger_queue: VecDeque::new(),
            stats: AskStats::default(),
        }
    }

    pub fn from_env() -> Self {
        let keys = crate::config::var("BITAID_OWN_KEYS")
            .unwrap_or_default()
            .split(',')
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .collect();
        let mut s = Self::new(keys);
        s.own_files = crate::config::var("BITAID_OWN_KEYS_FILE")
            .unwrap_or_default()
            .split(',')
            .map(|p| p.trim().to_string())
            .filter(|p| !p.is_empty())
            .collect();
        if let Some(pp) = crate::home_policy::policy_path_from_env() {
            if let Some(pol) = crate::home_policy::load_policy(&pp) {
                eprintln!(
                    "home_policy: loaded {} (mode={}, max_open_cases={}, max_24h_noshow_sats={}, radius_km={}, hours={}..{})",
                    pp.display(),
                    pol.cosign_mode,
                    pol.max_open_cases,
                    pol.max_24h_noshow_sats,
                    pol.area_radius_km,
                    pol.hours_start,
                    pol.hours_end,
                );
            }
        }
        s
    }

    pub fn is_own(&self, sender: &str) -> bool {
        self.own_keys.contains(&sender.to_ascii_lowercase())
    }

    fn refresh_own_files(&mut self, now: Instant) {
        if self.own_files.is_empty()
            || self
                .own_read
                .is_some_and(|t| now.saturating_duration_since(t) < Duration::from_secs(1))
        {
            return;
        }
        self.own_read = Some(now);
        for p in &self.own_files {
            if let Ok(t) = std::fs::read_to_string(p) {
                for k in t.split(|c: char| c == ',' || c.is_whitespace()) {
                    let k = k.trim().to_ascii_lowercase();
                    if k.len() == 64 && hex::decode(&k).is_ok() {
                        self.own_keys.insert(k);
                    }
                }
            }
        }
    }

    /// Admits an incoming ask under its link's token bucket. Returns `false` (drop silently)
    /// when the link has exhausted its budget or the pending queue is full.
    pub fn enqueue_at(&mut self, link_id: u64, env: wire::Envelope, now: Instant) -> bool {
        if !self.is_own(&env.sender) {
            self.refresh_own_files(now);
        }
        let own = self.is_own(&env.sender);
        let (rate, burst) = if own {
            (OWN_ASK_RATE, OWN_ASK_BURST)
        } else {
            (ASK_RATE, ASK_BURST)
        };
        if self.buckets.len() > 4_096 && !self.buckets.contains_key(&link_id) {
            self.buckets
                .retain(|_, (_, t)| now.saturating_duration_since(*t) < Duration::from_secs(600));
        }
        let entry = self.buckets.entry(link_id).or_insert((burst, now));
        let elapsed = now.saturating_duration_since(entry.1).as_secs_f64();
        entry.0 = (entry.0 + elapsed * rate).min(burst);
        entry.1 = now;
        self.stats.received += 1;
        if entry.0 < 1.0 {
            self.stats.over_budget += 1;
            return false;
        }
        entry.0 -= 1.0;
        let (q, cap) = if own {
            (&mut self.own_queue, MAX_PENDING_OWN)
        } else {
            (&mut self.stranger_queue, MAX_PENDING_STRANGER)
        };
        if q.len() >= cap {
            self.stats.queue_full += 1;
            return false;
        }
        q.push_back((link_id, env, now));
        true
    }

    /// Pops the next ask to serve: own devices always go ahead of strangers. An ask that waited
    /// longer than its asker waits for an answer (`STALE_ASK`) is dropped unanswered: the asker
    /// has given up on it, and answering it would only delay the asks still being waited for.
    pub fn pop_next(&mut self) -> Option<(u64, wire::Envelope)> {
        self.pop_next_at(Instant::now())
    }

    pub fn pop_next_at(&mut self, now: Instant) -> Option<(u64, wire::Envelope)> {
        loop {
            let (link_id, env, at) = self
                .own_queue
                .pop_front()
                .or_else(|| self.stranger_queue.pop_front())?;
            if now.saturating_duration_since(at) > STALE_ASK {
                self.stats.stale += 1;
                continue;
            }
            return Some((link_id, env));
        }
    }

    pub fn queued(&self) -> usize {
        self.own_queue.len() + self.stranger_queue.len()
    }

    pub fn is_empty(&self) -> bool {
        self.own_queue.is_empty() && self.stranger_queue.is_empty()
    }
}

/// Read-only chain data needed to build a `LightAnswer`. Implemented for `Rpc` (live `bitcoind`)
/// and for in-memory test chains.
pub trait LightBackend: Send + Sync {
    fn tip(&self) -> Result<(u32, String), String>;
    fn active_header_height(&self, block_hash: &str) -> Option<u32>;
    fn block_hash_at(&self, height: u32) -> Option<String>;
    fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>>;
    fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)>;
    fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>>;
    /// Returns `Ok(Some(confirmations))` if `op` is unspent, `Ok(None)` if spent or missing.
    fn output_state(&self, op: &OutPoint) -> Result<Option<u32>, String>;
    /// Returns `(txid_hex, height, tx_pos)` for all on-chain Bitaid records of `case_id` at `height >= from_height`.
    fn case_record_txs(&self, case_id: &str, from_height: u32) -> Vec<(String, u32, u32)>;
    /// Returns `(txid_hex, height, tx_pos)` for all `KIND_ANCHOR` checkpoint/message anchor records at `height >= from_height`.
    fn anchor_record_txs(&self, _from_height: u32) -> Vec<(String, u32, u32)> {
        Vec::new()
    }
}

impl LightBackend for Rpc {
    fn tip(&self) -> Result<(u32, String), String> {
        let h = self.height();
        let hash = self
            .block_hash_at(h)
            .ok_or_else(|| format!("cannot read tip hash at height {h}"))?;
        Ok((h, hash))
    }

    fn active_header_height(&self, block_hash: &str) -> Option<u32> {
        Rpc::active_header_height(self, block_hash)
    }

    fn block_hash_at(&self, height: u32) -> Option<String> {
        Rpc::block_hash_at(self, height)
    }

    fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
        Rpc::raw_header(self, block_hash)
    }

    fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
        Rpc::raw_tx_and_block(self, txid)
    }

    fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
        Rpc::merkle_proof(self, txid, block_hash)
    }

    fn output_state(&self, op: &OutPoint) -> Result<Option<u32>, String> {
        self.utxo_state(op).map(|opt| opt.map(|(_, conf)| conf))
    }

    fn case_record_txs(&self, case_id: &str, from_height: u32) -> Vec<(String, u32, u32)> {
        self.ledger(|l| {
            let mut out = Vec::new();
            for inc in &l.incidents {
                if inc.case == case_id && inc.height >= from_height {
                    out.push((inc.txid.to_string(), inc.height, inc.pos as u32));
                }
            }
            for post in &l.postings {
                if post.case == case_id && post.at.height >= from_height {
                    out.push((
                        post.at.op.txid.to_string(),
                        post.at.height,
                        post.at.pos as u32,
                    ));
                }
            }
            for tier in &l.tiers {
                if tier.case == case_id && tier.height >= from_height {
                    out.push((tier.txid.to_string(), tier.height, tier.pos as u32));
                }
            }
            out
        })
    }

    fn anchor_record_txs(&self, from_height: u32) -> Vec<(String, u32, u32)> {
        self.ledger(|l| {
            l.anchor_txs
                .iter()
                .filter(|(_, _, h, _)| *h >= from_height)
                .map(|(_, txid, h, pos)| (txid.to_string(), *h, *pos))
                .collect()
        })
    }
}

/// Builds and signs a `LightAnswer` for `ask` using `backend`.
///
/// Guarantees:
/// - Headers start at `common_ancestor + 1` (resolved from `ask.locator` on the active chain),
///   capped at `LIGHT_MAX_HEADERS`, with `headers_from` set to `headers[0]`'s height.
/// - Every requested `outpoint`'s creating transaction is included in `txs` (and `covers`) so the
///   client derives output value and scriptPubKey from a Merkle-proven transaction.
/// - The signed envelope respects `LIGHT_MAX_ANSWER_BYTES` (trimming trailing headers if needed).
pub fn answer_ask<B: LightBackend>(
    backend: &B,
    keys: &Keypair,
    ask: &Msg,
) -> Result<(Msg, Vec<u8>), String> {
    let Msg::LightAsk {
        id,
        locator,
        txids,
        outpoints,
        case_id,
        from_height,
        from_index,
        anchor_hash,
    } = ask
    else {
        return Err("expected Msg::LightAsk".into());
    };
    ask.check_light_bounds(0)?;

    let ask_hash = light_ask_hash(ask);
    let (tip_height, tip_hash) = backend.tip()?;

    // 1. Resolve headers: either cold-bootstrap from a pinned `anchor_hash` (10 hash-linked
    //    ancestors + anchor + post-anchor headers in one round-trip) or from `locator`.
    let mut headers: Vec<Vec<u8>> = Vec::new();
    let mut headers_from = tip_height;
    if let Some(ah) = anchor_hash.as_deref().filter(|_| locator.is_empty()) {
        if let Some(anchor_h) = backend.active_header_height(ah) {
            let start_h = anchor_h.saturating_sub(10);
            let end_h = tip_height.min(start_h.saturating_add(LIGHT_MAX_HEADERS as u32 - 1));
            headers_from = start_h;
            for h in start_h..=end_h {
                let Some(bh) = backend.block_hash_at(h) else {
                    break;
                };
                let Some(raw) = backend.raw_header(&bh) else {
                    break;
                };
                if raw.len() != 80 {
                    break;
                }
                headers.push(raw);
            }
            if headers.is_empty() {
                headers_from = tip_height;
            }
        }
    } else if !locator.is_empty() {
        let common = locator.iter().find_map(|h| backend.active_header_height(h));
        if let Some(common_h) = common {
            let start_h = common_h.saturating_add(1);
            if start_h <= tip_height {
                let end_h = tip_height.min(start_h.saturating_add(LIGHT_MAX_HEADERS as u32 - 1));
                headers_from = start_h;
                for h in start_h..=end_h {
                    let Some(bh) = backend.block_hash_at(h) else {
                        break;
                    };
                    let Some(raw) = backend.raw_header(&bh) else {
                        break;
                    };
                    if raw.len() != 80 {
                        break;
                    }
                    headers.push(raw);
                }
                if headers.is_empty() {
                    headers_from = tip_height;
                }
            }
        }
    }

    // 2. Collect deduplicated txids: explicitly requested txids + creating txids of requested outpoints.
    let mut want_txids: Vec<String> = Vec::new();
    let mut seen_txids: HashSet<String> = HashSet::new();
    for txid in txids {
        if want_txids.len() >= LIGHT_MAX_TXS {
            break;
        }
        if seen_txids.insert(txid.clone()) {
            want_txids.push(txid.clone());
        }
    }
    let parsed_ops: Vec<(String, Option<OutPoint>)> = outpoints
        .iter()
        .take(LIGHT_MAX_OUTPUTS)
        .map(|s| (s.clone(), OutPoint::from_str(s).ok()))
        .collect();
    for (_, op) in &parsed_ops {
        if want_txids.len() >= LIGHT_MAX_TXS {
            break;
        }
        if let Some(op) = op {
            let txid = op.txid.to_string();
            if seen_txids.insert(txid.clone()) {
                want_txids.push(txid);
            }
        }
    }

    let mut txs: Vec<LightTxProof> = Vec::new();
    let mut covers: Vec<LightCover> = Vec::new();
    let mut tx_heights: HashMap<String, u32> = HashMap::new();
    for txid in &want_txids {
        let Some((raw, block_hash, height)) = backend.raw_tx_and_block(txid) else {
            continue;
        };
        let Some(merkle_path) = backend.merkle_proof(txid, &block_hash) else {
            continue;
        };
        tx_heights.insert(txid.clone(), height);
        txs.push(LightTxProof {
            raw,
            height,
            block_hash,
            merkle_path,
        });
        covers.push(LightCover::Tx(txid.clone()));
    }

    // 3. Output spend status (value & script come from the creating tx in `txs`).
    let mut outputs: Vec<LightOutput> = Vec::new();
    for (op_str, op) in &parsed_ops {
        let Some(op) = op else {
            continue;
        };
        let creating_h = tx_heights.get(&op.txid.to_string()).copied().unwrap_or(0);
        let (unspent, height) = match backend.output_state(op) {
            Ok(Some(conf)) if conf > 0 => {
                let h = if creating_h > 0 {
                    creating_h
                } else {
                    tip_height.saturating_add(1).saturating_sub(conf)
                };
                (true, h)
            }
            Ok(Some(_)) | Ok(None) => (false, creating_h),
            Err(_) => continue,
        };
        outputs.push(LightOutput {
            outpoint: op_str.clone(),
            unspent,
            spent_by: None,
            height,
        });
        covers.push(LightCover::Output(op_str.clone()));
    }

    // 4. Case on-chain records and `KIND_ANCHOR` checkpoint records at `(h, pos) >= (from_height, from_index)`.
    // Ordered deterministically by `(height, tx_pos)`. Stops at `LIGHT_MAX_RECORDS` OR at the
    // first record that cannot be proved (never silently dropping an unprovable record while
    // signing the range as complete). `records_through` is signed as the exact last complete cursor.
    let mut records: Vec<LightRecord> = Vec::new();
    let mut records_through: (u32, u32) = (tip_height, u32::MAX);
    let mut want_recs: Vec<(String, u32, u32)> = Vec::new();
    if let Some(cid) = case_id {
        want_recs.extend(backend.case_record_txs(cid, *from_height));
    }
    if *from_height > 0 {
        want_recs.extend(backend.anchor_record_txs(*from_height));
    }
    if !want_recs.is_empty() {
        want_recs.retain(|(_, h, pos)| (*h, *pos) >= (*from_height, *from_index));
        want_recs.sort_by(|a, b| (a.1, a.2, &a.0).cmp(&(b.1, b.2, &b.0)));
        want_recs.dedup_by(|a, b| a.1 == b.1 && a.2 == b.2 && a.0 == b.0);
        let mut last_included: Option<(u32, u32)> = None;
        let mut stopped_early = false;
        for (i, (txid, rec_h, rec_pos)) in want_recs.iter().enumerate() {
            if i >= LIGHT_MAX_RECORDS {
                stopped_early = true;
                records_through = last_included.unwrap_or_else(|| {
                    if *rec_pos > 0 {
                        (*rec_h, *rec_pos - 1)
                    } else {
                        (rec_h.saturating_sub(1), u32::MAX)
                    }
                });
                break;
            }
            let Some((raw, block_hash, height)) = backend.raw_tx_and_block(txid) else {
                stopped_early = true;
                records_through = last_included.unwrap_or_else(|| {
                    if *rec_pos > 0 {
                        (*rec_h, *rec_pos - 1)
                    } else {
                        (rec_h.saturating_sub(1), u32::MAX)
                    }
                });
                break;
            };
            let Some(merkle_path) = backend.merkle_proof(txid, &block_hash) else {
                stopped_early = true;
                records_through = last_included.unwrap_or_else(|| {
                    if *rec_pos > 0 {
                        (*rec_h, *rec_pos - 1)
                    } else {
                        (rec_h.saturating_sub(1), u32::MAX)
                    }
                });
                break;
            };
            records.push(LightRecord {
                txid: txid.clone(),
                height,
                block_hash,
                merkle_path,
                record: raw,
            });
            covers.push(LightCover::Record(txid.clone()));
            last_included = Some((*rec_h, *rec_pos));
        }
        if !stopped_early {
            records_through = (tip_height, u32::MAX);
        }
    }

    // 5. Sign and ensure the serialized envelope stays within `LIGHT_MAX_ANSWER_BYTES`.
    // If oversized, trim trailing headers so the client still gets a contiguous prefix and can
    // follow up with an updated locator.
    loop {
        let ans = Msg::LightAnswer {
            id: id.clone(),
            ask_hash: ask_hash.clone(),
            tip_height,
            tip_hash: tip_hash.clone(),
            headers_from: if headers.is_empty() {
                tip_height
            } else {
                headers_from
            },
            headers: headers.clone(),
            txs: txs.clone(),
            outputs: outputs.clone(),
            records: records.clone(),
            records_through,
            covers: covers.clone(),
        };
        let signed = wire::sign(keys, tip_height, ans.clone());
        if signed.len() <= LIGHT_MAX_ANSWER_BYTES {
            ans.check_light_bounds(signed.len())?;
            return Ok((ans, signed));
        }
        if headers.is_empty() {
            return Err(format!(
                "LightAnswer exceeds byte cap even with 0 headers ({} > {LIGHT_MAX_ANSWER_BYTES})",
                signed.len()
            ));
        }
        let next_len = headers.len() / 2;
        headers.truncate(next_len);
    }
}

impl LightBackend for Arc<Rpc> {
    fn tip(&self) -> Result<(u32, String), String> {
        (**self).tip()
    }
    fn active_header_height(&self, block_hash: &str) -> Option<u32> {
        (**self).active_header_height(block_hash)
    }
    fn block_hash_at(&self, height: u32) -> Option<String> {
        (**self).block_hash_at(height)
    }
    fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
        (**self).raw_header(block_hash)
    }
    fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
        (**self).raw_tx_and_block(txid)
    }
    fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
        (**self).merkle_proof(txid, block_hash)
    }
    fn output_state(&self, op: &OutPoint) -> Result<Option<u32>, String> {
        (**self).output_state(op)
    }
    fn case_record_txs(&self, case_id: &str, from_height: u32) -> Vec<(String, u32, u32)> {
        (**self).case_record_txs(case_id, from_height)
    }
    fn anchor_record_txs(&self, from_height: u32) -> Vec<(String, u32, u32)> {
        (**self).anchor_record_txs(from_height)
    }
}

/// One-time pairing tokens expire after 24 hours.
pub const PAIR_TOKEN_TTL_SECS: u64 = 86_400;

fn ct_eq_bytes(a: &[u8], b: &[u8]) -> bool {
    if a.len() != b.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in a.iter().zip(b.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

/// Validates a phone's sealed `PairRequest` against `token_file`, burns the matching token
/// atomically (single-use, 24 h TTL), and appends the phone's 64-hex pubkey (`sender_hex`) to
/// `own_keys_file`. Never logs the token value.
pub fn handle_pair_request(
    keys: &Keypair,
    sender_hex: &str,
    sealed_hex: &str,
    token_file: &std::path::Path,
    own_keys_file: &std::path::Path,
    now_secs: u64,
) -> Result<(), String> {
    let phone_key = sender_hex.trim().to_ascii_lowercase();
    if phone_key.len() != 64 || !phone_key.bytes().all(|b| b.is_ascii_hexdigit()) {
        return Err("invalid phone key".into());
    }
    let sender_xo = wire::xonly(&phone_key).ok_or_else(|| "invalid phone pubkey".to_string())?;
    let ct = hex::decode(sealed_hex.trim()).map_err(|_| "malformed sealed payload".to_string())?;
    // The token must still unseal from this phone's key (proves it holds a pairing QR), but a phone
    // already in own_keys gets "paired" again: a retry after a lost reply must not fail on the burnt
    // token. The envelope signature already proves the sender owns this key.
    if wire::unseal(keys, &sender_xo, b"bitaid/pair", &ct).is_some() {
        let existing = std::fs::read_to_string(own_keys_file).unwrap_or_default();
        if existing
            .lines()
            .any(|l| l.trim().eq_ignore_ascii_case(&phone_key))
        {
            return Ok(());
        }
    }
    let ct = hex::decode(sealed_hex.trim()).map_err(|_| "malformed sealed payload".to_string())?;
    let pt = wire::unseal(keys, &sender_xo, b"bitaid/pair", &ct)
        .ok_or_else(|| "cannot unseal pair token".to_string())?;
    let submitted = String::from_utf8(pt)
        .map_err(|_| "invalid pair token encoding".to_string())?
        .trim()
        .to_ascii_lowercase();
    if submitted.len() < 16
        || submitted.len() > 128
        || !submitted.bytes().all(|b| b.is_ascii_hexdigit())
    {
        return Err("invalid pair token".into());
    }
    let raw =
        std::fs::read_to_string(token_file).map_err(|_| "no pending pair token".to_string())?;
    let mut kept_lines: Vec<String> = Vec::new();
    let mut matched = false;
    let mut expired_match = false;
    for line in raw.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }
        let mut parts = trimmed.split_whitespace();
        let tok = parts.next().unwrap_or("").to_ascii_lowercase();
        let created = parts
            .next()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(0);
        let is_expired = created == 0 || now_secs.saturating_sub(created) > PAIR_TOKEN_TTL_SECS;
        if !matched && ct_eq_bytes(tok.as_bytes(), submitted.as_bytes()) {
            if is_expired {
                expired_match = true;
            } else {
                matched = true;
            }
            // Drop matched (or expired matched) token from the pending file.
            continue;
        }
        if !is_expired {
            kept_lines.push(trimmed.to_string());
        }
    }
    if !matched {
        return Err(if expired_match {
            "pair token expired".into()
        } else {
            "pair token invalid or already used".into()
        });
    }
    // Burn the token atomically before adding the phone key.
    let mut new_tok_body = kept_lines.join("\n");
    if !new_tok_body.is_empty() {
        new_tok_body.push('\n');
    }
    let tmp_tok = token_file.with_extension("tok.tmp");
    std::fs::write(&tmp_tok, new_tok_body.as_bytes())
        .map_err(|e| format!("write pending token file: {e}"))?;
    std::fs::rename(&tmp_tok, token_file)
        .map_err(|e| format!("replace pending token file: {e}"))?;

    // Append phone key to own_keys_file (deduped).
    if let Some(parent) = own_keys_file.parent() {
        let _ = std::fs::create_dir_all(parent);
    }
    let existing = std::fs::read_to_string(own_keys_file).unwrap_or_default();
    if !existing
        .lines()
        .any(|l| l.trim().eq_ignore_ascii_case(&phone_key))
    {
        use std::io::Write;
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(own_keys_file)
            .map_err(|e| format!("open own keys file: {e}"))?;
        writeln!(f, "{phone_key}").map_err(|e| format!("append own key: {e}"))?;
    }
    Ok(())
}

fn home_lat_lon_from_policy_or_env(policy: &crate::home_policy::HomePolicy) -> Option<(f64, f64)> {
    let valid = |lat: f64, lon: f64| {
        lat.is_finite()
            && lon.is_finite()
            && (-90.0..=90.0).contains(&lat)
            && (-180.0..=180.0).contains(&lon)
    };
    if let (Some(lat), Some(lon)) = (policy.area_lat, policy.area_lon) {
        if valid(lat, lon) {
            return Some((lat, lon));
        }
    }
    let lat = crate::config::var("BITAID_HOME_LAT")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())?;
    let lon = crate::config::var("BITAID_HOME_LON")
        .ok()
        .and_then(|s| s.trim().parse::<f64>().ok())?;
    valid(lat, lon).then_some((lat, lon))
}

/// Evaluates and co-signs a phone's 2-of-2 `ForfeitCosignRequest` on `core_keys` after
/// independently verifying the signed `Alert`, `Roster`, on-chain bond UTXO, and `HomePolicy`.
#[allow(clippy::too_many_arguments)]
pub fn handle_forfeit_cosign_request(
    core_keys: &Keypair,
    rpc: &Rpc,
    sender: &str,
    is_own: bool,
    has_log_match: bool,
    req: &Msg,
    policy: &crate::home_policy::HomePolicy,
    tracker: &mut crate::home_policy::PolicyTracker,
    home_lat_lon: Option<(f64, f64)>,
    now_secs: u64,
) -> Result<Vec<String>, String> {
    if !is_own {
        return Err("sender key is not a paired device of this Home Node".into());
    }
    let Msg::ForfeitCosignRequest {
        case_id,
        bond_op,
        bond_scoped_keys,
        bond_scoped_threshold,
        bond_cold,
        bond_fallback,
        bond_payout_spk,
        alert_raw,
        roster_raw,
        ..
    } = req
    else {
        return Err("expected ForfeitCosignRequest".into());
    };
    let a_env = wire::verify(alert_raw).map_err(|e| format!("bad alert envelope: {e}"))?;
    let (_, pool_id) = crate::relock::alert_oracle_pair(&a_env.msg)
        .ok_or_else(|| "alert missing registration oracle".to_string())?;
    let a = crate::case::Alerted::check(&a_env.sender, &a_env.msg, |op| rpc.output(op), &pool_id)
        .map_err(|e| format!("alert verification failed: {e}"))?;
    if a.case_hex != *case_id {
        return Err("alert case_id mismatch".into());
    }
    let r_env = wire::verify(roster_raw).map_err(|e| format!("bad roster envelope: {e}"))?;
    if r_env.sender != a_env.sender {
        return Err("roster sender does not match alert caller".into());
    }
    let r = crate::case::Rostered::from_msg(&r_env.msg)
        .ok_or_else(|| "invalid Roster payload".to_string())?;
    if r_env.msg.case_id() != Some(case_id.as_str()) {
        return Err("roster case_id mismatch".into());
    }
    if !r.seats.iter().any(|s| s == sender) {
        return Err("requesting phone identity is not seated in roster".into());
    }
    if crate::case::incident_tx(&a, &r).compute_txid() != r.incident_txid {
        return Err("roster incident_txid mismatch".into());
    }

    let primary_scoped = bond_scoped_keys
        .first()
        .ok_or_else(|| "missing bond_scoped_keys".to_string())?;
    let pol = wire::bond_policy_from_fields(
        primary_scoped,
        bond_scoped_keys,
        Some(*bond_scoped_threshold),
    )
    .ok_or_else(|| "invalid bond scoped policy".to_string())?;
    let home_xo = core_keys.x_only_public_key().0;
    if !pol.devices.contains(&home_xo) {
        return Err("Home Node key is not a signer in this bond policy".into());
    }
    let cold_xo = wire::xonly(bond_cold).ok_or_else(|| "invalid bond_cold".to_string())?;
    let case_oracle =
        wire::xonly(&a.oracle_key).ok_or_else(|| "invalid case oracle_key".to_string())?;
    let payout_spk = bitcoin::ScriptBuf::from_hex(bond_payout_spk)
        .map_err(|_| "invalid bond_payout_spk".to_string())?;
    let op = OutPoint::from_str(bond_op).map_err(|_| "invalid bond_op".to_string())?;
    let u = rpc
        .utxo(&op)
        .ok_or_else(|| "bond outpoint not found or already spent".to_string())?;
    let bond = crate::arb::Bond::with_policy(
        op,
        u.value.to_sat(),
        pol,
        cold_xo,
        *bond_fallback,
        payout_spk,
    );
    if u.script_pubkey != bond.tree(&case_oracle).script_pubkey() {
        return Err("on-chain bond scriptPubKey does not match stated policy".into());
    }

    let distance_km = home_lat_lon.and_then(|(hlat, hlon)| {
        let cell = h3o::CellIndex::from_str(&a.cell).ok()?;
        let ll = h3o::LatLng::from(cell);
        Some(crate::scene::haversine_m(hlat, hlon, ll.lat(), ll.lng()) / 1000.0)
    });
    let cs_req = crate::home_policy::CoSignRequest {
        case_id: a.case_hex.clone(),
        role: crate::home_policy::CoSignRole::Responder,
        noshow_sats: u.value.to_sat(),
        offer_sats: a.template.pots[1].saturating_add(a.template.pots[2]),
        caller_amount_sats: 0,
        distance_km,
        minute_of_day: ((now_secs % 86_400) / 60) as u16,
        now_secs,
        has_log_match,
    };
    let decision = tracker.evaluate(policy, &cs_req);
    crate::say!(
        "{}",
        decision.audit_line(
            &a.case_hex,
            &format!(
                "forfeit-cosign bond={} sats={}",
                crate::pre(bond_op, 12),
                u.value.to_sat()
            )
        )
    );
    if let crate::home_policy::CoSignDecision::Refused(why) = decision {
        return Err(why);
    }

    let (seizure_tree, _) = crate::arb::seizure_tree(
        &r.archivists,
        &case_oracle,
        &crate::case::parties_key(&a, &r),
        &crate::case::party_keys(&a, &r),
    )
    .ok_or_else(|| "cannot build case seizure output".to_string())?;
    let ds = crate::arb::attendee_forfeit_digests_for_case(
        &a,
        &bond,
        &case_oracle,
        crate::arb::loser_fee(&a),
        &seizure_tree.script_pubkey(),
    );
    let secp = bitcoin::secp256k1::Secp256k1::new();
    let sigs = ds
        .iter()
        .map(|d| {
            let sig = secp.sign_schnorr(&bitcoin::secp256k1::Message::from_digest(*d), core_keys);
            hex::encode(sig.as_ref())
        })
        .collect();
    Ok(sigs)
}

/// Spawns a background thread that answers incoming link-local `LightAsk` messages from `rpc`
/// (wrapped in `ProofCache` when `BITAID_PROOF_CACHE_DIR` is set) and returns each signed
/// `LightAnswer` on the originating link, enforcing the per-link ask budget and prioritizing
/// the Core owner's registered device keys (`BITAID_OWN_KEYS` / `BITAID_OWN_KEYS_FILE`).
pub fn spawn(link: LocalLink, rpc: Arc<Rpc>, keys: Keypair) {
    let _ = std::thread::Builder::new()
        .name("bitaid-light-server".into())
        .spawn(move || {
            let cached = crate::config::var("BITAID_PROOF_CACHE_DIR")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .and_then(|dir| match crate::proof_cache::ProofCache::open(&dir) {
                    Ok(pc) => Some(crate::proof_cache::CachedLightBackend::new(
                        rpc.clone(),
                        Arc::new(pc),
                    )),
                    Err(e) => {
                        crate::say!("light-server: proof cache disabled ({e})");
                        None
                    }
                });
            let mut sched = AskScheduler::from_env();
            let mut policy_tracker = crate::home_policy::PolicyTracker::new();
            let mut last_stats = Instant::now();
            loop {
                if last_stats.elapsed() >= Duration::from_secs(60) {
                    last_stats = Instant::now();
                    let st = &sched.stats;
                    if st.received > 0 {
                        let avg = st.answer_ms_total.checked_div(st.answered).unwrap_or(0);
                        crate::say!(
                            "light-server stats: received {}, answered {} (avg {} ms, max {} ms), dropped: over budget {}, queue full {}, stale {}; failed {}; queued now {}",
                            st.received, st.answered, avg, st.answer_ms_max, st.over_budget, st.queue_full, st.stale, st.failed, sched.queued()
                        );
                    }
                }
                if sched.is_empty() {
                    if let Some((link_id, env)) = link.recv_ask(Duration::from_secs(60)) {
                        sched.enqueue_at(link_id, env, Instant::now());
                    }
                }
                while let Some((link_id, env)) = link.try_recv_ask() {
                    sched.enqueue_at(link_id, env, Instant::now());
                }
                let Some((link_id, env)) = sched.pop_next() else {
                    continue;
                };
                if let Msg::PairRequest { sealed } = &env.msg {
                    let tok_path = crate::config::var("BITAID_PAIR_TOKEN_FILE")
                        .ok()
                        .filter(|s| !s.trim().is_empty())
                        .map(std::path::PathBuf::from);
                    let own_path = crate::config::var("BITAID_OWN_KEYS_FILE")
                        .ok()
                        .and_then(|s| s.split(',').next().map(|p| p.trim().to_string()))
                        .filter(|s| !s.is_empty())
                        .map(std::path::PathBuf::from);
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let (ok, detail) = match (tok_path, own_path) {
                        (Some(tp), Some(op)) => {
                            match handle_pair_request(&keys, &env.sender, sealed, &tp, &op, now_secs) {
                                Ok(()) => {
                                    crate::say!(
                                        "light-server: paired phone {} via one-time token",
                                        crate::pre(&env.sender, 8)
                                    );
                                    (true, "paired".to_string())
                                }
                                Err(e) => {
                                    crate::say!(
                                        "light-server: pair request refused from {} ({e})",
                                        &env.sender
                                    );
                                    (false, e)
                                }
                            }
                        }
                        _ => {
                            crate::say!(
                                "light-server: pair request refused from {} (pairing not configured)",
                                crate::pre(&env.sender, 8)
                            );
                            (false, "pairing not configured on core".to_string())
                        }
                    };
                    let reply = wire::sign(&keys, 0, Msg::PairReply { ok, detail });
                    if let Err(e) = link.send_pair_reply(link_id, &reply) {
                        crate::say!("light-server: pair reply send to link {link_id} failed ({e})");
                    }
                    continue;
                }
                if let Msg::ForfeitCosignRequest { id, alert_raw, roster_raw, .. } = &env.msg {
                    let is_own = sched.is_own(&env.sender);
                    let has_log_match = link.has_logged_envelope_except(alert_raw, link_id, &env.sender)
                        && link.has_logged_envelope_except(roster_raw, link_id, &env.sender);
                    let pol = crate::home_policy::load_policy_from_env();
                    let home_ll = home_lat_lon_from_policy_or_env(&pol);
                    let now_secs = std::time::SystemTime::now()
                        .duration_since(std::time::UNIX_EPOCH)
                        .unwrap_or_default()
                        .as_secs();
                    let (ok, detail, sigs) = match handle_forfeit_cosign_request(
                        &keys,
                        &rpc,
                        &env.sender,
                        is_own,
                        has_log_match,
                        &env.msg,
                        &pol,
                        &mut policy_tracker,
                        home_ll,
                        now_secs,
                    ) {
                        Ok(sigs) => (true, "approved".to_string(), sigs),
                        Err(e) => (false, e, vec![]),
                    };
                    let reply = wire::sign(
                        &keys,
                        0,
                        Msg::ForfeitCosignReply {
                            id: id.clone(),
                            ok,
                            detail,
                            sigs,
                        },
                    );
                    if let Err(e) = link.send_to(link_id, &reply) {
                        crate::say!("light-server: forfeit cosign reply send to link {link_id} failed ({e})");
                    }
                    continue;
                }
                let t0 = Instant::now();
                let res = match &cached {
                    Some(cb) => answer_ask(cb, &keys, &env.msg),
                    None => answer_ask(&*rpc, &keys, &env.msg),
                };
                let ms = t0.elapsed().as_millis() as u64;
                match res {
                    Ok((_, signed)) => {
                        sched.stats.answered += 1;
                        sched.stats.answer_ms_total += ms;
                        sched.stats.answer_ms_max = sched.stats.answer_ms_max.max(ms);
                        if let Err(e) = link.send_to(link_id, &signed) {
                            crate::say!("light-server: send to link {link_id} failed ({e})");
                        }
                    }
                    Err(e) => {
                        sched.stats.failed += 1;
                        crate::say!("light-server: cannot answer ask on link {link_id} ({e})");
                    }
                }
            }
        });
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gossip::Gossip;
    use bitaid_core::light::HeaderChain;
    use bitcoin::absolute::LockTime;
    use bitcoin::block::{Header, Version};
    use bitcoin::consensus::{Decodable, Encodable};
    use bitcoin::hashes::Hash;
    use bitcoin::merkle_tree::PartialMerkleTree;
    use bitcoin::secp256k1::Secp256k1;
    use bitcoin::transaction::Version as TxVersion;
    use bitcoin::{
        Amount, BlockHash, CompactTarget, Network, ScriptBuf, Sequence, Transaction, TxIn,
        TxMerkleNode, TxOut, Witness,
    };
    use std::sync::Mutex;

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

    fn make_tx(tag: u32, outputs: Vec<TxOut>) -> Transaction {
        Transaction {
            version: TxVersion::TWO,
            lock_time: LockTime::from_consensus(tag),
            input: vec![TxIn {
                previous_output: OutPoint::null(),
                script_sig: ScriptBuf::from_bytes(vec![0x04, (tag & 0xff) as u8, 0xaa, 0xbb, 0xcc]),
                sequence: Sequence::MAX,
                witness: Witness::new(),
            }],
            output: outputs,
        }
    }

    struct MemBlock {
        height: u32,
        header: Header,
        hash: BlockHash,
        txs: Vec<Transaction>,
    }

    struct MemChain {
        blocks: Mutex<Vec<MemBlock>>,
        unspent: Mutex<HashMap<OutPoint, u32>>,
        case_records: Mutex<HashMap<String, Vec<(String, u32)>>>,
    }

    impl MemChain {
        fn new(genesis: Header, genesis_tx: Transaction) -> Self {
            let hash = genesis.block_hash();
            Self {
                blocks: Mutex::new(vec![MemBlock {
                    height: 0,
                    header: genesis,
                    hash,
                    txs: vec![genesis_tx],
                }]),
                unspent: Mutex::new(HashMap::new()),
                case_records: Mutex::new(HashMap::new()),
            }
        }

        fn push_block(&self, txs: Vec<Transaction>, time: u32) -> (u32, Header, BlockHash) {
            let mut b = self.blocks.lock().unwrap();
            let prev = b.last().unwrap().hash;
            let height = b.last().unwrap().height + 1;
            let (header, hash) = mine_block(prev, &txs, time);
            b.push(MemBlock {
                height,
                header,
                hash,
                txs,
            });
            (height, header, hash)
        }

        fn replace_from(&self, from_height: u32, new_blocks: Vec<(Vec<Transaction>, u32)>) {
            let mut b = self.blocks.lock().unwrap();
            b.retain(|blk| blk.height < from_height);
            for (txs, time) in new_blocks {
                let prev = b.last().unwrap().hash;
                let height = b.last().unwrap().height + 1;
                let (header, hash) = mine_block(prev, &txs, time);
                b.push(MemBlock {
                    height,
                    header,
                    hash,
                    txs,
                });
            }
        }
    }

    impl LightBackend for MemChain {
        fn tip(&self) -> Result<(u32, String), String> {
            let b = self.blocks.lock().unwrap();
            let last = b.last().ok_or("empty chain")?;
            Ok((last.height, last.hash.to_string()))
        }

        fn active_header_height(&self, block_hash: &str) -> Option<u32> {
            let b = self.blocks.lock().unwrap();
            b.iter()
                .find(|blk| blk.hash.to_string() == block_hash)
                .map(|blk| blk.height)
        }

        fn block_hash_at(&self, height: u32) -> Option<String> {
            let b = self.blocks.lock().unwrap();
            b.iter()
                .find(|blk| blk.height == height)
                .map(|blk| blk.hash.to_string())
        }

        fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
            let b = self.blocks.lock().unwrap();
            b.iter()
                .find(|blk| blk.hash.to_string() == block_hash)
                .map(|blk| encode_header(&blk.header))
        }

        fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
            let b = self.blocks.lock().unwrap();
            for blk in b.iter() {
                for tx in &blk.txs {
                    if tx.compute_txid().to_string() == txid {
                        return Some((encode_tx(tx), blk.hash.to_string(), blk.height));
                    }
                }
            }
            None
        }

        fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
            let b = self.blocks.lock().unwrap();
            let blk = b.iter().find(|blk| blk.hash.to_string() == block_hash)?;
            let txids: Vec<_> = blk.txs.iter().map(|t| t.compute_txid()).collect();
            let matches: Vec<bool> = txids.iter().map(|t| t.to_string() == txid).collect();
            if !matches.iter().any(|m| *m) {
                return None;
            }
            let pmt = PartialMerkleTree::from_txids(&txids, &matches);
            Some(bitcoin::consensus::encode::serialize(&pmt))
        }

        fn output_state(&self, op: &OutPoint) -> Result<Option<u32>, String> {
            Ok(self.unspent.lock().unwrap().get(op).copied())
        }

        fn case_record_txs(&self, case_id: &str, from_height: u32) -> Vec<(String, u32, u32)> {
            self.case_records
                .lock()
                .unwrap()
                .get(case_id)
                .cloned()
                .unwrap_or_default()
                .into_iter()
                .filter(|(_, h)| *h >= from_height)
                .map(|(txid, h)| (txid, h, 0))
                .collect()
        }
    }

    #[test]
    fn core_answers_light_ask_over_link_local_and_phone_verifies_including_reorg() {
        let secp = Secp256k1::new();
        let core_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let phone_kp = Keypair::new(&secp, &mut rand::thread_rng());

        // Build a 4-block regtest-PoW chain with a funded output tx and a Bitaid INCIDENT record tx.
        let base_time = 1_700_000_000u32;
        let gen_tx = make_tx(
            0,
            vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
                script_pubkey: ScriptBuf::new(),
            }],
        );
        let (genesis, genesis_hash) =
            mine_block(BlockHash::all_zeros(), &[gen_tx.clone()], base_time);
        let chain = Arc::new(MemChain::new(genesis, gen_tx));

        let bond_spk = ScriptBuf::from_bytes(vec![0x51, 0x20, 0x42, 0x42]);
        let fund_tx = make_tx(
            1,
            vec![TxOut {
                value: Amount::from_sat(250_000),
                script_pubkey: bond_spk.clone(),
            }],
        );
        let fund_txid = fund_tx.compute_txid();
        let fund_op = OutPoint {
            txid: fund_txid,
            vout: 0,
        };
        let other_tx = make_tx(
            2,
            vec![TxOut {
                value: Amount::from_sat(10_000),
                script_pubkey: ScriptBuf::new(),
            }],
        );
        let (h1, _, _) = chain.push_block(vec![fund_tx.clone(), other_tx.clone()], base_time + 60);
        assert_eq!(h1, 1);

        let case_bytes = [0xabu8; 32];
        let case_id = hex::encode(case_bytes);
        let inc_payload = crate::ledger::incident_record(&case_bytes);
        let mut op_ret = vec![0x6a, inc_payload.len() as u8];
        op_ret.extend_from_slice(&inc_payload);
        let inc_tx = make_tx(
            3,
            vec![TxOut {
                value: Amount::from_sat(0),
                script_pubkey: ScriptBuf::from_bytes(op_ret),
            }],
        );
        let inc_txid = inc_tx.compute_txid();
        let (h2, _, _) = chain.push_block(vec![inc_tx.clone()], base_time + 120);
        assert_eq!(h2, 2);

        let filler_tx = make_tx(
            4,
            vec![TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::new(),
            }],
        );
        let (h3, _, h3_hash) = chain.push_block(vec![filler_tx], base_time + 180);
        assert_eq!(h3, 3);

        chain.unspent.lock().unwrap().insert(fund_op, 3);
        chain
            .case_records
            .lock()
            .unwrap()
            .insert(case_id.clone(), vec![(inc_txid.to_string(), h2)]);

        // Start a Core and a Phone on local TCP gossip links.
        let core_gossip = Gossip::start(Some("127.0.0.1:0"), &[], None).unwrap();
        let addr = core_gossip.listen_addr().unwrap().to_string();
        let phone_gossip = Gossip::start(None, std::slice::from_ref(&addr), None).unwrap();
        assert_eq!(core_gossip.wait_links(1, Duration::from_secs(5)), 1);
        assert_eq!(phone_gossip.wait_links(1, Duration::from_secs(5)), 1);

        // Spawn Core responder over link-local channel using MemChain.
        let core_link = core_gossip.local_link();
        let backend_clone = chain.clone();
        std::thread::spawn(move || {
            for _ in 0..2 {
                if let Some((lid, env)) = core_link.recv_ask(Duration::from_secs(5)) {
                    let (_, signed) = answer_ask(&*backend_clone, &core_kp, &env.msg).unwrap();
                    core_link.send_to(lid, &signed).unwrap();
                }
            }
        });

        // Phone starts anchored at genesis.
        let mut phone_headers = HeaderChain::new(Network::Regtest, 0, genesis).unwrap();
        let phone_link = phone_gossip.local_link();

        let ask = Msg::LightAsk {
            id: "11".repeat(16),
            locator: vec![genesis_hash.to_string()],
            txids: vec![],
            outpoints: vec![fund_op.to_string()],
            case_id: Some(case_id.clone()),
            from_height: 1,
            from_index: 0,
            anchor_hash: None,
        };
        let ask_hash = light_ask_hash(&ask);
        let ask_raw = wire::sign(&phone_kp, 0, ask);
        phone_link.send_outbound(&ask_raw).unwrap();

        let (_, ans_env) = phone_link
            .recv_answer(Duration::from_secs(5))
            .expect("phone receives LightAnswer");
        assert_eq!(
            ans_env.sender,
            hex::encode(core_kp.x_only_public_key().0.serialize())
        );

        let Msg::LightAnswer {
            ask_hash: got_ask_hash,
            tip_height,
            tip_hash,
            headers_from,
            headers,
            txs,
            outputs,
            records,
            covers,
            ..
        } = ans_env.msg
        else {
            panic!("expected LightAnswer");
        };
        assert_eq!(got_ask_hash, ask_hash);
        assert_eq!(tip_height, 3);
        assert_eq!(tip_hash, h3_hash.to_string());
        assert_eq!(headers_from, 1);
        assert_eq!(headers.len(), 3);

        // Phone verifies headers against PoW + MTP + linkage.
        let decoded_headers: Vec<Header> = headers
            .iter()
            .map(|b| Header::consensus_decode(&mut b.as_slice()).unwrap())
            .collect();
        phone_headers
            .apply_fork_at(&decoded_headers, Some(base_time + 300))
            .unwrap();
        assert_eq!(phone_headers.tip(), (3, h3_hash));

        // Phone verifies the creating tx proof for `fund_op` and derives value & scriptPubKey.
        assert_eq!(txs.len(), 1);
        let pmt = PartialMerkleTree::consensus_decode(&mut txs[0].merkle_path.as_slice()).unwrap();
        let bh: BlockHash = txs[0].block_hash.parse().unwrap();
        let hdr = phone_headers
            .header_at(phone_headers.height_of(&bh).unwrap())
            .unwrap();
        let (proven_tx, proven_h, confs) = phone_headers.verify_tx(&txs[0].raw, &pmt, hdr).unwrap();
        assert_eq!(proven_tx.compute_txid(), fund_txid);
        assert_eq!(proven_h, 1);
        assert_eq!(confs, 3);
        assert_eq!(proven_tx.output[0].value.to_sat(), 250_000);
        assert_eq!(proven_tx.output[0].script_pubkey, bond_spk);

        // Output status matches, and covers lists Tx, Output, and Record with typed variants.
        assert_eq!(outputs.len(), 1);
        assert!(outputs[0].unspent);
        assert_eq!(outputs[0].height, 1);
        assert_eq!(records.len(), 1);
        let rec_pmt =
            PartialMerkleTree::consensus_decode(&mut records[0].merkle_path.as_slice()).unwrap();
        let rec_bh: BlockHash = records[0].block_hash.parse().unwrap();
        let rec_hdr = phone_headers
            .header_at(phone_headers.height_of(&rec_bh).unwrap())
            .unwrap();
        let (proven_rec_tx, rec_h, _) = phone_headers
            .verify_tx(&records[0].record, &rec_pmt, rec_hdr)
            .unwrap();
        assert_eq!(proven_rec_tx.compute_txid(), inc_txid);
        assert_eq!(rec_h, 2);
        assert_eq!(crate::ledger::record_of(&proven_rec_tx), Some(inc_payload));
        assert!(covers.contains(&LightCover::Tx(fund_txid.to_string())));
        assert!(covers.contains(&LightCover::Output(fund_op.to_string())));
        assert!(covers.contains(&LightCover::Record(inc_txid.to_string())));

        // Now simulate a 2-block reorg on the Core from height 2 (fork to height 4).
        let reorg_tx2 = make_tx(20, vec![]);
        let reorg_tx3 = make_tx(21, vec![]);
        let reorg_tx4 = make_tx(22, vec![]);
        chain.replace_from(
            2,
            vec![
                (vec![reorg_tx2], base_time + 130),
                (vec![reorg_tx3], base_time + 190),
                (vec![reorg_tx4], base_time + 250),
            ],
        );

        // Phone sends a locator [h3, h2, h1, genesis] -> Core finds common ancestor at h1 -> returns h2..=h4.
        let locator: Vec<String> = (0..=3)
            .rev()
            .map(|h| phone_headers.hash_at(h).unwrap().to_string())
            .collect();
        let ask2 = Msg::LightAsk {
            id: "22".repeat(16),
            locator,
            txids: vec![],
            outpoints: vec![],
            case_id: None,
            from_height: 0,
            from_index: 0,
            anchor_hash: None,
        };
        let ask2_raw = wire::sign(&phone_kp, 3, ask2);
        phone_link.send_outbound(&ask2_raw).unwrap();

        let (_, ans2_env) = phone_link
            .recv_answer(Duration::from_secs(5))
            .expect("phone receives reorg LightAnswer");
        let Msg::LightAnswer {
            tip_height: tip2,
            tip_hash: tip2_hash,
            headers_from: from2,
            headers: hdrs2,
            ..
        } = ans2_env.msg
        else {
            panic!("expected LightAnswer");
        };
        assert_eq!(tip2, 4);
        assert_eq!(from2, 2);
        assert_eq!(hdrs2.len(), 3);
        let decoded2: Vec<Header> = hdrs2
            .iter()
            .map(|b| Header::consensus_decode(&mut b.as_slice()).unwrap())
            .collect();
        phone_headers
            .apply_fork_at(&decoded2, Some(base_time + 400))
            .unwrap();
        assert_eq!(phone_headers.tip().0, 4);
        assert_eq!(phone_headers.tip().1.to_string(), tip2_hash);

        // Confirm zero gossip store pollution.
        assert_eq!(core_gossip.store_len(), 0);
        assert_eq!(phone_gossip.store_len(), 0);
    }

    /// Live regtest integration test (run when `BITAID_RPC` points to a running regtest `bitcoind`).
    #[test]
    #[ignore = "requires live regtest bitcoind via BITAID_RPC"]
    fn regtest_core_answers_light_ask_and_verifies() {
        let rpc = Rpc::from_env();
        let secp = Secp256k1::new();
        let core_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let h0 = rpc.height();
        let h0_hash = rpc.block_hash_at(h0).unwrap();
        let h0_raw = rpc.raw_header(&h0_hash).unwrap();
        let h0_hdr = Header::consensus_decode(&mut h0_raw.as_slice()).unwrap();

        // Fund an output with a Bitaid INCIDENT record and confirm it.
        let case_bytes = [0x5au8; 32];
        let case_id = hex::encode(case_bytes);
        let spk = rpc.new_spk().unwrap();
        let op = rpc
            // a tier commitment: the ledger reads it from any transaction (an incident counts only
            // when a Bitaid key signed it, which a wallet-funded test transaction never is)
            .fund_with_record(
                &spk,
                10_000,
                &crate::ledger::tier_record(&case_id, 1, &[0x77u8; 32]),
            )
            .unwrap();
        rpc.confirm(&[op.txid]);

        let ask = Msg::LightAsk {
            id: "99".repeat(16),
            locator: vec![h0_hash],
            txids: vec![],
            outpoints: vec![op.to_string()],
            case_id: Some(case_id),
            from_height: h0,
            from_index: 0,
            anchor_hash: None,
        };
        let (ans, signed) = answer_ask(&rpc, &core_kp, &ask).unwrap();
        assert_eq!(wire::verify(&signed).unwrap().msg, ans);

        let Msg::LightAnswer {
            headers_from,
            headers,
            txs,
            outputs,
            records,
            ..
        } = ans
        else {
            panic!("expected LightAnswer");
        };
        let mut hc = HeaderChain::new(Network::Regtest, h0, h0_hdr).unwrap();
        let decoded: Vec<Header> = headers
            .iter()
            .map(|b| Header::consensus_decode(&mut b.as_slice()).unwrap())
            .collect();
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_secs() as u32;
        assert!(headers_from >= h0);
        hc.apply_fork_at(&decoded, Some(now_ts + 60)).unwrap();

        assert_eq!(txs.len(), 1);
        let pmt = PartialMerkleTree::consensus_decode(&mut txs[0].merkle_path.as_slice()).unwrap();
        let bh: BlockHash = txs[0].block_hash.parse().unwrap();
        let hdr = hc.header_at(hc.height_of(&bh).unwrap()).unwrap();
        let (proven, _, _) = hc.verify_tx(&txs[0].raw, &pmt, hdr).unwrap();
        assert_eq!(proven.compute_txid(), op.txid);
        assert_eq!(proven.output[op.vout as usize].value.to_sat(), 10_000);
        assert!(outputs
            .iter()
            .any(|o| o.outpoint == op.to_string() && o.unspent));
        assert!(records.iter().any(|r| r.txid == op.txid.to_string()));
    }

    #[test]
    fn ask_budget_drops_excess_and_prioritizes_own_devices() {
        let secp = Secp256k1::new();
        let own_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let stranger_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let own_hex = hex::encode(own_kp.x_only_public_key().0.serialize());
        let stranger_hex = hex::encode(stranger_kp.x_only_public_key().0.serialize());

        let mk_env = |kp: &Keypair, id_byte: u8| {
            let ask = Msg::LightAsk {
                id: format!("{id_byte:02x}").repeat(16),
                locator: vec![],
                txids: vec![],
                outpoints: vec![],
                case_id: None,
                from_height: 0,
                from_index: 0,
                anchor_hash: None,
            };
            wire::verify(&wire::sign(kp, 1, ask)).unwrap()
        };

        let mut own_set = HashSet::new();
        own_set.insert(own_hex.to_uppercase()); // verify case-insensitive matching
        let mut sched = AskScheduler::new(own_set);
        let t0 = Instant::now();

        // Stranger link gets a burst of 4, then the 5th at the same instant is dropped.
        for i in 0..4u8 {
            assert!(sched.enqueue_at(10, mk_env(&stranger_kp, i), t0));
        }
        assert!(!sched.enqueue_at(10, mk_env(&stranger_kp, 99), t0));

        // Own device arriving after strangers jumps to the front of the queue.
        assert!(sched.enqueue_at(20, mk_env(&own_kp, 77), t0));
        let (lid, first) = sched.pop_next().unwrap();
        assert_eq!(lid, 20);
        assert_eq!(first.sender, own_hex);

        // Next 4 popped are the strangers' asks.
        for _ in 0..4 {
            let (lid, env) = sched.pop_next().unwrap();
            assert_eq!(lid, 10);
            assert_eq!(env.sender, stranger_hex);
        }
        assert!(sched.pop_next().is_none());

        // After 1 second refill, stranger link is admitted again.
        assert!(sched.enqueue_at(10, mk_env(&stranger_kp, 5), t0 + Duration::from_secs(1)));
        assert!(!sched.enqueue_at(10, mk_env(&stranger_kp, 6), t0 + Duration::from_secs(1)));

        // An ask that waited past its asker's timeout is dropped, not answered late.
        let mut q = AskScheduler::new(HashSet::new());
        assert!(q.enqueue_at(40, mk_env(&stranger_kp, 1), t0));
        assert!(q.enqueue_at(40, mk_env(&stranger_kp, 2), t0 + Duration::from_secs(25)));
        let (_, e) = q
            .pop_next_at(t0 + Duration::from_secs(40))
            .expect("the fresh ask is served");
        assert!(matches!(e.msg, Msg::LightAsk { .. }));
        assert_eq!(q.stats.stale, 1);
        assert!(q.pop_next_at(t0 + Duration::from_secs(40)).is_none());

        // A device whose key file appears after the Core started gets the owner's budget once
        // the file is re-read (at most once a second).
        let dir =
            std::env::temp_dir().join(format!("own-{}", hex::encode(rand::random::<[u8; 6]>())));
        std::fs::create_dir_all(&dir).unwrap();
        let f = dir.join("late.pub");
        let mut late = AskScheduler::new(HashSet::new());
        late.own_files = vec![f.to_string_lossy().to_string()];
        assert!(late.enqueue_at(30, mk_env(&stranger_kp, 1), t0));
        assert!(!late.is_own(&stranger_hex));
        std::fs::write(&f, &stranger_hex).unwrap();
        assert!(late.enqueue_at(30, mk_env(&stranger_kp, 2), t0 + Duration::from_millis(500)));
        assert!(!late.is_own(&stranger_hex), "re-read at most once a second");
        assert!(late.enqueue_at(30, mk_env(&stranger_kp, 3), t0 + Duration::from_secs(2)));
        assert!(late.is_own(&stranger_hex));
        let _ = std::fs::remove_dir_all(&dir);
    }

    #[test]
    fn anchor_hash_bootstrap_returns_ten_ancestors_anchor_and_post_anchor_headers() {
        let secp = Secp256k1::new();
        let core_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let phone_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let core_pk = hex::encode(core_kp.x_only_public_key().0.serialize());

        let base_time = 1_700_000_000u32;
        let gen_tx = make_tx(
            0,
            vec![TxOut {
                value: Amount::from_sat(5_000_000_000),
                script_pubkey: ScriptBuf::new(),
            }],
        );
        let (genesis, _) = mine_block(BlockHash::all_zeros(), &[gen_tx.clone()], base_time);
        let chain = Arc::new(MemChain::new(genesis, gen_tx));

        let mut anchor_hash = String::new();
        let mut tip_hash = BlockHash::all_zeros();
        for h in 1..=14u32 {
            let tx = make_tx(h, vec![]);
            let (bh, _, hash) = chain.push_block(vec![tx], base_time + h * 60);
            assert_eq!(bh, h);
            if h == 12 {
                anchor_hash = hash.to_string();
            }
            if h == 14 {
                tip_hash = hash;
            }
        }

        let core_g = Gossip::start(Some("127.0.0.1:0"), &[], None).unwrap();
        let addr = core_g.listen_addr().unwrap().to_string();
        let phone_g = Gossip::start(None, std::slice::from_ref(&addr), None).unwrap();
        assert_eq!(core_g.wait_links(1, Duration::from_secs(5)), 1);
        assert_eq!(phone_g.wait_links(1, Duration::from_secs(5)), 1);

        let core_link = core_g.local_link();
        let backend_clone = chain.clone();
        std::thread::spawn(move || {
            if let Some((lid, env)) = core_link.recv_ask(Duration::from_secs(5)) {
                let (_, signed) = answer_ask(&*backend_clone, &core_kp, &env.msg).unwrap();
                core_link.send_to(lid, &signed).unwrap();
            }
        });

        let (anchor_hdr, ancestors, post_anchor) =
            crate::light_client::CoreLight::fetch_anchor_bundle(
                &phone_g.local_link(),
                None,
                &core_pk,
                &phone_kp,
                12,
                &anchor_hash,
                Duration::from_secs(5),
            )
            .expect("single LightAsk anchor bootstrap must succeed");

        assert_eq!(anchor_hdr.block_hash().to_string(), anchor_hash);
        assert_eq!(
            ancestors.len(),
            10,
            "must receive 10 hash-linked ancestors (heights 2..=11)"
        );
        assert_eq!(
            post_anchor.len(),
            2,
            "must receive post-anchor headers (heights 13..=14)"
        );

        let cl = crate::light_client::CoreLight::new_with_ancestors(
            Network::Regtest,
            12,
            anchor_hdr,
            &ancestors,
            core_pk,
            phone_g.local_link(),
            phone_kp,
        )
        .expect("HeaderChain::new_with_ancestors must accept fetched bundle");
        cl.apply_headers_at(&post_anchor, base_time + 20 * 60)
            .expect("post-anchor headers must verify cleanly");
        assert_eq!(cl.verified_tip(), (14, tip_hash));
    }

    #[test]
    fn pair_request_burns_token_once_and_rejects_reuse_wrong_or_expired() {
        let secp = Secp256k1::new();
        let core_kp = Keypair::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[0x33u8; 32]).unwrap(),
        );
        let phone_kp = Keypair::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[0x44u8; 32]).unwrap(),
        );
        let core_xo = core_kp.x_only_public_key().0;
        let phone_hex = hex::encode(phone_kp.x_only_public_key().0.serialize());

        let dir = std::env::temp_dir().join(format!("bitaid_pair_test_{}", rand::random::<u64>()));
        std::fs::create_dir_all(&dir).unwrap();
        let tok_file = dir.join("pending_pair.tok");
        let own_file = dir.join("own.keys");
        let tok_valid = "0123456789abcdef0123456789abcdef";
        let tok_expired = "fedcba9876543210fedcba9876543210";
        let now = 1_800_000_000u64;
        std::fs::write(
            &tok_file,
            format!(
                "{tok_valid} {}\n{tok_expired} {}\n",
                now - 60,
                now - PAIR_TOKEN_TTL_SECS - 10
            ),
        )
        .unwrap();

        // Wrong token refused
        let bad_sealed = hex::encode(wire::seal(
            &phone_kp,
            &core_xo,
            b"bitaid/pair",
            b"aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
        ));
        assert!(
            handle_pair_request(&core_kp, &phone_hex, &bad_sealed, &tok_file, &own_file, now)
                .is_err()
        );

        // Expired token refused
        let exp_sealed = hex::encode(wire::seal(
            &phone_kp,
            &core_xo,
            b"bitaid/pair",
            tok_expired.as_bytes(),
        ));
        assert!(
            handle_pair_request(&core_kp, &phone_hex, &exp_sealed, &tok_file, &own_file, now)
                .is_err()
        );

        // Valid token succeeds once and appends phone key to own.keys
        let ok_sealed = hex::encode(wire::seal(
            &phone_kp,
            &core_xo,
            b"bitaid/pair",
            tok_valid.as_bytes(),
        ));
        handle_pair_request(&core_kp, &phone_hex, &ok_sealed, &tok_file, &own_file, now)
            .expect("valid one-time token must pair");
        let own_txt = std::fs::read_to_string(&own_file).unwrap();
        assert!(own_txt.lines().any(|l| l.trim() == phone_hex));

        // A retry from the same phone (lost reply) is answered "paired" again, without a token
        handle_pair_request(&core_kp, &phone_hex, &ok_sealed, &tok_file, &own_file, now)
            .expect("retry from an already-paired phone must succeed");
        assert_eq!(
            std::fs::read_to_string(&own_file)
                .unwrap()
                .lines()
                .filter(|l| l.trim() == phone_hex)
                .count(),
            1
        );

        // The burnt token cannot pair a second, different phone
        let other_kp = Keypair::from_secret_key(
            &secp,
            &bitcoin::secp256k1::SecretKey::from_slice(&[0x55u8; 32]).unwrap(),
        );
        let other_hex = hex::encode(other_kp.x_only_public_key().0.serialize());
        let other_sealed = hex::encode(wire::seal(
            &other_kp,
            &core_xo,
            b"bitaid/pair",
            tok_valid.as_bytes(),
        ));
        assert!(handle_pair_request(
            &core_kp,
            &other_hex,
            &other_sealed,
            &tok_file,
            &own_file,
            now
        )
        .is_err());
        assert!(!std::fs::read_to_string(&own_file)
            .unwrap()
            .contains(&other_hex));

        let _ = std::fs::remove_dir_all(&dir);
    }
}
