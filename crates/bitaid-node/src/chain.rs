//! Bitcoin Core over JSON-RPC (HTTP), so a phone can use a node on another machine.
//! `BITAID_RPC=http://user:pass@host:port` and optionally a wallet name for funding and fees.
use bitaid_core::txbuild;
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::{Address, Amount, Network, OutPoint, ScriptBuf, Transaction, TxIn, TxOut, Txid};
use serde_json::{json, Value};
use std::collections::HashSet;
use std::str::FromStr;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Mutex;

static ON_REGTEST: AtomicBool = AtomicBool::new(false);

/// Whether the node this process talks to said its chain is regtest. False until it has been asked.
pub fn on_regtest() -> bool {
    ON_REGTEST.load(Ordering::Relaxed)
}

pub struct Rpc {
    base: String,
    auth: String,
    pub wallet: String,
    used: Mutex<HashSet<String>>,
    /// confirmed transactions and block hashes, which never change: a replay of a case asks for the
    /// same ones many times, and over Tor each call costs a second or more
    memo: Mutex<std::collections::HashMap<String, Value>>,
    /// the review reservations already worked out from this chain
    pub reservations: Mutex<crate::arb::noshow::Cache>,
    /// transactions of the blocks since the run began, for a node without a transaction index (a
    /// pruned node cannot keep one): next height to read, and txid → (outputs, height, block hash)
    index: Mutex<(u32, std::collections::HashMap<String, (Value, u32, String)>)>,
    /// what those blocks spent, each output with the transaction that did. Locked only under `index`
    spent: Mutex<std::collections::HashMap<OutPoint, Txid>>,
    /// the first block this node reads itself
    start: std::sync::atomic::AtomicU32,
    tip: Mutex<(u32, Option<std::time::Instant>)>,
    /// Bitaid's records as the blocks read so far give them (see `ledger`)
    ledger: Mutex<crate::ledger::Ledger>,
    synced: Mutex<Option<std::time::Instant>>,
    /// held for the whole of one refresh (`sync_now`), so two never interleave
    syncing: Mutex<()>,
    /// transactions this node has broadcast and not yet seen confirmed: `mine` waits for them
    sent: Mutex<Vec<Txid>>,
    /// total JSON-RPC calls issued (for light-client measurement in Step 6)
    calls: AtomicU64,
}

/// Whether the chain node says that a transaction is neither in its mempool nor in any block. One that keeps
/// no transaction index speaks only of its mempool.
fn absent(e: &str) -> bool {
    e.contains("No such mempool or blockchain transaction")
}

impl Rpc {
    /// `url` is `http://user:pass@host:port`.
    pub fn new(url: &str, wallet: &str) -> Rpc {
        let (scheme, rest) = url.split_once("://").unwrap_or(("http", url));
        let (cred, host) = rest.rsplit_once('@').unwrap_or(("", rest));
        let auth = format!(
            "Basic {}",
            base64::Engine::encode(&base64::engine::general_purpose::STANDARD, cred)
        );
        Rpc {
            base: format!("{scheme}://{}", host.trim_end_matches('/')),
            auth,
            wallet: wallet.into(),
            used: Mutex::new(HashSet::new()),
            memo: Mutex::new(std::collections::HashMap::new()),
            reservations: Mutex::new(Default::default()),
            index: Mutex::new((0, std::collections::HashMap::new())),
            spent: Mutex::new(std::collections::HashMap::new()),
            start: std::sync::atomic::AtomicU32::new(u32::MAX),
            tip: Mutex::new((0, None)),
            ledger: Mutex::new(Default::default()),
            synced: Mutex::new(None),
            syncing: Mutex::new(()),
            sent: Mutex::new(vec![]),
            calls: AtomicU64::new(0),
        }
    }

    /// Total JSON-RPC requests issued (including retries of failed calls).
    pub fn call_count(&self) -> u64 {
        self.calls.load(Ordering::Relaxed)
    }

    pub fn from_env() -> Rpc {
        Rpc::new(
            &crate::config::var("BITAID_RPC").expect("set BITAID_RPC=http://user:pass@host:port"),
            &crate::config::var("BITAID_WALLET").unwrap_or("w".into()),
        )
    }

    fn post(&self, wallet: bool, method: &str, params: Value) -> Result<Value, String> {
        self.calls.fetch_add(1, Ordering::Relaxed);
        let url = if wallet {
            format!("{}/wallet/{}", self.base, self.wallet)
        } else {
            self.base.clone()
        };
        // BITAID_RPC_DELAY_MS (tests): add latency to every call, as a chain reached over Tor has
        if let Some(ms) = crate::config::var("BITAID_RPC_DELAY_MS")
            .ok()
            .and_then(|v| v.parse().ok())
        {
            std::thread::sleep(std::time::Duration::from_millis(ms));
        }
        if crate::config::var("BITAID_RPC_TRACE").is_ok() {
            let p = params.to_string();
            eprintln!("rpc {method} {}", &p[..p.len().min(90)]);
        }
        let body = json!({"jsonrpc": "1.0", "id": "bitaid", "method": method, "params": params});
        // A request that never reached the node (over Tor: no circuit, or the onion service slow to
        // answer) is asked again: it changed nothing, so asking again is safe for every method. Up
        // to about 4 minutes, Tor's worst case for a fresh circuit (public signet run, 2026-11-23:
        // one 30 s timeout on listunspent left the incident unbroadcast and the case without a pot).
        // A short, flat pause between tries (not a doubling one): each try already waits up to 30 s
        // for Tor, and the circuit is usually ready a moment after a failure, so a doubling pause only
        // added minutes of idle waiting (a tablet's first duty, 2026-12-01: 305 s for one call).
        let wait = 5;
        let t0 = std::time::Instant::now();
        let r = loop {
            let r = crate::http_for(&url)
                .post(&url)
                .set("Authorization", &self.auth)
                .send_string(&body.to_string());
            match &r {
                Err(ureq::Error::Transport(t))
                    if t0.elapsed() < std::time::Duration::from_secs(240) && never_sent(t) =>
                {
                    crate::say!("chain node not reached for {method} ({t}); asking again in {wait} s");
                    std::thread::sleep(std::time::Duration::from_secs(wait));
                }
                _ => break r,
            }
        };
        // a slow call is named: on a phone the node handles no message while it waits for one
        // (the first app run: a location read 228 s after it arrived)
        if t0.elapsed() >= std::time::Duration::from_secs(5) {
            crate::say!("chain call {method} took {:.1} s", t0.elapsed().as_secs_f64());
        }
        // a long-lived wallet's listings outgrow the client's default cap of 10 MB: read up to 256 MB
        let body = |resp: ureq::Response| -> Result<String, String> {
            use std::io::Read;
            let mut s = String::new();
            resp.into_reader()
                .take(256 << 20)
                .read_to_string(&mut s)
                .map_err(|e| e.to_string())?;
            Ok(s)
        };
        let text = match r {
            Ok(resp) => body(resp)?,
            Err(ureq::Error::Status(_, resp)) => body(resp)?,
            Err(e) => return Err(format!("{method}: {e}")),
        };
        let v: Value = serde_json::from_str(&text).map_err(|e| format!("{method}: {e}: {text}"))?;
        if !v["error"].is_null() {
            return Err(v["error"]["message"]
                .as_str()
                .unwrap_or("rpc error")
                .to_string());
        }
        Ok(v["result"].clone())
    }

    pub fn call(&self, method: &str, params: Value) -> Result<Value, String> {
        self.post(false, method, params)
    }
    pub fn wcall(&self, method: &str, params: Value) -> Result<Value, String> {
        self.post(true, method, params)
    }

    /// A transaction (verbose), memoised once it is buried REORG_DEPTH deep: a shallower one may
    /// still leave the chain in a reorganisation, and a memo would keep it there for ever.
    fn tx_json(&self, txid: &str) -> Option<Value> {
        let k = format!("tx:{txid}");
        if let Some(v) = self.memo.lock().unwrap().get(&k) {
            return Some(v.clone());
        }
        let v = self.raw_tx(txid)?;
        if v["confirmations"].as_u64().unwrap_or(0) >= REORG_DEPTH as u64 {
            self.memo.lock().unwrap().insert(k, v.clone());
        }
        Some(v)
    }

    /// An output as its transaction created it, spent or not (for replaying cases already settled).
    pub fn output(&self, op: &OutPoint) -> Option<(u64, ScriptBuf)> {
        let Some(v) = self.tx_json(&op.txid.to_string()) else { return self.old_output(op).map(|x| (x.0, x.1)) };
        let o = v["vout"].as_array()?.get(op.vout as usize)?.clone();
        let value = (o["value"].as_f64()? * 1e8).round() as u64;
        let spk = ScriptBuf::from_hex(o["scriptPubKey"]["hex"].as_str()?).ok()?;
        Some((value, spk))
    }

    /// The height of the block that created the output at `op`.
    pub fn output_height(&self, op: &OutPoint) -> Option<u32> {
        self.tx_height(&op.txid.to_string()).or_else(|| self.old_output(op).map(|x| x.2))
    }

    /// An output from before the first block this node reads, when its Bitcoin Core keeps no transaction
    /// index: known as long as it is unspent, or spent in a block that was read here.
    fn old_output(&self, op: &OutPoint) -> Option<(u64, ScriptBuf, u32)> {
        self.funded(op, &self.call("gettxout", json!([op.txid.to_string(), op.vout, false])).ok()?)
    }

    /// The height of the block that confirmed `txid` (memoised), if confirmed.
    pub fn tx_height(&self, txid: &str) -> Option<u32> {
        let v = self.tx_json(txid)?;
        let bh = v["blockhash"].as_str()?.to_string();
        let k = format!("bhh:{bh}");
        if let Some(h) = self.memo.lock().unwrap().get(&k) {
            return h.as_u64().map(|x| x as u32);
        }
        let h = self.call("getblockheader", json!([bh])).ok()?["height"].as_u64()? as u32;
        self.memo.lock().unwrap().insert(k, json!(h));
        Some(h)
    }

    pub fn height(&self) -> u32 {
        self.try_height().unwrap_or(0)
    }

    /// The chain's height, or None if the backend could not be asked: never read as block 0 by whoever
    /// draws a conclusion from it.
    pub fn try_height(&self) -> Option<u32> {
        self.call("getblockcount", json!([])).ok()?.as_u64().map(|h| h as u32)
    }

    /// The active-chain block hash at `height`.
    pub fn block_hash_at(&self, height: u32) -> Option<String> {
        self.call("getblockhash", json!([height]))
            .ok()?
            .as_str()
            .map(String::from)
    }

    /// Raw 80-byte consensus-encoded block header for `block_hash`.
    pub fn raw_header(&self, block_hash: &str) -> Option<Vec<u8>> {
        let h = self.call("getblockheader", json!([block_hash, false])).ok()?;
        let bytes = hex::decode(h.as_str()?).ok()?;
        (bytes.len() == 80).then_some(bytes)
    }

    /// Raw 80-byte consensus-encoded active-chain block header at `height`.
    pub fn raw_header_at(&self, height: u32) -> Option<[u8; 80]> {
        let bh = self.block_hash_at(height)?;
        self.raw_header(&bh)?.try_into().ok()
    }

    /// Height of `block_hash` if it is on the active chain (`confirmations >= 1`).
    pub fn active_header_height(&self, block_hash: &str) -> Option<u32> {
        let v = self.call("getblockheader", json!([block_hash, true])).ok()?;
        let conf = v["confirmations"].as_i64().unwrap_or(-1);
        if conf < 1 {
            return None;
        }
        v["height"].as_u64().map(|h| h as u32)
    }

    /// Block header timestamp (Unix seconds) at `height` on the active chain. Memoised by the block's hash:
    /// a replay asks for the block of every clip of its case, each time it runs.
    pub fn block_time_at(&self, height: u32) -> Option<u64> {
        let bh = self.block_hash(height)?;
        let k = format!("time:{bh}");
        if let Some(t) = self.memo.lock().unwrap().get(&k) {
            return t.as_u64();
        }
        let t = self.call("getblockheader", json!([bh, true])).ok()?["time"].as_u64()?;
        self.memo.lock().unwrap().insert(k, json!(t));
        Some(t)
    }

    /// Raw consensus-encoded transaction bytes, its confirming block hash, and its height.
    /// Works even on nodes without `txindex=1` by falling back to `Rpc`'s scanned block index
    /// and passing `blockhash` to `getrawtransaction`.
    pub fn raw_tx_and_block(&self, txid: &str) -> Option<(Vec<u8>, String, u32)> {
        let v = self.raw_tx(txid)?;
        let bh = v["blockhash"].as_str()?.to_string();
        let height = self.tx_height(txid)?;
        let raw_hex = match v["hex"].as_str() {
            Some(h) => h.to_string(),
            None => self
                .call("getrawtransaction", json!([txid, false, bh]))
                .ok()?
                .as_str()?
                .to_string(),
        };
        let raw = hex::decode(&raw_hex).ok()?;
        Some((raw, bh, height))
    }

    /// Consensus-encoded `PartialMerkleTree` proving `txid` is in `block_hash`.
    /// Uses `gettxoutproof([txid], block_hash)` and strips the 80-byte header prefix by decoding
    /// `bitcoin::MerkleBlock` and re-encoding `mb.txn`.
    pub fn merkle_proof(&self, txid: &str, block_hash: &str) -> Option<Vec<u8>> {
        let proof_hex = self
            .call("gettxoutproof", json!([[txid], block_hash]))
            .ok()?
            .as_str()?
            .to_string();
        let mb: bitcoin::MerkleBlock = deserialize_hex(&proof_hex).ok()?;
        Some(bitcoin::consensus::encode::serialize(&mb.txn))
    }

    /// The chain's network. Asked of the node until it answers (over Tor the first calls can fail
    /// while circuits are built): guessing regtest on an error made addresses for the wrong chain.
    pub fn network(&self) -> Network {
        let mut c = self.chain();
        let mut wait = 2;
        while c.is_empty() {
            if wait > 300 {
                crate::stop(3, "CHAIN_UNREACHABLE: the chain node behind BITAID_RPC does not answer getblockchaininfo".into());
            }
            crate::say!("chain node not answering yet; asking again in {wait} s");
            std::thread::sleep(std::time::Duration::from_secs(wait));
            wait *= 2;
            c = self.chain();
        }
        match c.as_str() {
            "main" => Network::Bitcoin,
            "test" => Network::Testnet,
            "testnet4" => Network::Testnet4,
            "signet" => Network::Signet,
            _ => Network::Regtest,
        }
    }

    /// Regtest only: mines `k` blocks to the wallet.
    /// The chain this node is on ("regtest", "signet", "test", "main"), read once.
    pub fn chain(&self) -> String {
        if let Some(c) = self.memo.lock().unwrap().get("chain") {
            return c.as_str().unwrap_or("").to_string();
        }
        let c = self
            .call("getblockchaininfo", json!([]))
            .ok()
            .and_then(|v| v["chain"].as_str().map(String::from))
            .unwrap_or_default();
        if !c.is_empty() {
            self.memo.lock().unwrap().insert("chain".into(), json!(c));
            ON_REGTEST.store(c == "regtest", Ordering::Relaxed);
        }
        c
    }

    pub fn is_regtest(&self) -> bool {
        self.chain() == "regtest"
    }

    /// Until every one of `txids` is in a block: one mined on demand on regtest, waited for elsewhere.
    /// A child spending a zero-fee TRUC parent must wait for it: the parent's anchor already has its
    /// one allowed unconfirmed child.
    pub fn confirm(&self, txids: &[bitcoin::Txid]) {
        if self.is_regtest() {
            self.mine(1).ok();
        }
        let t0 = std::time::Instant::now();
        while txids.iter().any(|t| self.confirmations(t) == 0)
            && t0.elapsed() < std::time::Duration::from_secs(crate::slow(900))
        {
            std::thread::sleep(std::time::Duration::from_millis(2000));
        }
    }

    /// `k` more blocks: mined on demand on regtest; on any other chain, waited for — nobody mines on
    /// demand there, and a draw "from a block mined after the offers closed" is simply the next one.
    pub fn mine(&self, k: u32) -> Result<(), String> {
        if self.is_regtest() {
            let a = self.wcall("getnewaddress", json!([]))?;
            self.call("generatetoaddress", json!([k, a]))?;
            return Ok(());
        }
        let start = self.height();
        let t0 = std::time::Instant::now();
        while self.height() < start + k {
            if t0.elapsed() > std::time::Duration::from_secs(crate::slow(1800)) {
                return Err(format!("no new block in {} s (at {start})", crate::slow(1800)));
            }
            std::thread::sleep(std::time::Duration::from_millis(1000));
        }
        // where blocks are not made on demand, the next block may come from a template made before
        // what this node just broadcast: wait until its own broadcasts are confirmed as well (the
        // callers of `mine(1)` mean "until what I sent is in a block")
        let pending: Vec<Txid> = std::mem::take(&mut *self.sent.lock().unwrap());
        let t1 = std::time::Instant::now();
        // (one that has left the mempool unconfirmed — replaced, or conflicting with another
        // party's broadcast of the same spend — is not waited for)
        while pending
            .iter()
            .any(|t| self.confirmations(t) == 0 && self.knows(t))
            && t1.elapsed() < std::time::Duration::from_secs(crate::slow(1200))
        {
            std::thread::sleep(std::time::Duration::from_millis(2000));
        }
        Ok(())
    }

    fn note_sent(&self, txid: Option<&str>) {
        if let Some(t) = txid.and_then(|t| Txid::from_str(t).ok()) {
            self.sent.lock().unwrap().push(t);
        }
    }

    pub fn new_spk(&self) -> Result<ScriptBuf, String> {
        let a = self.wcall("getnewaddress", json!(["", "bech32m"]))?;
        Ok(Address::from_str(a.as_str().unwrap_or(""))
            .map_err(|e| e.to_string())?
            .assume_checked()
            .script_pubkey())
    }

    /// Sends `sats` to `spk` from the wallet; returns the outpoint (unconfirmed until mined).
    pub fn fund(&self, spk: &ScriptBuf, sats: u64) -> Result<OutPoint, String> {
        let addr = Address::from_script(spk, self.network()).map_err(|e| e.to_string())?;
        // a wallet whose coins are briefly unavailable (still unconfirmed, or taken by another node of
        // the same wallet at that moment) is asked again for up to 5 minutes; the error then says what
        // the wallet held, to tell a short wallet from a busy one
        let end = std::time::Instant::now() + std::time::Duration::from_secs(crate::slow(300));
        let txid = loop {
            let amount = format!("{:.8}", sats as f64 / 1e8);
            // at the node's estimate (the wallet's own choice ran several times higher on signet)
            let params = match self.wallet_fee_rate() {
                Some(r) => json!([addr.to_string(), amount, "", "", false, true, null, "unset", null, r]),
                None => json!([addr.to_string(), amount]),
            };
            match self.wcall("sendtoaddress", params) {
                Ok(t) => {
                    self.note_sent(t.as_str());
                    break t;
                }
                Err(e)
                    if (e.contains("exceeds your balance") || e.contains("Insufficient funds"))
                        && std::time::Instant::now() < end =>
                {
                    std::thread::sleep(std::time::Duration::from_secs(20));
                }
                Err(e) => {
                    let b = self.wcall("getbalances", json!([])).unwrap_or_default();
                    let n = self
                        .wcall("listunspent", json!([0]))
                        .ok()
                        .and_then(|v| v.as_array().map(|a| a.len()))
                        .unwrap_or(0);
                    return Err(format!(
                        "{e} (asked {sats} sats; wallet {}: trusted {}, pending {}, {n} coins)",
                        self.wallet, b["mine"]["trusted"], b["mine"]["untrusted_pending"]
                    ));
                }
            }
        };
        let txid = txid.as_str().unwrap_or("").to_string();
        let raw = self.wcall("gettransaction", json!([txid]))?;
        let tx: Transaction =
            deserialize_hex(raw["hex"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
        let vout = tx
            .output
            .iter()
            .position(|o| &o.script_pubkey == spk)
            .ok_or("output not found")? as u32;
        Ok(OutPoint {
            txid: Txid::from_str(&txid).map_err(|e| e.to_string())?,
            vout,
        })
    }

    /// The unspent output at `op`, if it exists (mempool included).
    pub fn utxo(&self, op: &OutPoint) -> Option<TxOut> {
        let v = self
            .call("gettxout", json!([op.txid.to_string(), op.vout, true]))
            .ok()?;
        if v.is_null() {
            return None;
        }
        let value = Amount::from_btc(v["value"].as_f64()?).ok()?;
        let spk = ScriptBuf::from_hex(v["scriptPubKey"]["hex"].as_str()?).ok()?;
        Some(TxOut {
            value,
            script_pubkey: spk,
        })
    }

    /// The output at `op` as the chain and mempool see it: Err if the backend could not be asked,
    /// Ok(None) if it is spent (a spend waiting in the mempool counts) or never existed, else the
    /// output and its confirmations (0 while unconfirmed).
    pub fn utxo_state(&self, op: &OutPoint) -> Result<Option<(TxOut, u32)>, String> {
        let v = self
            .call("gettxout", json!([op.txid.to_string(), op.vout, true]))
            .map_err(|e| e.to_string())?;
        if v.is_null() {
            return Ok(None);
        }
        let value = Amount::from_btc(v["value"].as_f64().ok_or("no value")?).map_err(|e| e.to_string())?;
        let spk = ScriptBuf::from_hex(v["scriptPubKey"]["hex"].as_str().ok_or("no script")?)
            .map_err(|e| e.to_string())?;
        let c = v["confirmations"].as_u64().unwrap_or(0) as u32;
        Ok(Some((TxOut { value, script_pubkey: spk }, c)))
    }

    /// The output at `op` if it is unspent and in a block: (output, confirmations).
    pub fn confirmed_utxo(&self, op: &OutPoint) -> Option<(TxOut, u32)> {
        let v = self
            .call("gettxout", json!([op.txid.to_string(), op.vout, false]))
            .ok()?;
        if v.is_null() {
            return None;
        }
        let value = Amount::from_btc(v["value"].as_f64()?).ok()?;
        let spk = ScriptBuf::from_hex(v["scriptPubKey"]["hex"].as_str()?).ok()?;
        let c = v["confirmations"].as_u64().unwrap_or(0) as u32;
        Some((TxOut { value, script_pubkey: spk }, c))
    }

    /// Whether `txid` is in a block: Err if the backend could not be asked or cannot know, never read as
    /// "no". Only a node that keeps a transaction index can say that a transaction is in no block at all.
    pub fn tx_confirmed(&self, txid: &Txid) -> Result<bool, String> {
        self.tx_confirmed_since(txid, None)
    }

    /// The same for a transaction that cannot be in a block before `since`: then a node that keeps no
    /// transaction index can say "no" too, if it has read every block from there on.
    pub fn tx_confirmed_since(&self, txid: &Txid, since: Option<u32>) -> Result<bool, String> {
        let e = match self.call("getrawtransaction", json!([txid.to_string(), true])) {
            Ok(v) => return Ok(v["confirmations"].as_u64().unwrap_or(0) > 0),
            Err(e) => e,
        };
        if absent(&e) {
            return Ok(false);
        }
        if !e.contains("No such") {
            return Err(e);
        }
        if self.indexed(&txid.to_string()).is_some() {
            return Ok(true);
        }
        let tip = self.try_height().ok_or("the chain cannot be asked")?;
        let read = since.is_some_and(|s| s >= self.start.load(Ordering::Relaxed)) && self.ledger.lock().unwrap().tip().is_some_and(|t| t >= tip);
        if read { Ok(false) } else { Err(format!("{txid}: this chain node keeps no transaction index and cannot tell (set txindex=1)")) }
    }

    /// Whether a block spent the output at `op`. Err if the backend could not be asked; an output no
    /// block has created is not spent.
    pub fn confirmed_spent(&self, op: &OutPoint) -> Result<bool, String> {
        let v = self.call("gettxout", json!([op.txid.to_string(), op.vout, false]))?;
        if !v.is_null() {
            return Ok(false);
        }
        if self.spender(op).is_some() {
            return Ok(true);
        }
        // (asking for its transaction reads the blocks that came since, and one of them may be the spender's)
        self.tx_confirmed(&op.txid).or_else(|e| self.spender(op).map(|_| true).ok_or(e))
    }

    /// The transaction that spent `op`, if a block read here has it.
    fn spender(&self, op: &OutPoint) -> Option<Txid> {
        let _ix = self.index.lock().unwrap();
        self.spent.lock().unwrap().get(op).copied()
    }

    /// Whether a block spent `op` by another transaction than `tx`, which cannot be in one before `since`.
    pub fn spent_otherwise(&self, op: &OutPoint, tx: &Txid, since: Option<u32>) -> Result<bool, String> {
        if !self.confirmed_spent(op)? {
            return Ok(false);
        }
        match self.spender(op) {
            Some(by) => Ok(by != *tx),
            None => Ok(!self.tx_confirmed_since(tx, since)?),
        }
    }

    /// Watch-only UTXO scan for an externally funded Taproot bond address (zero wallet keys needed).
    /// Returns the first unspent output paying at least `min_sats`.
    pub fn find_utxo_by_address(&self, addr: &str, min_sats: u64) -> Result<Option<(OutPoint, u64)>, String> {
        let v = self
            .call("scantxoutset", json!(["start", [format!("addr({addr})")]]))
            .map_err(|e| e.to_string())?;
        let Some(arr) = v["unspents"].as_array() else {
            return Ok(None);
        };
        for u in arr {
            let sats = u["amount"]
                .as_f64()
                .map(|b| (b * 100_000_000.0).round() as u64)
                .unwrap_or(0);
            if sats < min_sats {
                continue;
            }
            if let (Some(txs), Some(vout)) = (u["txid"].as_str(), u["vout"].as_u64()) {
                if let Ok(txid) = Txid::from_str(txs) {
                    return Ok(Some((OutPoint { txid, vout: vout as u32 }, sats)));
                }
            }
        }
        Ok(None)
    }

    pub fn confirmations(&self, txid: &Txid) -> u32 {
        self.raw_tx(&txid.to_string())
            .and_then(|v| v["confirmations"].as_u64())
            .unwrap_or(0) as u32
    }

    /// Whether `txid` is in the mempool or a block.
    pub fn knows(&self, txid: &Txid) -> bool {
        self.raw_tx(&txid.to_string()).is_some()
    }

    /// A transaction (verbose) from the node, or, when the node keeps no transaction index and the
    /// transaction has left the mempool, from the blocks this node has read since the run began.
    fn raw_tx(&self, txid: &str) -> Option<Value> {
        // already read from a block: answered locally (over Tor each call costs a second or more)
        if let Some(v) = self.from_index(txid) {
            return Some(v);
        }
        match self.call("getrawtransaction", json!([txid, true])) {
            Ok(v) => Some(v),
            Err(e) if e.contains("txindex") || e.contains("No such mempool") => self.indexed(txid),
            Err(e) => {
                if crate::config::var("BITAID_DEBUG").is_ok() {
                    crate::say!("raw_tx {txid}: {e}");
                }
                None
            }
        }
    }

    /// `txid` from the blocks already read, with its confirmations against a tip at most 5 s old.
    fn from_index(&self, txid: &str) -> Option<Value> {
        let (vout, h, bh) = self.index.lock().unwrap().1.get(txid)?.clone();
        let tip = self.tip();
        Some(json!({"txid": txid, "vout": vout, "blockhash": bh, "confirmations": tip.saturating_sub(h) + 1}))
    }

    /// The chain's height, asked at most every 5 s (lookups of unknown transactions are frequent).
    fn tip(&self) -> u32 {
        let mut t = self.tip.lock().unwrap();
        if t.1.map_or(true, |at| at.elapsed() > std::time::Duration::from_secs(5)) {
            *t = (self.height(), Some(std::time::Instant::now()));
        }
        t.0
    }

    /// Reads every block not yet read (from BITAID_INDEX_FROM, or BITAID_INDEX_BACK blocks — 36 by
    /// default — before the first lookup) and looks `txid` up among their transactions.
    fn indexed(&self, txid: &str) -> Option<Value> {
        self.sync();
        if let Some(v) = self.from_index(txid) {
            return Some(v);
        }
        // a transaction confirmed since the last read: without a transaction index (the Windows
        // signet node) it is found only in a block read, so the chain is read now, past the
        // two-second rule (public signet run, 2026-11-18: seats paid a moment ago read 0 sats)
        *self.synced.lock().unwrap() = None;
        self.sync();
        self.from_index(txid)
    }

    /// Reads the chain up to its tip into the transaction index and the ledger. A reorganisation
    /// (the hash recorded for a block read no longer the chain's) cuts both back to the fork first.
    /// Every node that must agree on the ledger starts from the same height: BITAID_INDEX_FROM.
    /// Brings the index and the ledger up to the chain. The binary does it here, on the caller's
    /// thread. In an app (M4) a follower thread does it every 2 s (`follow`), and this returns at
    /// once: on a phone each read crosses Tor, and a refresh on the message thread held a location
    /// back 87 s behind one tick (third app run, 2026-11-27).
    pub fn sync(&self) {
        if crate::events::attached() && crate::config::var("BITAID_CHAIN").as_deref() != Ok("core")
        {
            return;
        }
        self.sync_now();
    }

    /// Forces an immediate chain/ledger sync, bypassing the 2-second rate limit (for regtest helpers).
    pub fn sync_force(&self) {
        *self.synced.lock().unwrap() = None;
        self.sync_now();
    }

    /// A follower thread for an app: keeps the chain read every 2 s while the node lives.
    pub fn follow(rpc: &std::sync::Arc<Rpc>) {
        let w = std::sync::Arc::downgrade(rpc);
        // read at once, then every 2 s (Neon: the first read waited 2 s at start)
        let _ = std::thread::Builder::new().name("bitaid-chain".into()).spawn(move || loop {
            match w.upgrade() {
                Some(r) => r.sync_now(),
                None => break,
            }
            std::thread::sleep(std::time::Duration::from_secs(2));
        });
    }

    /// One refresh, whoever asks: one at a time, and no lock on the index or the ledger held across
    /// a call to the chain node, so a reader is never kept waiting on the network.
    pub fn sync_now(&self) {
        let _one = self.syncing.lock().unwrap_or_else(|e| e.into_inner());
        // at most every two seconds: a replay asks many times in a row, and over Tor each look costs
        {
            let mut at = self.synced.lock().unwrap();
            if at.is_some_and(|t| t.elapsed() < std::time::Duration::from_secs(2)) {
                return;
            }
            *at = Some(std::time::Instant::now());
        }
        // (a chain that cannot be asked is not a chain without blocks)
        let Some(tip) = self.try_height() else { return };
        {
            let mut ix = self.index.lock().unwrap();
            if ix.0 == 0 {
                let env = |k: &str| crate::config::var(k).ok().and_then(|v| v.parse::<u32>().ok());
                ix.0 = env("BITAID_INDEX_FROM")
                    .unwrap_or_else(|| tip.saturating_sub(env("BITAID_INDEX_BACK").unwrap_or(36)))
                    .max(1);
                self.start.store(ix.0, Ordering::Relaxed);
            }
        }
        // the last blocks read, newest first, against the chain as it stands (asked afresh: a hash
        // is remembered only once buried)
        let back: Vec<(u32, String)> = self
            .ledger
            .lock()
            .unwrap()
            .blocks_back()
            .take(REORG_DEPTH as usize + 4)
            .map(|(h, hash)| (*h, hash.clone()))
            .collect();
        let mut fork = None;
        for (h, hash) in &back {
            let now = self
                .call("getblockhash", json!([h]))
                .ok()
                .and_then(|v| v.as_str().map(String::from));
            match now {
                Some(x) if x == *hash => break,
                Some(_) => fork = Some(*h),
                None => return,
            }
        }
        if let Some(h) = fork {
            crate::say!("chain reorganised from block {h}: reading it again");
            let mut ix = self.index.lock().unwrap();
            self.ledger.lock().unwrap().truncate(h);
            ix.1.retain(|_, v| v.1 < h);
            self.spent.lock().unwrap().retain(|_, by| ix.1.contains_key(&by.to_string()));
            ix.0 = h;
            self.memo.lock().unwrap().retain(|k, _| !k.starts_with("bh:") && !k.starts_with("tx:"));
        }
        loop {
            let h = self.index.lock().unwrap().0;
            if h > tip {
                break;
            }
            let Some(bh) = self
                .call("getblockhash", json!([h]))
                .ok()
                .and_then(|v| v.as_str().map(String::from))
            else {
                break;
            };
            let b = match self.call("getblock", json!([bh, 2])) {
                Ok(b) => b,
                // pruned away (or otherwise not kept): nothing of the run's can be in it
                Err(e) if e.contains("pruned") || e.contains("not found on disk") => {
                    self.index.lock().unwrap().0 = h + 1;
                    continue;
                }
                Err(_) => break,
            };
            let txs = b["tx"].as_array().cloned().unwrap_or_default();
            // read without a lock; applied under both, in one step
            let mut ix = self.index.lock().unwrap();
            for t in &txs {
                if let Some(id) = t["txid"].as_str() {
                    ix.1.insert(id.to_string(), (t["vout"].clone(), h, bh.clone()));
                    let Ok(by) = id.parse::<Txid>() else { continue };
                    let ins = t["vin"].as_array().into_iter().flatten();
                    let ops = ins.filter_map(|i| Some(OutPoint::new(i["txid"].as_str()?.parse().ok()?, i["vout"].as_u64()? as u32)));
                    self.spent.lock().unwrap().extend(ops.map(|op| (op, by)));
                }
            }
            self.ledger.lock().unwrap().absorb(h, &bh, &txs);
            ix.0 = h + 1;
        }
        // certificates of unsigned cases name an escrow and a block: both are looked up on the chain. What
        // cannot be answered now is asked again, and counts for nothing until then
        let ask: Vec<crate::ledger::Unsigned> = self.ledger.lock().unwrap().unsigned.iter().filter(|u| u.real.is_none()).cloned().collect();
        for u in ask {
            let c = &u.claim;
            let Some(hash) = self.block_hash_at(c.deadline) else { continue };
            let Ok(utxo) = self.call("gettxout", json!([c.funding.txid.to_string(), c.funding.vout, false])) else { continue };
            let Some((value, spk, at)) = self.funded(&c.funding, &utxo) else { continue };
            let mut real = hash == c.deadline_hash && value > 0 && at <= c.deadline && c.escrow_script() == Some(spk);
            if real {
                // spent: after the record, if the blocks read since show it, and otherwise before it. Every
                // reader answers the same, whenever it reads the chain. (A block not read yet may be the
                // one that spent it: then it is asked again)
                if utxo.is_null() && u.settled.is_none() {
                    let Some(now) = self.try_height() else { continue };
                    if self.ledger.lock().unwrap().tip().is_none_or(|t| t < now) {
                        continue;
                    }
                    real = false;
                }
            }
            if let Some(x) = self.ledger.lock().unwrap().unsigned.iter_mut().find(|x| x.txid == u.txid && x.height == u.height) {
                x.real = Some(real);
            }
        }
    }

    /// An output a block created, with the height of that block: from what the node says of it while it is
    /// unspent, `utxo`, which every node can tell, or from its transaction, or else from the one that spent
    /// it in a block read here. It never starts another refresh, since a refresh asks it.
    fn funded(&self, op: &OutPoint, utxo: &Value) -> Option<(u64, ScriptBuf, u32)> {
        let out = |o: &Value| Some(((o["value"].as_f64()? * 1e8).round() as u64, ScriptBuf::from_hex(o["scriptPubKey"]["hex"].as_str()?).ok()?));
        let header = |h: &Value| self.call("getblockheader", json!([h.as_str()?])).ok()?["height"].as_u64();
        if !utxo.is_null() {
            let (value, spk) = out(utxo)?;
            return Some((value, spk, (header(&utxo["bestblock"])? + 1).checked_sub(utxo["confirmations"].as_u64()?)? as u32));
        }
        let id = op.txid.to_string();
        if let Some(tx) = self.from_index(&id).or_else(|| self.call("getrawtransaction", json!([id, true])).ok()) {
            let (value, spk) = out(tx["vout"].get(op.vout as usize)?)?;
            return Some((value, spk, header(&tx["blockhash"])? as u32));
        }
        let by = self.spender(op)?.to_string();
        let block = self.from_index(&by)?["blockhash"].clone();
        let tx = self.call("getrawtransaction", json!([by, 2, block])).ok()?;
        let i = tx["vin"].as_array()?.iter().find(|i| i["txid"] == json!(id) && i["vout"] == json!(op.vout))?;
        let (value, spk) = out(&i["prevout"])?;
        Some((value, spk, i["prevout"]["height"].as_u64()? as u32))
    }

    /// Reads the ledger as the chain now stands.
    pub fn ledger<T>(&self, f: impl FnOnce(&crate::ledger::Ledger) -> T) -> T {
        self.sync();
        f(&self.ledger.lock().unwrap())
    }

    /// The ledger as a test writes it; the chain is not asked from here on.
    #[cfg(test)]
    pub fn edit_ledger(&self, f: impl FnOnce(&mut crate::ledger::Ledger)) {
        *self.synced.lock().unwrap() = Some(std::time::Instant::now() + std::time::Duration::from_secs(86_400));
        f(&mut self.ledger.lock().unwrap())
    }

    /// Broadcasts a signed transaction via `sendrawtransaction` and records it for confirmation tracking.
    pub fn send_raw(&self, tx: &Transaction) -> Result<Txid, String> {
        let v = self.call("sendrawtransaction", json!([serialize_hex(tx)]))?;
        self.note_sent(v.as_str());
        Txid::from_str(v.as_str().unwrap_or("")).map_err(|e| e.to_string())
    }

    /// Funds `spk` with `sats` in a wallet transaction that also carries `record` in an OP_RETURN
    /// output; the funded output comes first. Returns it.
    /// Publishes a record alone (an anchor): one OP_RETURN output and the wallet's change.
    pub fn record(&self, record: &[u8]) -> Result<Txid, String> {
        let raw = self.call("createrawtransaction", json!([[], [{"data": hex::encode(record)}]]))?;
        let mut opts = json!({"lockUnspents": true});
        if let Some(r) = self.wallet_fee_rate() {
            opts["fee_rate"] = json!(r);
        }
        let mut tries = 0;
        let txid = loop {
            tries += 1;
            let step = (|| {
                let funded = self.wcall("fundrawtransaction", json!([raw, opts]))?;
                let signed = self.wcall("signrawtransactionwithwallet", json!([funded["hex"]]))?;
                self.call("sendrawtransaction", json!([signed["hex"]]))
            })();
            match step {
                Ok(x) => break x,
                Err(e)
                    if tries < 6
                        && ["missingorspent", "conflict", "replacement", "Insufficient funds", "exceeds your balance"]
                            .iter()
                            .any(|m| e.contains(m)) =>
                {
                    std::thread::sleep(std::time::Duration::from_secs(2));
                }
                Err(e) => return Err(e),
            }
        };
        self.note_sent(txid.as_str());
        Txid::from_str(txid.as_str().unwrap_or("")).map_err(|e| e.to_string())
    }

    pub fn fund_with_record(&self, spk: &ScriptBuf, sats: u64, record: &[u8]) -> Result<OutPoint, String> {
        let addr = Address::from_script(spk, self.network()).map_err(|e| e.to_string())?;
        let amount = format!("{:.8}", sats as f64 / 1e8);
        let raw = self.call(
            "createrawtransaction",
            json!([[], [{addr.to_string(): amount}, {"data": hex::encode(record)}]]),
        )?;
        // the change goes last, so the funded output keeps its place; the coins chosen are locked in
        // the wallet at once, so another node of the same wallet does not choose them too
        let mut opts = json!({"changePosition": 2, "lockUnspents": true});
        if let Some(r) = self.wallet_fee_rate() {
            opts["fee_rate"] = json!(r);
        }
        let mut tries = 0;
        let (signed, txid) = loop {
            tries += 1;
            let step = (|| {
                let funded = self.wcall("fundrawtransaction", json!([raw, opts]))?;
                let signed = self.wcall("signrawtransactionwithwallet", json!([funded["hex"]]))?;
                let txid = self.call("sendrawtransaction", json!([signed["hex"]]))?;
                Ok::<_, String>((signed, txid))
            })();
            match step {
                Ok(x) => break x,
                // coins taken by another node of the same wallet at that moment, or not yet
                // confirmed: asked again
                Err(e)
                    if tries < 12
                        && ["missingorspent", "conflict", "replacement", "Insufficient funds", "exceeds your balance"]
                            .iter()
                            .any(|m| e.contains(m)) =>
                {
                    std::thread::sleep(std::time::Duration::from_secs(3));
                }
                Err(e) => return Err(e),
            }
        };
        self.note_sent(txid.as_str());
        let txid = Txid::from_str(txid.as_str().unwrap_or("")).map_err(|e| e.to_string())?;
        let tx: Transaction =
            deserialize_hex(signed["hex"].as_str().unwrap_or("")).map_err(|e| e.to_string())?;
        let vout = tx
            .output
            .iter()
            .position(|o| &o.script_pubkey == spk)
            .ok_or("output not found")? as u32;
        Ok(OutPoint { txid, vout })
    }

    /// Submits a zero-fee version-3 transaction with a wallet-funded child spending its anchor.
    /// The node's own fee estimate (sat/vB) for confirmation within `target` blocks, from what its
    /// mempool and recent blocks show (estimatesmartfee, conservative), capped by BITAID_MAX_FEE_RATE
    /// (default 200 sat/vB). None where the node has no estimate yet (regtest, a fresh test chain).
    pub fn fee_rate(&self, target: u32) -> Option<f64> {
        let max: f64 = crate::config::var("BITAID_MAX_FEE_RATE")
            .ok()
            .and_then(|x| x.parse().ok())
            .unwrap_or(200.0);
        // first the mempool itself: while everything waiting fits in the next block (well under its
        // 1,000,000 vbytes), the next block takes every transaction that pays the relay minimum, and
        // the estimator's history (a signet with sporadic high-fee spam ran it to 30+ sat/vB with the
        // blocks a twentieth full) only overpays; twice the minimum, at least 1 sat/vB
        if let Ok(m) = self.call("getmempoolinfo", json!([])) {
            let (bytes, minfee) = (m["bytes"].as_f64(), m["mempoolminfee"].as_f64());
            if let (Some(b), Some(f)) = (bytes, minfee) {
                if b < 500_000.0 {
                    return Some((f * 1e5 * 2.0).max(1.0).min(max));
                }
            }
        }
        let v = self
            .call("estimatesmartfee", json!([target, "conservative"]))
            .ok()?;
        let r = v["feerate"].as_f64()? * 1e5; // BTC/kvB → sat/vB
        Some(r.min(max))
    }

    /// The fee rate (sat/vB, whole, at least 1) for the wallet's own payments — bonds, units, fees,
    /// commitments: the node's estimate for two blocks, or None to leave it to the wallet.
    fn wallet_fee_rate(&self) -> Option<u64> {
        self.fee_rate(2).map(|r| (r.ceil() as u64).max(1))
    }

    /// `package_within(parent, 2)`: a fee for confirmation within two blocks.
    pub fn package(&self, parent: &Transaction) -> Result<Txid, String> {
        self.package_within(parent, 2)
    }

    /// Submits `parent` (zero-fee, version 3) with a child spending its anchor that pays the fee for
    /// the whole package to confirm within `target` blocks, at the node's current estimate. The
    /// parent was signed long before, at no fee; the fee is chosen now, at broadcast, from the market
    /// as it is now. Where the node has no estimate, 20,000 sats (divided on a faucet-funded chain,
    /// at least 1,000); BITAID_CHILD_FEE fixes it.
    pub fn package_within(&self, parent: &Transaction, target: u32) -> Result<Txid, String> {
        self.package_within_bump(parent, target, 0)
    }

    pub fn package_within_bump(
        &self,
        parent: &Transaction,
        target: u32,
        bump_sats: u64,
    ) -> Result<Txid, String> {
        let anchor = parent
            .output
            .iter()
            .position(|o| o.script_pubkey == bitaid_core::scripts::p2a())
            .ok_or("no anchor")? as u32;
        // the fee coin is claimed with lockunspent, which the wallet refuses for a coin already locked:
        // several nodes of one machine may share a wallet, and a coin two fee children both spend makes
        // the second package fail ("inputs missing or spent")
        // the child's fee: 20,000 sats, divided with every amount on a faucet-funded chain but at
        // least 1,000 (a package of a few hundred vbytes at a few sat/vB); BITAID_CHILD_FEE overrides
        // (the child: two inputs, one output, about 160 vB)
        let fee: u64 = crate::config::var("BITAID_CHILD_FEE")
            .ok()
            .and_then(|v| v.parse().ok())
            .or_else(|| {
                self.fee_rate(target)
                    .map(|r| ((parent.vsize() as f64 + 160.0) * r).ceil() as u64)
            })
            .unwrap_or_else(|| crate::sats(20_000))
            .max(1_000)
            .saturating_add(bump_sats);
        // only coins that can pay the fee, and no more of them than a busy machine could have in use
        let utxos = self.wcall(
            "listunspent",
            json!([1, 9_999_999, [], true, {
                "minimumAmount": (fee + 1_000) as f64 / 1e8,
                "maximumCount": 2_000
            }]),
        )?;
        let u = {
            let mut used = self.used.lock().unwrap();
            let mut got = None;
            for u in utxos.as_array().ok_or("listunspent")? {
                let key = format!("{}:{}", u["txid"].as_str().unwrap_or(""), u["vout"]);
                if ((u["amount"].as_f64().unwrap_or(0.0) * 1e8).round() as u64) < fee + 1_000
                    || used.contains(&key)
                {
                    continue;
                }
                used.insert(key);
                if self
                    .wcall(
                        "lockunspent",
                        json!([false, [{"txid": u["txid"], "vout": u["vout"]}]]),
                    )
                    .is_ok()
                {
                    got = Some(u.clone());
                    break;
                }
            }
            got.ok_or("no wallet coin to pay the fee")?
        };
        let uval = (u["amount"].as_f64().unwrap() * 1e8).round() as u64;
        let child = Transaction {
            version: txbuild::VERSION,
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: vec![
                TxIn {
                    previous_output: OutPoint {
                        txid: parent.compute_txid(),
                        vout: anchor,
                    },
                    ..Default::default()
                },
                TxIn {
                    previous_output: OutPoint {
                        txid: Txid::from_str(u["txid"].as_str().unwrap()).unwrap(),
                        vout: u["vout"].as_u64().unwrap() as u32,
                    },
                    ..Default::default()
                },
            ],
            output: vec![TxOut {
                value: Amount::from_sat(uval - fee),
                script_pubkey: self.new_spk()?,
            }],
        };
        let prev = json!([{"txid": parent.compute_txid().to_string(), "vout": anchor, "scriptPubKey": "51024e73", "amount": 0}]);
        let signed = self.wcall(
            "signrawtransactionwithwallet",
            json!([serialize_hex(&child), prev]),
        )?;
        let r = self.call(
            "submitpackage",
            json!([[serialize_hex(parent), signed["hex"].as_str().unwrap_or("")]]),
        )?;
        if r["package_msg"] == "success" {
            self.sent.lock().unwrap().push(parent.compute_txid());
            Ok(parent.compute_txid())
        } else {
            Err(r.to_string())
        }
    }

    /// The unspent coins under `spk` (outpoint, value), confirmed, from the UTXO set (works on a
    /// pruned node).
    pub fn unspent_at(&self, spk: &ScriptBuf) -> Vec<(OutPoint, u64)> {
        let Ok(addr) = Address::from_script(spk, self.network()) else {
            return vec![];
        };
        self.call("scantxoutset", json!(["start", [format!("addr({addr})")]]))
            .ok()
            .and_then(|v| v["unspents"].as_array().cloned())
            .unwrap_or_default()
            .iter()
            .filter_map(|u| {
                Some((
                    OutPoint {
                        txid: Txid::from_str(u["txid"].as_str()?).ok()?,
                        vout: u["vout"].as_u64()? as u32,
                    },
                    (u["amount"].as_f64()? * 1e8).round() as u64,
                ))
            })
            .collect()
    }

    pub fn received(&self, spk: &ScriptBuf) -> u64 {
        let Ok(addr) = Address::from_script(spk, self.network()) else {
            return 0;
        };
        self.call("scantxoutset", json!(["start", [format!("addr({addr})")]]))
            .ok()
            .and_then(|v| v["total_amount"].as_f64())
            .map(|b| (b * 1e8).round() as u64)
            .unwrap_or(0)
    }

    /// A wallet transaction carrying `data` in one OP_RETURN output (tier commitments, B.2).
    pub fn op_return(&self, data: &[u8]) -> Result<Txid, String> {
        let raw = self.call(
            "createrawtransaction",
            json!([[], [{"data": hex::encode(data)}]]),
        )?;
        let opts = match self.wallet_fee_rate() {
            Some(r) => json!({"fee_rate": r}),
            None => json!({}),
        };
        let funded = self.wcall("fundrawtransaction", json!([raw, opts]))?;
        let signed = self.wcall("signrawtransactionwithwallet", json!([funded["hex"]]))?;
        let txid = self.call("sendrawtransaction", json!([signed["hex"]]))?;
        self.note_sent(txid.as_str());
        Txid::from_str(txid.as_str().unwrap_or("")).map_err(|e| e.to_string())
    }

    /// Whether transaction `txid` is confirmed and carries `data` in an OP_RETURN output.
    pub fn has_op_return(&self, txid: &str, data: &[u8]) -> bool {
        let want = format!("6a{:02x}{}", data.len(), hex::encode(data));
        self.tx_json(txid)
            .map(|v| {
                v["confirmations"].as_u64().unwrap_or(0) > 0
                    && v["vout"]
                        .as_array()
                        .map(|o| o.iter().any(|x| x["scriptPubKey"]["hex"] == want))
                        .unwrap_or(false)
            })
            .unwrap_or(false)
    }

    /// Pays several scripts in one wallet transaction (arbitration fees to each seated arbitrator).
    pub fn pay_many(&self, to: &[(ScriptBuf, u64)]) -> Result<Txid, String> {
        let net = self.network();
        let mut m = serde_json::Map::new();
        for (spk, sats) in to {
            let a = Address::from_script(spk, net).map_err(|e| e.to_string())?;
            let prev = m
                .get(&a.to_string())
                .and_then(|v| v.as_f64())
                .unwrap_or(0.0);
            m.insert(a.to_string(), json!(prev + *sats as f64 / 1e8));
        }
        let params = match self.wallet_fee_rate() {
            Some(r) => json!(["", m, null, "", null, true, null, "unset", r]),
            None => json!(["", m]),
        };
        let txid = self.wcall("sendmany", params)?;
        self.note_sent(txid.as_str());
        Txid::from_str(txid.as_str().unwrap_or("")).map_err(|e| e.to_string())
    }

    /// A payment to `to` built and signed by this wallet but not yet broadcast: its raw hex and its
    /// txid, so a caller can record its intent (with the txid) before any money moves and send the
    /// same transaction again after a restart, never a second one.
    /// With `record`, `to` is one output, first in the transaction, and the record follows it.
    pub fn prepare_payment(&self, to: &[(ScriptBuf, u64)], record: Option<&[u8]>) -> Result<(String, Txid), String> {
        let net = self.network();
        let mut outs = serde_json::Map::new();
        for (spk, sats) in to {
            let a = Address::from_script(spk, net).map_err(|e| e.to_string())?;
            let prev = outs.get(&a.to_string()).and_then(|v| v.as_f64()).unwrap_or(0.0);
            outs.insert(a.to_string(), json!(((prev * 1e8).round() as u64 + *sats) as f64 / 1e8));
        }
        let outs = match record {
            Some(r) => json!([outs, {"data": hex::encode(r)}]),
            None => json!(outs),
        };
        if record.is_some() && to.len() != 1 {
            return Err("a recorded payment has exactly one output".into());
        }
        let raw = self.call("createrawtransaction", json!([[], outs]))?;
        let mut opts = match self.wallet_fee_rate() {
            Some(r) => json!({"fee_rate": r}),
            None => json!({}),
        };
        if record.is_some() {
            opts["changePosition"] = json!(2);
        }
        // its inputs reserved, so nothing else this wallet sends can spend them meanwhile
        opts["lockUnspents"] = json!(true);
        let funded = self.wcall("fundrawtransaction", json!([raw, opts]))?;
        let signed = self.wcall("signrawtransactionwithwallet", json!([funded["hex"]]))?;
        let hex = signed["hex"].as_str().ok_or("unsigned")?.to_string();
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(&hex).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        Ok((hex, tx.compute_txid()))
    }

    /// Broadcasts a prepared payment; one already in the mempool or a block counts as sent.
    pub fn broadcast_hex(&self, hex: &str) -> Result<Txid, String> {
        let tx: Transaction = bitcoin::consensus::deserialize(&hex::decode(hex).map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
        let txid = tx.compute_txid();
        match self.call("sendrawtransaction", json!([hex])) {
            Ok(_) => {}
            Err(e) if e.contains("already") || e.contains("txn-already-known") => {}
            Err(e) => return Err(e),
        }
        self.note_sent(Some(&txid.to_string()));
        Ok(txid)
    }

    /// What this wallet knows of `txid`: `Ok(Some(true))` sent and not conflicted, `Ok(Some(false))`
    /// conflicted (its inputs spent by another transaction), `Ok(None)` unknown to the wallet,
    /// `Err` the wallet did not answer (never read as unknown).
    pub fn payment_state(&self, txid: &str) -> Result<Option<bool>, String> {
        match self.wcall("gettransaction", json!([txid])) {
            Ok(v) => Ok(Some(v["confirmations"].as_i64().ok_or("malformed gettransaction answer")? >= 0)),
            Err(e) if e.contains("Invalid or non-wallet transaction id") => Ok(None),
            Err(e) => Err(e),
        }
    }

    /// What `txid` paid to `spk` (0 if unknown).
    /// The value of output `vout` of `txid` if it pays exactly `spk` (spent or not: a replay reads
    /// stakes long after they were forfeited).
    pub fn output_paying(&self, txid: &str, vout: u32, spk: &ScriptBuf) -> Option<u64> {
        let h = spk.to_hex_string();
        let v = self.tx_json(txid)?;
        let o = v["vout"].as_array()?.iter().find(|x| x["n"].as_u64() == Some(vout as u64))?.clone();
        (o["scriptPubKey"]["hex"] == h).then(|| (o["value"].as_f64().unwrap_or(0.0) * 1e8).round() as u64)
    }

    pub fn paid_to(&self, txid: &str, spk: &ScriptBuf) -> u64 {
        let h = spk.to_hex_string();
        self.tx_json(txid)
            .and_then(|v| v["vout"].as_array().cloned())
            .map(|o| {
                o.iter()
                    .filter(|x| x["scriptPubKey"]["hex"] == h)
                    .map(|x| (x["value"].as_f64().unwrap_or(0.0) * 1e8).round() as u64)
                    .sum()
            })
            .unwrap_or(0)
    }

    /// The hash of the block at `height`, memoised once REORG_DEPTH blocks bury it.
    pub fn block_hash(&self, height: u32) -> Option<String> {
        let k = format!("bh:{height}");
        if let Some(v) = self.memo.lock().unwrap().get(&k) {
            return v.as_str().map(String::from);
        }
        let h = self
            .call("getblockhash", json!([height]))
            .ok()
            .and_then(|v| v.as_str().map(String::from))?;
        if height + REORG_DEPTH <= self.height() {
            self.memo.lock().unwrap().insert(k, json!(h));
        }
        Some(h)
    }
}

/// Blocks above a record before it is taken as settled for good (and remembered without asking again).
pub const REORG_DEPTH: u32 = 6;

/// True when a transport error happened before the request could reach the node (connecting, the
/// SOCKS proxy, name lookup): the node saw nothing, so the call can be made again.
fn never_sent(t: &ureq::Transport) -> bool {
    use ureq::ErrorKind::*;
    matches!(t.kind(), ConnectionFailed | Dns | ProxyConnect)
        || t.to_string().contains("timed out connecting")
}
