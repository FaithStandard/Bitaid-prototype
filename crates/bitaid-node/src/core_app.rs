//! Bitaid Core app daemon + local browser dashboard (`design/core_app.md`).
//!
//! Runs as a background service exposing a clean local web UI (`127.0.0.1:7490` by default, or
//! LAN with a random pairing code) that replaces manual `PC_20_APP_RUN.bat` setup:
//! - Monitors `bitcoind` (sync, prune depth, `assumeutxo` state) and generates recommended
//!   `bitcoin.conf` for PC/Pi (`prune=20000`) or recycled Android phone (`prune=10000`,
//!   `chainstate/` on internal flash, `blocks/` on microSD, battery charge-limit guidance).
//! - Manages Core's persistent identity key and paired phone keys (`own.keys`, directly
//!   consumed by `light_server::AskScheduler` via `BITAID_OWN_KEYS_FILE`).
//! - Displays phone pairing config (`Core peer / Core pubkey / Tip sources / Anchor`) — never
//!   exposing wallet RPC credentials on mainnet.
//! - Computes deterministic Taproot funding/bond addresses from `bitaid_core::outputs` for
//!   two-screen address verification against the pinned oracle pool key.
//! - Runs the persistent confirmation `ProofCache` and optional stateless Tier-2 `LightAsk`
//!   listener (`tier2_server`) on its own port separate from the 64-slot bonded gossip port.

use crate::chain::Rpc;
use crate::proof_cache::{CachedLightBackend, ProofCache};
use crate::tier2_server::{self, Tier2Config, Tier2Handle, Tier2StatsSnapshot};
use bitaid_core::outputs;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
use bitcoin::{Address, Network, XOnlyPublicKey};
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use std::fs;
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::Duration;
use tiny_http::{Header, Method, Request, Response, Server, StatusCode};

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DeviceProfile {
    Pc,
    RecycledPhone,
}

impl DeviceProfile {
    pub fn default_prune_mb(self) -> u32 {
        match self {
            DeviceProfile::Pc => 20_000,
            DeviceProfile::RecycledPhone => 10_000,
        }
    }
}

#[derive(Clone, Debug)]
pub struct CoreAppConfig {
    pub data_dir: PathBuf,
    pub http_bind: String,
    /// When bound outside loopback (`--lan`), every request must present this pairing code.
    pub lan_code: Option<String>,
    /// Optional `bitcoind` JSON-RPC URL (`http://user:pass@127.0.0.1:38332`).
    pub rpc_url: Option<String>,
    pub wallet: String,
    /// Core's Tor onion peer address (`xxxx.onion:7477`) shown in the phone pairing panel.
    pub onion_peer: String,
    /// Comma-separated second-opinion tip sources for phone pairing.
    pub tip_sources: String,
    /// Optional stateless Tier-2 `LightAsk` listener address (e.g. `127.0.0.1:7482`).
    pub tier2_bind: Option<String>,
    /// Pinned oracle pool FROST x-only public key (64-hex) for two-screen address verification.
    pub pinned_pool_key: Option<String>,
    /// Test-chain only: opt-in to show the test wallet line in pairing text (strictly ignored on mainnet).
    pub include_test_wallet_in_pairing: bool,
    pub profile: DeviceProfile,
}

/// Generates a recommended `bitcoin.conf` per `design/core_app.md`.
pub fn recommended_bitcoin_conf(profile: DeviceProfile, chain: &str, blocks_dir: Option<&str>) -> String {
    let prune = profile.default_prune_mb();
    let chain_section = match chain.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" => "",
        "signet" => "signet=1\n",
        "testnet4" => "testnet4=1\n",
        "regtest" => "regtest=1\n",
        _ => "signet=1\n",
    };
    let mut out = String::new();
    out.push_str("# Recommended Bitaid Core bitcoind configuration (design/core_app.md)\n");
    if !chain_section.is_empty() {
        out.push_str(chain_section);
    }
    out.push_str(&format!("prune={prune}\n"));
    out.push_str("server=1\n");
    out.push_str("dbcache=300\n");
    out.push_str("maxmempool=100\n");
    out.push_str("maxuploadtarget=2000\n");
    out.push_str("# Keep normal tx relay (never blocksonly=1): Core checks unconfirmed alerts early.\n");
    out.push_str("blocksonly=0\n");
    out.push_str("# Route P2P over Tor when running a local Tor SOCKS proxy:\n");
    out.push_str("# proxy=127.0.0.1:9050\n");
    out.push_str("# listen=1\n");
    if profile == DeviceProfile::RecycledPhone {
        out.push_str("# Recycled phone storage rule: keep chainstate/ on internal flash (LevelDB random\n");
        out.push_str("# writes wear out microSD cards). Put blocks/ and encrypted backups on microSD:\n");
        if let Some(bd) = blocks_dir.filter(|s| !s.trim().is_empty()) {
            out.push_str(&format!("blocksdir={}\n", bd.trim()));
        } else {
            out.push_str("# blocksdir=/storage/XXXX-XXXX/bitaid-blocks\n");
        }
    }
    out
}

/// Builds the `app_light.txt`-compatible pairing text for the phone.
/// Strictly refuses to include wallet RPC credentials when `chain == "main"`.
pub fn format_pairing_text(
    onion_peer: &str,
    core_pubkey: &str,
    tip_sources: &str,
    anchor: &str,
    chain: &str,
    test_wallet_url: Option<&str>,
) -> String {
    let mut lines = Vec::new();
    if !onion_peer.trim().is_empty() {
        lines.push(format!("Core peer: {}", onion_peer.trim()));
    }
    lines.push(format!("Core pubkey: {}", core_pubkey.trim()));
    if !tip_sources.trim().is_empty() {
        lines.push(format!("Tip sources: {}", tip_sources.trim()));
    }
    if !anchor.trim().is_empty() {
        lines.push(format!("Anchor: {}", anchor.trim()));
    }
    let is_mainnet = chain.eq_ignore_ascii_case("main") || chain.eq_ignore_ascii_case("mainnet");
    if !is_mainnet {
        if let Some(w) = test_wallet_url.map(str::trim).filter(|s| !s.is_empty()) {
            lines.push(format!("Wallet: {w}"));
        }
    }
    lines.join("\n")
}

#[derive(Clone, Debug, Deserialize)]
pub struct VerifyAddressRequest {
    /// `"funding"` (caller escrow) or `"bond"` (responder/worker bond).
    pub kind: String,
    pub wallet_pubkey: String,
    pub scoped_pubkey: String,
    pub pool_pubkey: String,
    pub fallback_height: u32,
    pub network: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct VerifyAddressResponse {
    pub kind: String,
    pub address: String,
    pub head8: String,
    pub tail8: String,
    pub script_pubkey_hex: String,
    pub pool_fingerprint: String,
    pub pool_key_matches_pinned: Option<bool>,
    pub warning: Option<String>,
}

/// Computes the deterministic Taproot funding or bond address using `bitaid_core::outputs`
/// (NUMS internal key, zero key-path spend) for two-screen comparison between Core and phone.
pub fn derive_verified_address(
    req: &VerifyAddressRequest,
    pinned_pool_key: Option<&str>,
) -> Result<VerifyAddressResponse, String> {
    let secp = Secp256k1::verification_only();
    let wallet_pk = parse_xonly(&req.wallet_pubkey, "wallet_pubkey")?;
    let scoped_pk = parse_xonly(&req.scoped_pubkey, "scoped_pubkey")?;
    let pool_pk = parse_xonly(&req.pool_pubkey, "pool_pubkey")?;
    let net = match req.network.trim().to_ascii_lowercase().as_str() {
        "main" | "mainnet" => Network::Bitcoin,
        "signet" => Network::Signet,
        "test" | "testnet" => Network::Testnet,
        "testnet4" => Network::Testnet4,
        "regtest" => Network::Regtest,
        other => return Err(format!("unknown network '{other}'")),
    };

    let tree = match req.kind.trim().to_ascii_lowercase().as_str() {
        "funding" => outputs::funding(&secp, &wallet_pk, &scoped_pk, &pool_pk, req.fallback_height),
        "bond" => outputs::bond(&secp, &scoped_pk, &wallet_pk, &pool_pk, req.fallback_height),
        other => return Err(format!("kind must be 'funding' or 'bond', got '{other}'")),
    };
    let spk = tree.script_pubkey();
    let addr = Address::from_script(&spk, net)
        .map_err(|e| format!("address derivation failed: {e}"))?
        .to_string();
    let head8 = addr.chars().take(8).collect::<String>();
    let tail8 = addr
        .chars()
        .rev()
        .take(8)
        .collect::<String>()
        .chars()
        .rev()
        .collect::<String>();

    let pool_fp = key_fingerprint(&req.pool_pubkey);
    let (matches_pinned, warning) = match pinned_pool_key.map(str::trim).filter(|s| !s.is_empty()) {
        Some(pin) => {
            let ok = pin.eq_ignore_ascii_case(req.pool_pubkey.trim());
            let warn = if ok {
                None
            } else {
                Some("POOL KEY MISMATCH: the supplied pool key does NOT match the pinned release key! Do not fund.".into())
            };
            (Some(ok), warn)
        }
        None => (
            None,
            Some("No pinned pool key configured yet — verify the pool fingerprint out-of-band before funding.".into()),
        ),
    };

    Ok(VerifyAddressResponse {
        kind: req.kind.trim().to_ascii_lowercase(),
        address: addr,
        head8,
        tail8,
        script_pubkey_hex: spk.to_hex_string(),
        pool_fingerprint: pool_fp,
        pool_key_matches_pinned: matches_pinned,
        warning,
    })
}

pub fn key_fingerprint(hex_key: &str) -> String {
    let norm = hex_key.trim().to_ascii_lowercase();
    let hash = Sha256::digest(norm.as_bytes());
    hex::encode(&hash[..8])
}

fn parse_xonly(hex_str: &str, label: &str) -> Result<XOnlyPublicKey, String> {
    let raw = hex::decode(hex_str.trim()).map_err(|e| format!("{label}: bad hex ({e})"))?;
    XOnlyPublicKey::from_slice(&raw).map_err(|e| format!("{label}: invalid x-only pubkey ({e})"))
}

/// Loads or creates the Core's 32-byte identity keypair in `data_dir/core_identity.hex`.
pub fn load_or_create_identity(data_dir: &Path) -> Result<Keypair, String> {
    fs::create_dir_all(data_dir).map_err(|e| format!("create data_dir: {e}"))?;
    let path = data_dir.join("core_identity.hex");
    let secp = Secp256k1::new();
    if path.exists() {
        let hex_str = fs::read_to_string(&path)
            .map_err(|e| format!("read {}: {e}", path.display()))?;
        let raw = hex::decode(hex_str.trim()).map_err(|e| format!("decode identity hex: {e}"))?;
        let sk = SecretKey::from_slice(&raw).map_err(|e| format!("invalid secret key: {e}"))?;
        return Ok(Keypair::from_secret_key(&secp, &sk));
    }
    let kp = Keypair::new(&secp, &mut rand::thread_rng());
    let sk_hex = hex::encode(kp.secret_bytes());
    let tmp = data_dir.join("core_identity.hex.tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create identity tmp: {e}"))?;
        f.write_all(sk_hex.as_bytes())
            .map_err(|e| format!("write identity tmp: {e}"))?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, &path).map_err(|e| format!("rename identity: {e}"))?;
    Ok(kp)
}

/// Reads all valid 64-hex paired phone pubkeys from `own.keys`.
pub fn list_paired_phones(own_keys_path: &Path) -> Vec<String> {
    let Ok(text) = fs::read_to_string(own_keys_path) else {
        return Vec::new();
    };
    let mut out = Vec::new();
    for tok in text.split(|c: char| c == ',' || c.is_whitespace()) {
        let k = tok.trim().to_ascii_lowercase();
        if k.len() == 64 && hex::decode(&k).is_ok() && !out.contains(&k) {
            out.push(k);
        }
    }
    out
}

/// Atomically adds a 64-hex phone pubkey to `own.keys` (`BITAID_OWN_KEYS_FILE`).
pub fn add_paired_phone(own_keys_path: &Path, pubkey_hex: &str) -> Result<Vec<String>, String> {
    let k = pubkey_hex.trim().to_ascii_lowercase();
    if k.len() != 64 || hex::decode(&k).is_err() {
        return Err("phone key must be 64 hex characters (32-byte x-only pubkey)".into());
    }
    let mut keys = list_paired_phones(own_keys_path);
    if !keys.contains(&k) {
        keys.push(k);
    }
    write_paired_phones(own_keys_path, &keys)?;
    Ok(keys)
}

/// Atomically removes a 64-hex phone pubkey from `own.keys`.
pub fn remove_paired_phone(own_keys_path: &Path, pubkey_hex: &str) -> Result<Vec<String>, String> {
    let k = pubkey_hex.trim().to_ascii_lowercase();
    let mut keys = list_paired_phones(own_keys_path);
    keys.retain(|x| x != &k);
    write_paired_phones(own_keys_path, &keys)?;
    Ok(keys)
}

fn write_paired_phones(own_keys_path: &Path, keys: &[String]) -> Result<(), String> {
    if let Some(parent) = own_keys_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create own_keys dir: {e}"))?;
    }
    let content = if keys.is_empty() {
        String::new()
    } else {
        format!("{}\n", keys.join("\n"))
    };
    let tmp = own_keys_path.with_extension("txt.tmp");
    {
        let mut f = fs::File::create(&tmp).map_err(|e| format!("create own_keys tmp: {e}"))?;
        f.write_all(content.as_bytes())
            .map_err(|e| format!("write own_keys tmp: {e}"))?;
        let _ = f.sync_all();
    }
    fs::rename(&tmp, own_keys_path).map_err(|e| format!("rename own_keys: {e}"))?;
    Ok(())
}

/// Constant-time string comparison for the optional LAN pairing code.
pub fn ct_eq(a: &str, b: &str) -> bool {
    let ab = a.as_bytes();
    let bb = b.as_bytes();
    if ab.len() != bb.len() {
        return false;
    }
    let mut diff = 0u8;
    for (&x, &y) in ab.iter().zip(bb.iter()) {
        diff |= x ^ y;
    }
    diff == 0
}

pub fn generate_lan_code() -> String {
    const CHARS: &[u8] = b"ABCDEFGHJKLMNPQRSTUVWXYZ23456789";
    let mut out = String::with_capacity(16);
    for _ in 0..16 {
        let idx = (rand::random::<u8>() as usize) % CHARS.len();
        out.push(CHARS[idx] as char);
    }
    out
}

struct CoreRuntime {
    cfg: CoreAppConfig,
    auth_code: String,
    bound_port: u16,
    is_loopback_bind: bool,
    core_pubkey: String,
    own_keys_path: PathBuf,
    proof_cache: Arc<ProofCache>,
    rpc: Option<Arc<Rpc>>,
    tier2: Option<Tier2Handle>,
}

impl CoreRuntime {
    fn status_json(&self) -> Value {
        let mut chain = String::new();
        let mut blocks = 0u64;
        let mut headers = 0u64;
        let mut progress = 0.0f64;
        let mut pruned = false;
        let mut prune_height = 0u64;
        let mut size_mb = 0u64;
        let mut ibd = true;
        let mut assumeutxo_active = false;
        let mut rpc_ok = false;
        let mut rpc_err = String::new();
        let mut anchor = String::new();

        if let Some(rpc) = &self.rpc {
            match rpc.call("getblockchaininfo", json!([])) {
                Ok(info) => {
                    rpc_ok = true;
                    chain = info["chain"].as_str().unwrap_or("").to_string();
                    blocks = info["blocks"].as_u64().unwrap_or(0);
                    headers = info["headers"].as_u64().unwrap_or(0);
                    progress = info["verificationprogress"].as_f64().unwrap_or(0.0);
                    pruned = info["pruned"].as_bool().unwrap_or(false);
                    prune_height = info["pruneheight"].as_u64().unwrap_or(0);
                    size_mb = info["size_on_disk"].as_u64().unwrap_or(0) / (1024 * 1024);
                    ibd = info["initialblockdownload"].as_bool().unwrap_or(false);

                    // Check if an assumeutxo snapshot chainstate is currently active.
                    if let Ok(cs) = rpc.call("getchainstates", json!([])) {
                        if let Some(arr) = cs["chainstates"].as_array() {
                            assumeutxo_active = arr.iter().any(|s| s["snapshot_blockhash"].is_string());
                        }
                    }

                    let anchor_h = (blocks as u32).saturating_sub(6);
                    if let Some(bh) = rpc.block_hash_at(anchor_h) {
                        anchor = format!("{anchor_h}:{bh}");
                    }
                }
                Err(e) => {
                    rpc_err = e;
                }
            }
        } else {
            rpc_err = "BITAID_RPC not configured".into();
        }

        let pairing_text = format_pairing_text(
            &self.cfg.onion_peer,
            &self.core_pubkey,
            &self.cfg.tip_sources,
            &anchor,
            &chain,
            if self.cfg.include_test_wallet_in_pairing {
                self.cfg.rpc_url.as_deref()
            } else {
                None
            },
        );

        let paired_phones = list_paired_phones(&self.own_keys_path);
        let tier2_stats: Option<Tier2StatsSnapshot> = self.tier2.as_ref().map(|t| t.stats());
        let tier2_addr = self.tier2.as_ref().map(|t| t.local_addr().to_string());
        let pinned_fp = self
            .cfg
            .pinned_pool_key
            .as_deref()
            .filter(|s| !s.trim().is_empty())
            .map(key_fingerprint);

        json!({
            "core_pubkey": self.core_pubkey,
            "onion_peer": self.cfg.onion_peer,
            "tip_sources": self.cfg.tip_sources,
            "anchor": anchor,
            "pairing_text": pairing_text,
            "own_keys_file": self.own_keys_path.display().to_string(),
            "paired_phones": paired_phones,
            "proof_cache_count": self.proof_cache.len(),
            "profile": self.cfg.profile,
            "recommended_prune_mb": self.cfg.profile.default_prune_mb(),
            "pinned_pool_key": self.cfg.pinned_pool_key,
            "pinned_pool_fingerprint": pinned_fp,
            "tier2_addr": tier2_addr,
            "tier2_stats": tier2_stats,
            "bitcoind": {
                "connected": rpc_ok,
                "error": rpc_err,
                "chain": chain,
                "blocks": blocks,
                "headers": headers,
                "verification_progress": progress,
                "pruned": pruned,
                "prune_height": prune_height,
                "size_on_disk_mb": size_mb,
                "initial_block_download": ibd,
                "assumeutxo_active": assumeutxo_active,
            }
        })
    }
}

pub struct CoreAppHandle {
    pub dashboard_url: String,
    pub core_pubkey: String,
    pub lan_code: Option<String>,
    stop: Arc<AtomicBool>,
}

impl CoreAppHandle {
    pub fn stop(&self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

impl Drop for CoreAppHandle {
    fn drop(&mut self) {
        self.stop();
    }
}

fn resolve_own_keys_path(data_dir: &Path) -> PathBuf {
    if let Ok(env_paths) = crate::config::var("BITAID_OWN_KEYS_FILE") {
        if let Some(first) = env_paths.split(',').map(str::trim).find(|s| !s.is_empty()) {
            return PathBuf::from(first);
        }
    }
    data_dir.join("own.keys")
}

/// Spawns the Bitaid Core app HTTP dashboard + optional stateless Tier-2 `LightAsk` listener
/// on a background thread and returns a handle that stops both cleanly when dropped or stopped.
pub fn spawn_background(cfg: CoreAppConfig) -> Result<CoreAppHandle, String> {
    let kp = load_or_create_identity(&cfg.data_dir)?;
    let core_pubkey = kp.x_only_public_key().0.to_string();
    let own_keys_path = resolve_own_keys_path(&cfg.data_dir);
    let proof_cache = Arc::new(ProofCache::open(cfg.data_dir.join("proof_cache"))?);

    let rpc = cfg
        .rpc_url
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(|u| Arc::new(Rpc::new(u, &cfg.wallet)));

    let tier2 = match (&cfg.tier2_bind, &rpc) {
        (Some(bind), Some(r)) => {
            let cached = Arc::new(CachedLightBackend::new(r.clone(), proof_cache.clone()));
            let handle = tier2_server::spawn(bind, cached, kp, Tier2Config::default())?;
            eprintln!(
                "bitaid-core-app: stateless Tier-2 LightAsk listener on {}",
                handle.local_addr()
            );
            Some(handle)
        }
        _ => None,
    };

    let server = Server::http(&cfg.http_bind)
        .map_err(|e| format!("bind Core dashboard on {}: {e}", cfg.http_bind))?;
    let bound_ip = server.server_addr().to_ip();
    let bound = bound_ip
        .map(|a| a.to_string())
        .unwrap_or_else(|| cfg.http_bind.clone());
    let bound_port = bound_ip.map(|a| a.port()).unwrap_or(7490);
    let is_loopback_bind = bound_ip
        .map(|a| a.ip().is_loopback())
        .unwrap_or_else(|| cfg.http_bind.starts_with("127.0.0.1:") || cfg.http_bind.starts_with("[::1]:"));

    // Always require a per-run secret, even on loopback, to block browser CSRF, DNS rebinding,
    // and unauthorized local apps on Android.
    let auth_code = cfg
        .lan_code
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
        .map(String::from)
        .unwrap_or_else(generate_lan_code);
    let dashboard_url = format!("http://{bound}/");
    eprintln!("bitaid-core-app: dashboard at {dashboard_url}?code={auth_code}");
    eprintln!("bitaid-core-app: Core pubkey {core_pubkey}");
    eprintln!("bitaid-core-app: BITAID_OWN_KEYS_FILE={}", own_keys_path.display());

    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = stop.clone();
    let pubkey_ret = core_pubkey.clone();
    let auth_ret = auth_code.clone();
    let rt = CoreRuntime {
        cfg,
        auth_code,
        bound_port,
        is_loopback_bind,
        core_pubkey,
        own_keys_path,
        proof_cache,
        rpc,
        tier2,
    };

    std::thread::Builder::new()
        .name("bitaid-core-dashboard".into())
        .spawn(move || {
            while !stop_bg.load(Ordering::Relaxed) {
                match server.recv_timeout(Duration::from_millis(250)) {
                    Ok(Some(req)) => handle_http(&rt, req),
                    Ok(None) => {}
                    Err(_) => break,
                }
            }
        })
        .map_err(|e| format!("spawn Core dashboard thread: {e}"))?;

    Ok(CoreAppHandle {
        dashboard_url,
        core_pubkey: pubkey_ret,
        lan_code: Some(auth_ret),
        stop,
    })
}

/// Starts the Bitaid Core app HTTP dashboard + optional stateless Tier-2 `LightAsk` listener
/// and blocks serving requests until the process exits.
pub fn run(cfg: CoreAppConfig) -> Result<(), String> {
    let _handle = spawn_background(cfg)?;
    loop {
        std::thread::sleep(Duration::from_secs(3600));
    }
}

/// Validates `Host` (blocks DNS rebinding) and `Origin` (blocks cross-origin CSRF).
pub fn check_host_and_origin(
    bound_port: u16,
    is_loopback_bind: bool,
    host_hdr: Option<&str>,
    origin_hdr: Option<&str>,
) -> Result<(), &'static str> {
    let host = host_hdr.map(str::trim).filter(|s| !s.is_empty()).ok_or("missing Host header")?;
    let port_suffix = format!(":{bound_port}");
    let host_only = host
        .strip_suffix(&port_suffix)
        .ok_or("Host header port mismatch")?;
    let host_ok = if is_loopback_bind {
        host_only.eq_ignore_ascii_case("127.0.0.1")
            || host_only.eq_ignore_ascii_case("localhost")
            || host_only == "[::1]"
    } else {
        host_only.eq_ignore_ascii_case("localhost")
            || host_only.parse::<std::net::Ipv4Addr>().is_ok()
            || (host_only.starts_with('[')
                && host_only.ends_with(']')
                && host_only[1..host_only.len() - 1]
                    .parse::<std::net::Ipv6Addr>()
                    .is_ok())
    };
    if !host_ok {
        return Err("forbidden Host header (DNS rebinding guard)");
    }
    if let Some(origin) = origin_hdr.map(str::trim).filter(|s| !s.is_empty()) {
        let orig_host = origin
            .strip_prefix("http://")
            .ok_or("forbidden Origin scheme")?;
        if !orig_host.eq_ignore_ascii_case(host) {
            return Err("forbidden cross-origin request");
        }
    }
    Ok(())
}

/// Enforces the per-run secret:
/// - `X-Bitaid-Code` header is accepted on every route/method.
/// - `?code=` query param is ONLY accepted on `GET /` (never on `POST`, `DELETE`, or `/api/*`).
pub fn check_request_auth(
    expected: &str,
    method: &Method,
    path: &str,
    url: &str,
    x_code_hdr: Option<&str>,
) -> bool {
    if let Some(h) = x_code_hdr {
        if ct_eq(h.trim(), expected) {
            return true;
        }
    }
    if *method == Method::Get && path == "/" {
        if let Some((_, q)) = url.split_once('?') {
            for pair in q.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "code" && ct_eq(v.trim(), expected) {
                        return true;
                    }
                }
            }
        }
    }
    false
}

fn handle_http(rt: &CoreRuntime, mut req: Request) {
    let host_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Host"))
        .map(|h| h.value.as_str().to_string());
    let origin_hdr = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("Origin"))
        .map(|h| h.value.as_str().to_string());
    if let Err(why) = check_host_and_origin(
        rt.bound_port,
        rt.is_loopback_bind,
        host_hdr.as_deref(),
        origin_hdr.as_deref(),
    ) {
        let _ = req.respond(Response::from_string(why).with_status_code(StatusCode(403)));
        return;
    }

    if matches!(req.method(), Method::Post | Method::Delete)
        && origin_hdr.as_deref().map(str::trim).is_none_or(str::is_empty)
    {
        let _ = req.respond(Response::from_string("missing Origin header").with_status_code(StatusCode(403)));
        return;
    }

    let path = req.url().split('?').next().unwrap_or("/").to_string();
    let x_code = req
        .headers()
        .iter()
        .find(|h| h.field.equiv("X-Bitaid-Code"))
        .map(|h| h.value.as_str().to_string());
    if !check_request_auth(&rt.auth_code, req.method(), &path, req.url(), x_code.as_deref()) {
        let _ = req.respond(
            Response::from_string("Unauthorized: supply per-run secret via X-Bitaid-Code header (or GET /?code=...)")
                .with_status_code(StatusCode(401)),
        );
        return;
    }

    let query = req.url().split_once('?').map(|x| x.1).unwrap_or("").to_string();

    match (req.method().clone(), path.as_str()) {
        (Method::Get, "/") => {
            let ct = Header::from_bytes(&b"Content-Type"[..], &b"text/html; charset=utf-8"[..]).unwrap();
            let _ = req.respond(Response::from_string(DASHBOARD_HTML).with_header(ct));
        }
        (Method::Get, "/api/status") => {
            respond_json(req, 200, rt.status_json());
        }
        (Method::Get, "/api/pool-health") => {
            let mut epoch_blocks = None;
            let mut window = None;
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "epoch_blocks" {
                        epoch_blocks = v.parse::<u32>().ok().filter(|n| *n > 0);
                    } else if k == "window" {
                        window = v.parse::<u32>().ok().filter(|n| *n > 0);
                    }
                }
            }
            let rpc = rt
                .cfg
                .rpc_url
                .as_deref()
                .filter(|u| crate::pool_health::rpc_url_reachable_fast(u))
                .and_then(|_| rt.rpc.as_deref());
            let report = crate::pool_health::load_report_from_dir(
                &rt.cfg.data_dir,
                rpc,
                epoch_blocks,
                window,
            );
            respond_json(req, 200, serde_json::to_value(report).unwrap_or_default());
        }
        (Method::Get, "/api/bitcoin-conf") => {
            let mut profile = rt.cfg.profile;
            let mut chain = "signet".to_string();
            for pair in query.split('&') {
                if let Some((k, v)) = pair.split_once('=') {
                    if k == "profile" && v == "phone" {
                        profile = DeviceProfile::RecycledPhone;
                    } else if k == "profile" && v == "pc" {
                        profile = DeviceProfile::Pc;
                    } else if k == "chain" && !v.is_empty() {
                        chain = v.to_string();
                    }
                }
            }
            let conf = recommended_bitcoin_conf(profile, &chain, None);
            let ct = Header::from_bytes(&b"Content-Type"[..], &b"text/plain; charset=utf-8"[..]).unwrap();
            let _ = req.respond(Response::from_string(conf).with_header(ct));
        }
        (Method::Post, "/api/phones") => {
            let body = read_body(&mut req);
            let parsed: Value = serde_json::from_str(&body).unwrap_or_default();
            let key = parsed["pubkey"].as_str().unwrap_or("");
            match add_paired_phone(&rt.own_keys_path, key) {
                Ok(keys) => respond_json(req, 200, json!({ "paired_phones": keys })),
                Err(e) => respond_json(req, 400, json!({ "error": e })),
            }
        }
        (Method::Delete, p) if p.starts_with("/api/phones/") => {
            let key = p.trim_start_matches("/api/phones/");
            match remove_paired_phone(&rt.own_keys_path, key) {
                Ok(keys) => respond_json(req, 200, json!({ "paired_phones": keys })),
                Err(e) => respond_json(req, 400, json!({ "error": e })),
            }
        }
        (Method::Post, "/api/verify-address") => {
            let body = read_body(&mut req);
            match serde_json::from_str::<VerifyAddressRequest>(&body) {
                Ok(vreq) => match derive_verified_address(&vreq, rt.cfg.pinned_pool_key.as_deref()) {
                    Ok(res) => respond_json(req, 200, serde_json::to_value(res).unwrap_or_default()),
                    Err(e) => respond_json(req, 400, json!({ "error": e })),
                },
                Err(e) => respond_json(req, 400, json!({ "error": format!("bad JSON: {e}") })),
            }
        }
        (Method::Post, "/api/cache-pin") => {
            let body = read_body(&mut req);
            let parsed: Value = serde_json::from_str(&body).unwrap_or_default();
            let txid = parsed["txid"].as_str().unwrap_or("").trim();
            let Some(rpc) = &rt.rpc else {
                respond_json(req, 503, json!({ "error": "bitcoind RPC not configured" }));
                return;
            };
            let cached = CachedLightBackend::new(rpc.clone(), rt.proof_cache.clone());
            if cached.pin_confirmed_tx(txid) {
                respond_json(
                    req,
                    200,
                    json!({ "pinned": true, "txid": txid, "proof_cache_count": rt.proof_cache.len() }),
                );
            } else {
                respond_json(
                    req,
                    404,
                    json!({ "pinned": false, "error": "txid not found or not yet confirmed on bitcoind" }),
                );
            }
        }
        _ => {
            respond_json(req, 404, json!({ "error": "not found" }));
        }
    }
}

fn read_body(req: &mut Request) -> String {
    let mut s = String::new();
    let _ = req.as_reader().take(64 * 1024).read_to_string(&mut s);
    s
}

fn respond_json(req: Request, code: u16, val: Value) {
    let ct = Header::from_bytes(&b"Content-Type"[..], &b"application/json; charset=utf-8"[..]).unwrap();
    let _ = req.respond(
        Response::from_string(val.to_string())
            .with_status_code(StatusCode(code))
            .with_header(ct),
    );
}

const DASHBOARD_HTML: &str = r##"<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>Bitaid Core</title>
<style>
  :root { --bg:#19191C; --card:#232327; --line:#34343A; --ink:#F5F4F1; --muted:#B4B1A9; --orange:#F7931A; --green:#2E7D32; --red:#D32F2F; }
  * { box-sizing:border-box; }
  body { margin:0; font-family:system-ui,-apple-system,Segoe UI,Roboto,sans-serif; background:var(--bg); color:var(--ink); padding:24px; max-width:960px; margin-inline:auto; }
  h1 { display:flex; align-items:center; gap:10px; font-size:24px; margin:0 0 6px; }
  .dot { width:10px; height:10px; border-radius:99px; display:inline-block; background:var(--muted); }
  .dot.ok { background:var(--green); }
  .dot.warn { background:var(--orange); }
  .grid { display:grid; grid-template-columns:repeat(auto-fit,minmax(290px,1fr)); gap:16px; margin-top:16px; }
  .card { background:var(--card); border:1px solid var(--line); border-radius:16px; padding:18px; }
  h2 { margin:0 0 8px; font-size:16px; color:var(--ink); }
  p, .muted { color:var(--muted); font-size:13px; line-height:1.45; margin:4px 0 10px; }
  pre, code { font-family:ui-monospace,SFMono-Regular,Consolas,monospace; font-size:12px; background:#141417; border:1px solid var(--line); border-radius:10px; padding:10px; overflow-x:auto; color:var(--ink); white-space:pre-wrap; word-break:break-all; }
  input, select { width:100%; background:#141417; color:var(--ink); border:1px solid var(--line); border-radius:10px; padding:9px 11px; margin:4px 0 10px; font-size:13px; }
  button { background:var(--orange); color:#19191C; border:0; border-radius:10px; padding:9px 14px; font-weight:700; cursor:pointer; font-size:13px; }
  button.sec { background:transparent; color:var(--ink); border:1px solid var(--line); font-weight:600; }
  button.danger { background:transparent; color:#ff7b7b; border:1px solid #6b2b2b; padding:5px 10px; font-size:12px; }
  .row { display:flex; justify-content:space-between; align-items:center; gap:8px; padding:6px 0; border-bottom:1px solid var(--line); font-size:13px; }
  .row:last-child { border-bottom:0; }
  .pill { background:#141417; border:1px solid var(--line); border-radius:99px; padding:3px 10px; font-size:12px; }
  .addr-hi { color:var(--orange); font-weight:700; }
  .warnbox { background:#3a2410; border:1px solid var(--orange); border-radius:10px; padding:10px; font-size:12px; color:#ffd7a8; margin-top:8px; }
</style>
</head>
<body>
  <h1><span style="color:var(--orange)">●</span> Bitaid Core <span id="statusPill" class="pill"><span id="statusDot" class="dot"></span> <span id="statusText">Loading…</span></span></h1>
  <p class="muted">Tier 1 home node — pruned Bitcoin Core + confirmation proof cache + paired phone owner budget + two-screen address check.</p>

  <div class="grid">
    <div class="card">
      <h2>1. Bitcoin Node</h2>
      <div class="row"><span>Chain</span><strong id="bChain">—</strong></div>
      <div class="row"><span>Blocks / Headers</span><strong id="bHeight">—</strong></div>
      <div class="row"><span>Sync progress</span><strong id="bProg">—</strong></div>
      <div class="row"><span>Pruned / Disk</span><strong id="bPrune">—</strong></div>
      <div class="row"><span>assumeutxo active</span><strong id="bUtxo">—</strong></div>
      <div class="row"><span>Cached confirmed proofs</span><strong id="proofCount">0</strong></div>
      <p class="muted">Pruned fallback: ProofCache + <code>getblockfrompeer</code> ready; Tor Electrum fallback staged (not yet wired).</p>
      <div id="bErr" class="warnbox" style="display:none"></div>
      <div style="margin-top:10px;display:flex;gap:8px;flex-wrap:wrap">
        <button class="sec" onclick="loadConf('pc')">PC bitcoin.conf (20 GB)</button>
        <button class="sec" onclick="loadConf('phone')">Recycled Phone conf (10 GB)</button>
      </div>
      <pre id="confOut" style="display:none;margin-top:10px"></pre>
    </div>

    <div class="card">
      <h2>2. Pair Your Phone</h2>
      <p>Copy or scan into the Bitaid phone app. Mainnet never includes wallet credentials here.</p>
      <pre id="pairingText">Loading…</pre>
      <div style="display:flex;gap:8px;margin-top:8px">
        <button onclick="copyPairing()">Copy pairing config</button>
        <button class="sec" onclick="refresh()">Refresh</button>
      </div>
      <p class="muted" style="margin-top:12px">Tier-2 stateless port: <span id="t2Addr">off</span> · <span id="t2Stats">—</span></p>
    </div>

    <div class="card">
      <h2>3. Paired Phones (Owner Budget)</h2>
      <p>Paste the 64-hex key from the phone app's <b>Settings → This phone's key</b> so your phone gets priority rate limits via <code>BITAID_OWN_KEYS_FILE</code>.</p>
      <input id="phoneKeyInput" placeholder="64-hex x-only public key">
      <button onclick="addPhone()">Register phone key</button>
      <div id="phoneList" style="margin-top:10px"></div>
    </div>

    <div class="card">
      <h2>4. Two-Screen Address Check</h2>
      <p>Derive the exact Taproot funding or bond address on Core and compare the first &amp; last 8 characters on your phone before signing.</p>
      <select id="vaKind"><option value="funding">Caller funding escrow</option><option value="bond">Responder / worker bond</option></select>
      <input id="vaWallet" placeholder="Wallet / cold x-only pubkey (64-hex)">
      <input id="vaScoped" placeholder="Scoped x-only pubkey (64-hex)">
      <input id="vaPool" placeholder="Oracle pool FROST pubkey (64-hex)">
      <input id="vaHeight" type="number" value="950000" placeholder="Fallback height">
      <select id="vaNet"><option value="signet">signet</option><option value="regtest">regtest</option><option value="testnet4">testnet4</option><option value="main">main</option></select>
      <button onclick="verifyAddr()">Derive &amp; verify address</button>
      <div id="vaOut" style="margin-top:10px"></div>
    </div>
  </div>

  <div class="grid">
    <div class="card">
      <h2>5. Backup Door Availability (Spec B.1)</h2>
      <p class="muted">Preferred signing and committee backup availability are shown separately. Unknown is never shown as available.</p>
      <div class="row"><span>Stall exit status</span><strong id="phOverall">Unknown (evidence missing)</strong></div>
      <div class="row"><span>Preferred door</span><span id="phPrefPill" class="pill">Unknown</span></div>
      <p class="muted" id="phPrefDetail">Preferred door evidence missing.</p>
      <div class="row"><span>Committee backup door</span><span id="phFallbackPill" class="pill">Unknown</span></div>
      <p class="muted" id="phFallbackDetail">Committee or chain evidence missing.</p>
      <div id="phRefreshWarn" class="warnbox" style="display:none"></div>
      <p class="muted" id="phRecoveryNote" style="margin-top:8px">Early cooperative withdrawal still requires the pool.</p>
    </div>

    <div class="card">
      <h2>6. Pool Health — Two-Door Spends (Spec B.1)</h2>
      <p class="muted">Confirmed eligible two-door spends by key generation, epoch, and purpose. Legacy, recovery, and unrelated spends are excluded. Empty sample means no data (never 0%).</p>
      <div id="phGenBox" style="margin-bottom:8px"></div>
      <div style="overflow-x:auto">
        <table style="width:100%;border-collapse:collapse;font-size:12px">
          <thead>
            <tr style="text-align:left;color:var(--muted);border-bottom:1px solid var(--line)">
              <th style="padding:4px 6px">Gen</th>
              <th style="padding:4px 6px">Epoch</th>
              <th style="padding:4px 6px">Purpose</th>
              <th style="padding:4px 6px">Pref</th>
              <th style="padding:4px 6px">Fallback</th>
              <th style="padding:4px 6px">Share</th>
            </tr>
          </thead>
          <tbody id="phRows">
            <tr><td colspan="6" class="muted" style="padding:8px 6px">No data — no confirmed two-door spends observed yet.</td></tr>
          </tbody>
        </table>
      </div>
      <ul id="phCaveats" class="muted" style="margin:10px 0 0;padding-left:18px;font-size:11px"></ul>
    </div>
  </div>

  <div class="card" style="margin-top:16px">
    <h2>Recycled Phone Safety &amp; Storage Checklist</h2>
    <p>• Keep <code>chainstate/</code> on internal flash (LevelDB random writes wear out cheap microSD cards); put <code>blocks/</code> and encrypted backups on microSD.</p>
    <p>• Hold battery around 80% max charge — if Android 10–12 has no charge limit, use a smart plug cycle (e.g. 2 h on, 4 h off) in a ventilated, non-flammable spot.</p>
    <p>• A fallback SIM keeps your Tor onion reachable during home power/router outages.</p>
  </div>

<script>
const code = new URLSearchParams(location.search).get('code') || '';
if (code && history.replaceState) {
  history.replaceState({}, '', '/');
}
const hdrs = code ? {'X-Bitaid-Code': code} : {};
async function api(path, opts={}) {
  opts.headers = Object.assign({}, hdrs, opts.headers || {});
  const r = await fetch(path, opts);
  return r.json();
}
async function refresh() {
  const s = await api('/api/status');
  const b = s.bitcoind || {};
  document.getElementById('statusDot').className = 'dot ' + (b.connected ? 'ok' : 'warn');
  document.getElementById('statusText').textContent = b.connected ? (b.chain + ' · #' + b.blocks) : 'bitcoind offline';
  document.getElementById('bChain').textContent = b.chain || '—';
  document.getElementById('bHeight').textContent = b.connected ? (b.blocks + ' / ' + b.headers) : '—';
  document.getElementById('bProg').textContent = b.connected ? ((b.verification_progress*100).toFixed(2) + '%') : '—';
  document.getElementById('bPrune').textContent = b.connected ? ((b.pruned ? 'yes (h ' + b.prune_height + ')' : 'full') + ' · ' + b.size_on_disk_mb + ' MB') : '—';
  document.getElementById('bUtxo').textContent = b.assumeutxo_active ? 'yes' : 'no';
  document.getElementById('proofCount').textContent = s.proof_cache_count || 0;
  const errEl = document.getElementById('bErr');
  if (b.error) { errEl.style.display='block'; errEl.textContent = b.error; } else { errEl.style.display='none'; }
  document.getElementById('pairingText').textContent = s.pairing_text || '';
  document.getElementById('t2Addr').textContent = s.tier2_addr || 'disabled';
  if (s.tier2_stats) {
    const t = s.tier2_stats;
    document.getElementById('t2Stats').textContent = 'served ' + t.served + ', shed ' + t.rate_limited;
  }
  if (s.pinned_pool_key && !document.getElementById('vaPool').value) {
    document.getElementById('vaPool').value = s.pinned_pool_key;
  }
  const list = document.getElementById('phoneList');
  list.innerHTML = '';
  (s.paired_phones || []).forEach(k => {
    const d = document.createElement('div');
    d.className = 'row';
    d.innerHTML = '<span style="font-family:monospace;font-size:11px">' + k.slice(0,16) + '…' + k.slice(-12) + '</span>' +
      '<button class="danger" onclick="delPhone(\'' + k + '\')">Remove</button>';
    list.appendChild(d);
  });
  refreshPoolHealth();
}
function doorLabel(v) {
  if (v === 'available') return 'Available';
  if (v === 'unavailable') return 'Unavailable';
  return 'Unknown';
}
function styleDoorPill(el, v) {
  el.textContent = doorLabel(v);
  if (v === 'available') { el.style.borderColor = 'var(--green)'; el.style.color = '#8ce89a'; }
  else if (v === 'unavailable') { el.style.borderColor = 'var(--red)'; el.style.color = '#ff8a8a'; }
  else { el.style.borderColor = 'var(--orange)'; el.style.color = '#ffd089'; }
}
async function refreshPoolHealth() {
  try {
    const ph = await api('/api/pool-health');
    const bd = ph.backup_doors || {};
    document.getElementById('phOverall').textContent = bd.stall_exit_label || 'Unknown (evidence missing)';
    styleDoorPill(document.getElementById('phPrefPill'), bd.preferred || 'unknown');
    document.getElementById('phPrefDetail').textContent = bd.preferred_detail || 'Preferred door evidence missing.';
    styleDoorPill(document.getElementById('phFallbackPill'), bd.fallback || 'unknown');
    document.getElementById('phFallbackDetail').textContent = bd.fallback_detail || 'Committee or chain evidence missing.';
    const warnEl = document.getElementById('phRefreshWarn');
    if (bd.needs_refresh_before_next_alert) {
      warnEl.style.display = 'block';
      warnEl.textContent = 'Committee backup lost quorum: refresh the output before the next alert. Ordinary incident eligibility remains intact.';
    } else if (bd.stall_exit_state === 'stall_exit_unbacked') {
      warnEl.style.display = 'block';
      warnEl.textContent = 'Stall exit unbacked: neither preferred signing nor the committee backup door is available.';
    } else {
      warnEl.style.display = 'none';
    }
    document.getElementById('phRecoveryNote').textContent = bd.recovery_note || 'Early cooperative withdrawal still requires the pool.';
    const genBox = document.getElementById('phGenBox');
    genBox.textContent = '';
    const gens = ph.generations || [];
    if (!ph.has_data || gens.length === 0) {
      const p = document.createElement('div');
      p.className = 'muted';
      p.textContent = 'Rolling fallback share: No data';
      genBox.appendChild(p);
    } else {
      gens.forEach(g => {
        const div = document.createElement('div');
        div.className = g.insurer_warning ? 'warnbox' : 'row';
        const pct = (typeof g.rolling_fallback_share === 'number') ? ((g.rolling_fallback_share * 100).toFixed(1) + '%') : 'No data';
        div.textContent = 'Gen ' + g.key_generation + ' · rolling fallback share: ' + pct + ' (n=' + g.sample_in_window + ', trend: ' + g.trend + ')' + (g.insurer_warning ? ' — Warning for insurers: elevated/rising fallback share' : '');
        genBox.appendChild(div);
      });
    }
    const tbody = document.getElementById('phRows');
    tbody.textContent = '';
    const rows = ph.rows || [];
    if (!ph.has_data || rows.length === 0) {
      const tr = document.createElement('tr');
      const td = document.createElement('td');
      td.colSpan = 6;
      td.className = 'muted';
      td.style.padding = '8px 6px';
      td.textContent = 'No data — no confirmed two-door spends observed yet.';
      tr.appendChild(td);
      tbody.appendChild(tr);
    } else {
      rows.forEach(r => {
        const tr = document.createElement('tr');
        const share = (typeof r.fallback_share === 'number') ? ((r.fallback_share * 100).toFixed(1) + '%') : 'No data';
        [r.key_generation, r.epoch, r.purpose, r.preferred, r.fallback, share].forEach(val => {
          const td = document.createElement('td');
          td.style.padding = '5px 6px';
          td.style.borderBottom = '1px solid var(--line)';
          td.textContent = String(val);
          tr.appendChild(td);
        });
        tbody.appendChild(tr);
      });
    }
    const cav = document.getElementById('phCaveats');
    cav.textContent = '';
    (ph.caveats || []).forEach(c => {
      const li = document.createElement('li');
      li.textContent = c;
      cav.appendChild(li);
    });
  } catch (_) {}
}
function copyPairing() {
  navigator.clipboard.writeText(document.getElementById('pairingText').textContent);
}
async function addPhone() {
  const k = document.getElementById('phoneKeyInput').value.trim();
  if (!k) return;
  const r = await api('/api/phones', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify({pubkey:k})});
  if (r.error) alert(r.error); else { document.getElementById('phoneKeyInput').value=''; refresh(); }
}
async function delPhone(k) {
  await api('/api/phones/' + k, {method:'DELETE'});
  refresh();
}
async function loadConf(profile) {
  const r = await fetch('/api/bitcoin-conf?profile=' + profile, {headers:hdrs});
  const el = document.getElementById('confOut');
  el.style.display = 'block';
  el.textContent = await r.text();
}
async function verifyAddr() {
  const payload = {
    kind: document.getElementById('vaKind').value,
    wallet_pubkey: document.getElementById('vaWallet').value.trim(),
    scoped_pubkey: document.getElementById('vaScoped').value.trim(),
    pool_pubkey: document.getElementById('vaPool').value.trim(),
    fallback_height: parseInt(document.getElementById('vaHeight').value, 10) || 950000,
    network: document.getElementById('vaNet').value
  };
  const r = await api('/api/verify-address', {method:'POST', headers:{'Content-Type':'application/json'}, body:JSON.stringify(payload)});
  const out = document.getElementById('vaOut');
  if (r.error) { out.innerHTML = '<div class="warnbox">' + r.error + '</div>'; return; }
  const mid = r.address.slice(8, -8);
  out.innerHTML = '<pre><span class="addr-hi">' + r.head8 + '</span>' + mid + '<span class="addr-hi">' + r.tail8 + '</span></pre>' +
    '<p class="muted">Pool fingerprint: <code>' + r.pool_fingerprint + '</code></p>' +
    (r.warning ? '<div class="warnbox">' + r.warning + '</div>' : '');
}
refresh();
setInterval(refresh, 10000);
</script>
</body>
</html>
"##;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn recommended_conf_sets_prune_and_flash_warning() {
        let pc = recommended_bitcoin_conf(DeviceProfile::Pc, "signet", None);
        assert!(pc.contains("prune=20000"));
        assert!(pc.contains("blocksonly=0"));
        assert!(pc.contains("signet=1"));

        let phone = recommended_bitcoin_conf(DeviceProfile::RecycledPhone, "main", Some("/mnt/sd/blocks"));
        assert!(phone.contains("prune=10000"));
        assert!(phone.contains("chainstate/"));
        assert!(phone.contains("blocksdir=/mnt/sd/blocks"));
        assert!(!phone.contains("signet=1"));
    }

    #[test]
    fn pairing_text_never_emits_wallet_on_mainnet() {
        let main_txt = format_pairing_text(
            "abc.onion:7477",
            "11".repeat(32).as_str(),
            "t1.onion:7477,t2.onion:7477",
            "900000:0000",
            "main",
            Some("http://u:p@xyz.onion:8332"),
        );
        assert!(!main_txt.contains("Wallet:"));

        let sig_txt = format_pairing_text(
            "abc.onion:7477",
            "11".repeat(32).as_str(),
            "t1.onion:7477,t2.onion:7477",
            "100:0000",
            "signet",
            Some("http://u:p@xyz.onion:38332"),
        );
        assert!(sig_txt.contains("Wallet: http://u:p@xyz.onion:38332"));
    }

    #[test]
    fn two_screen_address_derivation_and_pool_pin_check() {
        let secp = Secp256k1::new();
        let w = Keypair::new(&secp, &mut rand::thread_rng()).x_only_public_key().0.to_string();
        let s = Keypair::new(&secp, &mut rand::thread_rng()).x_only_public_key().0.to_string();
        let p = Keypair::new(&secp, &mut rand::thread_rng()).x_only_public_key().0.to_string();
        let evil_p = Keypair::new(&secp, &mut rand::thread_rng()).x_only_public_key().0.to_string();

        let req = VerifyAddressRequest {
            kind: "funding".into(),
            wallet_pubkey: w.clone(),
            scoped_pubkey: s.clone(),
            pool_pubkey: p.clone(),
            fallback_height: 950_000,
            network: "signet".into(),
        };
        let ok = derive_verified_address(&req, Some(&p)).unwrap();
        assert!(ok.address.starts_with("tb1p"));
        assert_eq!(ok.pool_key_matches_pinned, Some(true));
        assert!(ok.warning.is_none());

        let bad = derive_verified_address(&req, Some(&evil_p)).unwrap();
        assert_eq!(bad.pool_key_matches_pinned, Some(false));
        assert!(bad.warning.unwrap().contains("POOL KEY MISMATCH"));
    }

    #[test]
    fn paired_phones_roundtrip_and_ct_eq() {
        let dir = std::env::temp_dir().join(format!(
            "bitaid_core_app_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let path = dir.join("own_keys.txt");
        let k1 = "aa".repeat(32);
        let k2 = "bb".repeat(32);
        assert!(add_paired_phone(&path, "not-hex").is_err());
        let after1 = add_paired_phone(&path, &k1).unwrap();
        assert_eq!(after1, vec![k1.clone()]);
        let after2 = add_paired_phone(&path, &k2).unwrap();
        assert_eq!(after2, vec![k1.clone(), k2.clone()]);
        let after_del = remove_paired_phone(&path, &k1).unwrap();
        assert_eq!(after_del, vec![k2]);
        assert!(ct_eq("ABCD1234", "ABCD1234"));
        assert!(!ct_eq("ABCD1234", "ABCD1235"));
        let _ = fs::remove_dir_all(&dir);
    }

    #[test]
    fn auth_blocks_csrf_dns_rebinding_and_query_post() {
        // Loopback Host checks (DNS rebinding guard)
        assert!(check_host_and_origin(7490, true, Some("127.0.0.1:7490"), None).is_ok());
        assert!(check_host_and_origin(7490, true, Some("localhost:7490"), Some("http://localhost:7490")).is_ok());
        assert!(check_host_and_origin(7490, true, Some("evil.com:7490"), None).is_err());
        assert!(check_host_and_origin(7490, true, None, None).is_err());
        // Cross-origin CSRF guard
        assert!(check_host_and_origin(7490, true, Some("127.0.0.1:7490"), Some("https://evil.com")).is_err());
        assert!(check_host_and_origin(7490, true, Some("127.0.0.1:7490"), Some("http://evil.com:7490")).is_err());

        // Per-run secret enforcement: query param only on GET /, never on POST/DELETE or /api/*
        let sec = "ABCDEFGH23456789";
        assert!(check_request_auth(sec, &Method::Get, "/", "/?code=ABCDEFGH23456789", None));
        assert!(!check_request_auth(sec, &Method::Get, "/", "/", None));
        assert!(!check_request_auth(sec, &Method::Get, "/api/status", "/api/status?code=ABCDEFGH23456789", None));
        assert!(!check_request_auth(sec, &Method::Post, "/api/phones", "/api/phones?code=ABCDEFGH23456789", None));
        assert!(!check_request_auth(sec, &Method::Delete, "/api/phones/aa", "/api/phones/aa?code=ABCDEFGH23456789", None));
        assert!(check_request_auth(sec, &Method::Post, "/api/phones", "/api/phones", Some(sec)));
    }

    #[test]
    fn pool_health_empty_dir_returns_unknown_and_no_data() {
        let dir = std::env::temp_dir().join(format!(
            "bitaid_core_app_ph_test_{}_{}",
            std::process::id(),
            rand::random::<u64>()
        ));
        let _ = fs::create_dir_all(&dir);
        let rep = crate::pool_health::load_report_from_dir(&dir, None, None, None);
        assert!(!rep.has_data);
        assert_eq!(rep.total_spends, 0);
        assert!(rep.rows.is_empty());
        assert_eq!(rep.backup_doors.preferred, crate::pool_health::DoorAvailability::Unknown);
        assert_eq!(rep.backup_doors.fallback, crate::pool_health::DoorAvailability::Unknown);
        assert_eq!(rep.backup_doors.stall_exit_state, "unknown");
        let _ = fs::remove_dir_all(&dir);
    }
}
