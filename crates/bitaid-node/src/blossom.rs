//! Evidence storage on Blossom-compatible servers (Specification §8.1; Blossom BUD-01/BUD-02).
//!
//! Blobs are addressed by their SHA-256 and served over plain HTTP, with range requests for slices.
//! An upload carries a Nostr authorisation event (kind 24242, `t=upload`, the blob's hash in `x`, an
//! expiration). A Bitaid archivist accepts an upload only if it also names a live case (`c`) and the
//! uploader is a party to it: BCAEN stores only evidence tied to a bonded, live incident. Footage is
//! encrypted before upload, so the archivist holds ciphertext it cannot read.
use crate::nostr::{kind, now, Event};
use crate::wire::{b64, unb64};
use bitaid_core::hashes::{sha256, tagged};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::io::Read;
use std::path::PathBuf;
use std::sync::{Arc, Mutex};

pub const SLICE: usize = 4096;
/// Standard encrypted evidence chunk size for BCAEN streaming uploads (256 KiB; §8.1).
pub const EVIDENCE_CHUNK: usize = 256 * 1024;

/// Binary Merkle root over an ordered list of 32-byte SHA-256 hashes (odd nodes duplicated).
pub fn merkle_root_hashes(hashes: &[[u8; 32]]) -> [u8; 32] {
    if hashes.is_empty() {
        return sha256(b"");
    }
    let mut level: Vec<[u8; 32]> = hashes.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|p| {
                let mut b = Vec::with_capacity(64);
                b.extend_from_slice(&p[0]);
                b.extend_from_slice(p.get(1).unwrap_or(&p[0]));
                sha256(&b)
            })
            .collect();
    }
    level[0]
}

/// Merkle root over the SHA-256 of each 4 KiB slice (§8.1): lets a prober check one slice against
/// the anchored root without fetching the blob.
pub fn slice_root(blob: &[u8]) -> [u8; 32] {
    let leaves: Vec<[u8; 32]> = blob.chunks(SLICE).map(sha256).collect();
    merkle_root_hashes(&leaves)
}

/// Which uploaders may store evidence for which case. The archivist fills it from the alerts and
/// rosters it sees on the relays.
#[derive(Clone, Default)]
pub struct Policy(Arc<Mutex<HashMap<String, HashSet<String>>>>, Arc<Mutex<Option<Keypair>>>);

impl Policy {
    /// The archive answers a party that asks with a receipt under this key.
    pub fn sign_with(&self, keys: Keypair) {
        *self.1.lock().unwrap() = Some(keys);
    }
    pub fn allow(&self, case_id: &str, uploader: &str) {
        self.0
            .lock()
            .unwrap()
            .entry(case_id.into())
            .or_default()
            .insert(uploader.into());
    }
    pub fn permits(&self, case_id: &str, uploader: &str) -> bool {
        self.0
            .lock()
            .unwrap()
            .get(case_id)
            .map(|s| s.contains(uploader))
            .unwrap_or(false)
    }
}

pub struct Server {
    pub url: String,
    pub policy: Policy,
    pub stored: Arc<Mutex<u64>>,
    pub refused: Arc<Mutex<u64>>,
}

fn header(req: &tiny_http::Request, name: &str) -> Option<String> {
    req.headers()
        .iter()
        .find(|h| h.field.as_str().as_str().eq_ignore_ascii_case(name))
        .map(|h| h.value.as_str().to_string())
}

/// What an archive signs in a receipt: it holds these blobs, uploaded by `uploader` for the case, each with the
/// size and the slice root it computed from the bytes itself. Footage that nobody can fetch any more excuses its
/// uploader only with receipts of a majority of the committee, so naming blobs that were never uploaded is
/// worth nothing (§3.6). And a node that keeps the case proves slices against that root: under a root of the
/// uploader's own making, only those it gave other bytes to could prove anything (Neon, 30 December).
pub fn receipt_digest(case: &str, uploader: &str, blobs: &[(String, u64)], roots: &[String]) -> [u8; 32] {
    let l: Vec<String> = blobs.iter().zip(roots).map(|((h, n), r)| format!("{h}:{n}:{r}")).collect();
    tagged("Bitaid/archive-receipt/v2", format!("{case}/{uploader}/{}", l.join("/")).as_bytes())
}

/// The largest blob a receipt covers: a sealed chunk. What takes for ever to fetch must not pass for lost.
pub const RECEIPT_BLOB: u64 = EVIDENCE_CHUNK as u64 + 1024;

/// Where an archivist keeps an anchored message, or the list behind an anchor.
pub fn event_file(id: &str) -> String {
    format!("ev-{id}")
}
/// About as much as one answer carries.
const EVENTS_BYTES: usize = 8 << 20;

/// Reads anchored messages and lists by id from an archivist. Nothing of them is taken on trust.
pub fn fetch_events(server: &str, ids: &[&String]) -> Result<Vec<Event>, String> {
    let server = &crate::local_url(server);
    let body = ids.iter().map(|x| x.as_str()).collect::<Vec<_>>().join("\n");
    let resp = crate::http_for(server)
        .put(&format!("{server}/events"))
        .timeout(std::time::Duration::from_secs(if server.contains(".onion") { 90 } else { 20 }))
        .send_bytes(body.as_bytes())
        .map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    resp.into_reader().take(2 * EVENTS_BYTES as u64).read_to_end(&mut b).map_err(|e| e.to_string())?;
    Ok(b.split(|x| *x == b'\n').filter_map(|l| serde_json::from_slice(l).ok()).collect())
}

/// The file that says that this archive took a blob from this uploader for this case. Its name is no blob's.
fn taken(case: &str, uploader: &str, hash: &str) -> String {
    format!("from-{}", hex::encode(sha256(format!("{case}/{uploader}/{hash}").as_bytes())))
}

/// How many different archives of `from` signed a valid receipt.
pub fn receipts(case: &str, uploader: &str, blobs: &[(String, u64)], roots: &[String], given: &[(String, String)], from: &[String]) -> usize {
    if blobs.is_empty() || blobs.len() != roots.len() {
        return 0;
    }
    let d = Message::from_digest(receipt_digest(case, uploader, blobs, roots));
    let good = |k: &str, g: &str| {
        let (k, g) = (crate::wire::xonly(k)?, schnorr::Signature::from_slice(&hex::decode(g).ok()?).ok()?);
        Secp256k1::verification_only().verify_schnorr(&g, &d, &k).ok()
    };
    let who: HashSet<&String> = given.iter().filter(|(k, g)| from.contains(k) && good(k, g).is_some()).map(|x| &x.0).collect();
    who.len()
}

/// A receipt for the blobs named in `body`, one hash a line, if every one of them is here and came from the
/// party that asks: another party's upload is no footage of its own.
fn receipt(dir: &std::path::Path, policy: &Policy, auth: Option<String>, body: &[u8]) -> Result<String, String> {
    let (case, who) = check_auth(auth, &hex::encode(sha256(body)), policy)?;
    let keys = policy.1.lock().unwrap().ok_or("this archive gives no receipts")?;
    let hashes: Vec<String> = std::str::from_utf8(body).map_err(|_| "not a list")?.lines().map(String::from).collect();
    let hex64 = |h: &String| h.len() == 64 && h.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c));
    // (the slice root was written down when the blob came in, from its bytes)
    let held = |h: &String| -> Option<((String, u64), String)> {
        let root = hex64(h).then(|| std::fs::read_to_string(dir.join(taken(&case, &who, h))).ok())?.filter(hex64)?;
        let n = dir.join(h).metadata().ok()?.len();
        (n > 0 && n <= RECEIPT_BLOB).then(|| ((h.clone(), n), root))
    };
    let (blobs, roots): (Vec<_>, Vec<_>) = hashes.iter().map(held).collect::<Option<Vec<_>>>().unwrap_or_default().into_iter().unzip();
    if blobs.is_empty() {
        return Err("not all of it is here, from you and in chunks".into());
    }
    let g = Secp256k1::new().sign_schnorr(&Message::from_digest(receipt_digest(&case, &who, &blobs, &roots)), &keys);
    // (tests) BITAID_TEST_LOSE_FOOTAGE: the archive signs for it and then loses it
    if crate::config::var("BITAID_TEST_LOSE_FOOTAGE").is_ok() {
        hashes.iter().for_each(|h| std::fs::remove_file(dir.join(h)).unwrap_or(()));
    }
    Ok(hex::encode(g.serialize()))
}

/// The case and the uploader of a valid authorization for `hash`.
fn check_auth(auth: Option<String>, hash: &str, policy: &Policy) -> Result<(String, String), String> {
    let a = auth.ok_or("missing authorization")?;
    let ev = a
        .strip_prefix("Nostr ")
        .ok_or("authorization is not Nostr")?;
    let ev: Event =
        serde_json::from_slice(&unb64(ev.trim()).ok_or("bad base64")?).map_err(|_| "bad event")?;
    if !ev.verify() || ev.kind != kind::BLOSSOM_AUTH {
        return Err("invalid authorization event".into());
    }
    if ev.tag("t") != Some("upload") {
        return Err("not an upload authorization".into());
    }
    if !ev.tag_values("x").any(|x| x == hash) {
        return Err("authorization does not name this blob".into());
    }
    let exp: u64 = ev
        .tag("expiration")
        .and_then(|s| s.parse().ok())
        .ok_or("no expiration")?;
    if exp < now() {
        return Err("authorization expired".into());
    }
    let case = ev.tag("c").ok_or("no case named")?;
    if !policy.permits(case, &ev.pubkey) {
        return Err("uploader is not a party to a live case".into());
    }
    Ok((case.to_string(), ev.pubkey.clone()))
}

/// Serves blobs from `dir` on `addr` in a background thread.
pub fn spawn(addr: &str, dir: PathBuf, policy: Policy) -> std::io::Result<Server> {
    std::fs::create_dir_all(&dir)?;
    let srv = tiny_http::Server::http(addr).map_err(|e| std::io::Error::other(e.to_string()))?;
    let url = format!("http://{}", srv.server_addr().to_ip().unwrap());
    let (stored, refused) = (Arc::new(Mutex::new(0u64)), Arc::new(Mutex::new(0u64)));
    let (s2, r2, p2) = (stored.clone(), refused.clone(), policy.clone());
    std::thread::spawn(move || {
        for req in srv.incoming_requests() {
            // one thread per request, so a slow client never holds up the others
            let (dir, s2, r2, p2) = (dir.clone(), s2.clone(), r2.clone(), p2.clone());
            std::thread::spawn(move || serve(req, &dir, &s2, &r2, &p2));
        }
    });
    Ok(Server {
        url,
        policy,
        stored,
        refused,
    })
}

fn serve(
    mut req: tiny_http::Request,
    dir: &std::path::Path,
    s2: &Arc<Mutex<u64>>,
    r2: &Arc<Mutex<u64>>,
    p2: &Policy,
) {
    {
        {
            let path = req.url().trim_start_matches('/').to_string();
            let resp = match req.method() {
                tiny_http::Method::Put if path == "upload" => {
                    let mut body = Vec::new();
                    let _ = req.as_reader().read_to_end(&mut body);
                    let hash = hex::encode(sha256(&body));
                    match check_auth(header(&req, "authorization"), &hash, p2) {
                        Ok((case, who)) => {
                            let _ = std::fs::write(dir.join(&hash), &body);
                            let _ = std::fs::write(dir.join(taken(&case, &who, &hash)), hex::encode(slice_root(&body)));
                            *s2.lock().unwrap() += 1;
                            let d = json!({"sha256": hash, "size": body.len(), "type": "application/octet-stream", "uploaded": now()});
                            tiny_http::Response::from_string(d.to_string()).with_status_code(200)
                        }
                        Err(e) => {
                            *r2.lock().unwrap() += 1;
                            tiny_http::Response::from_string(e).with_status_code(401)
                        }
                    }
                }
                tiny_http::Method::Put if path == "receipt" => {
                    let mut body = Vec::new();
                    let _ = req.as_reader().take(1 << 20).read_to_end(&mut body);
                    match receipt(dir, p2, header(&req, "authorization"), &body) {
                        Ok(g) => tiny_http::Response::from_string(json!({ "receipt": g }).to_string()).with_status_code(200),
                        Err(e) => tiny_http::Response::from_string(e).with_status_code(401),
                    }
                }
                // anchored messages and the lists behind anchors, asked for by id, one a line (`Node::fill_gaps`).
                // What does not fit is left out: it is asked for again, by itself if need be
                tiny_http::Method::Put if path == "events" => {
                    let mut body = String::new();
                    let _ = req.as_reader().take(1 << 17).read_to_string(&mut body);
                    let mut out: Vec<u8> = vec![];
                    for id in body.lines().filter(|c| c.len() == 64 && c.bytes().all(|x| x.is_ascii_hexdigit())).take(1_024) {
                        let f = dir.join(event_file(id));
                        let n = f.metadata().map_or(0, |m| m.len() as usize);
                        if n > 0 && (out.is_empty() || out.len() + n <= EVENTS_BYTES) {
                            out.extend(std::fs::read(f).unwrap_or_default());
                        }
                    }
                    tiny_http::Response::from_data(out).with_status_code(200)
                }
                // a case's log (§8): the signed messages of the case, as this archivist read them
                // the cases this archivist holds a log for, one id per line
                tiny_http::Method::Get if path == "log" => {
                    let mut out = String::new();
                    for f in std::fs::read_dir(dir).into_iter().flatten().flatten() {
                        if let Some(c) = f.file_name().to_str().and_then(|n| n.strip_prefix("log-")) {
                            out.push_str(c);
                            out.push('\n');
                        }
                    }
                    tiny_http::Response::from_data(out.into_bytes()).with_status_code(200)
                }
                tiny_http::Method::Get if path.starts_with("log/") => {
                    let c = &path[4..];
                    match (c.len() == 64 && c.chars().all(|x| x.is_ascii_hexdigit()))
                        .then(|| std::fs::read(dir.join(format!("log-{c}"))).ok())
                        .flatten()
                    {
                        Some(b) => tiny_http::Response::from_data(b).with_status_code(200),
                        None => tiny_http::Response::from_string("not found").with_status_code(404),
                    }
                }
                tiny_http::Method::Get | tiny_http::Method::Head => {
                    let h: String = path.chars().take(64).collect();
                    if h.len() != 64 || !h.chars().all(|c| c.is_ascii_hexdigit()) {
                        tiny_http::Response::from_string("not found").with_status_code(404)
                    } else {
                        match std::fs::read(dir.join(&h)) {
                            Ok(b) => {
                                let (lo, hi) = header(&req, "range")
                                    .and_then(|r| {
                                        let r = r.strip_prefix("bytes=")?;
                                        let (a, b) = r.split_once('-')?;
                                        Some((a.parse::<usize>().ok()?, b.parse::<usize>().ok()?))
                                    })
                                    .map(|(a, z)| (a.min(b.len()), (z + 1).min(b.len())))
                                    .unwrap_or((0, b.len()));
                                let code = if (lo, hi) == (0, b.len()) { 200 } else { 206 };
                                tiny_http::Response::from_data(b[lo..hi].to_vec())
                                    .with_status_code(code)
                            }
                            Err(_) => {
                                tiny_http::Response::from_string("not found").with_status_code(404)
                            }
                        }
                    }
                }
                _ => tiny_http::Response::from_string("not supported").with_status_code(405),
            };
            // one request per connection: no client ever waits behind a kept-alive connection
            let resp = resp.with_header(
                tiny_http::Header::from_bytes(&b"Connection"[..], &b"close"[..]).unwrap(),
            );
            let _ = req.respond(resp);
        }
    }
}

/// The BUD-02 authorisation header for uploading `blob` as evidence of `case_id`.
pub fn auth_header(keys: &Keypair, case_id: &str, blob_hash: &str) -> String {
    let ev = Event::new(
        keys,
        kind::BLOSSOM_AUTH,
        vec![
            vec!["t".into(), "upload".into()],
            vec!["x".into(), blob_hash.into()],
            vec!["expiration".into(), (now() + 300).to_string()],
            vec!["c".into(), case_id.into()],
        ],
        "Bitaid evidence upload".into(),
    );
    format!(
        "Nostr {}",
        b64(serde_json::to_string(&ev).unwrap().as_bytes())
    )
}

/// Uploads; returns the blob hash the server confirmed.
pub fn upload(server: &str, keys: &Keypair, case_id: &str, blob: &[u8]) -> Result<String, String> {
    let server = &crate::local_url(server);
    let hash = hex::encode(sha256(blob));
    let r = crate::http_for(server)
        .put(&format!("{server}/upload"))
        .set("Authorization", &auth_header(keys, case_id, &hash))
        .send_bytes(blob);
    match r {
        Ok(resp) => {
            let v: serde_json::Value =
                serde_json::from_str(&resp.into_string().map_err(|e| e.to_string())?)
                    .map_err(|e| e.to_string())?;
            if v["sha256"] == hash {
                Ok(hash)
            } else {
                Err("server stored a different hash".into())
            }
        }
        Err(ureq::Error::Status(code, resp)) => Err(format!(
            "{code}: {}",
            resp.into_string().unwrap_or_default()
        )),
        Err(e) => Err(e.to_string()),
    }
}

/// Asks an archive for its receipt for blobs uploaded there.
pub fn ask_receipt(server: &str, keys: &Keypair, case_id: &str, hashes: &[String]) -> Result<String, String> {
    let server = &crate::local_url(server);
    let body = hashes.join("\n");
    let r = crate::http_for(server)
        .put(&format!("{server}/receipt"))
        .set("Authorization", &auth_header(keys, case_id, &hex::encode(sha256(body.as_bytes()))))
        .send_bytes(body.as_bytes())
        .map_err(|e| e.to_string())?;
    let v: serde_json::Value = serde_json::from_str(&r.into_string().map_err(|e| e.to_string())?).map_err(|e| e.to_string())?;
    v["receipt"].as_str().map(String::from).ok_or_else(|| "no receipt".into())
}

/// Fetches a blob and checks it against its hash.
pub fn fetch(server: &str, hash: &str) -> Result<Vec<u8>, String> {
    let server = &crate::local_url(server);
    let resp = crate::http_for(server)
        .get(&format!("{server}/{hash}"))
        .timeout(std::time::Duration::from_secs(
            if server.contains(".onion") { 90 } else { 20 },
        ))
        .call()
        .map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    resp.into_reader()
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    if hex::encode(sha256(&b)) != hash {
        return Err("blob does not match its hash".into());
    }
    Ok(b)
}

/// Fetches one 4 KiB slice by range request.
pub fn fetch_slice(server: &str, hash: &str, i: usize) -> Result<Vec<u8>, String> {
    let server = &crate::local_url(server);
    let resp = crate::http_for(server)
        .get(&format!("{server}/{hash}"))
        .set(
            "Range",
            &format!("bytes={}-{}", i * SLICE, (i + 1) * SLICE - 1),
        )
        .call()
        .map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    resp.into_reader()
        .read_to_end(&mut b)
        .map_err(|e| e.to_string())?;
    Ok(b)
}

/// Encrypts one evidence chunk with `evidence_key` and AAD `"{case_id}/{chunk_idx}"`.
pub fn seal_chunk(
    evidence_key: &[u8; 32],
    case_id: &str,
    chunk_idx: usize,
    chunk: &[u8],
) -> Vec<u8> {
    crate::wire::encrypt(evidence_key, format!("{case_id}/{chunk_idx}").as_bytes(), chunk)
}

/// Encrypts footage with the case's evidence key and cuts it into blobs of `chunk` bytes.
pub fn seal_footage(
    evidence_key: &[u8; 32],
    case_id: &str,
    footage: &[u8],
    chunk: usize,
) -> Vec<Vec<u8>> {
    footage
        .chunks(chunk)
        .enumerate()
        .map(|(i, c)| seal_chunk(evidence_key, case_id, i, c))
        .collect()
}

/// Result returned when finalizing a live streaming BCAEN upload for a case.
#[derive(Clone, Debug, Default)]
pub struct StreamedEvidenceSummary {
    pub blobs: Vec<(String, u64)>,
    pub slice_roots: Vec<String>,
    pub archivists: Vec<String>,
    pub merkle_root: String,
    pub total_chunks: usize,
    pub segments_uploaded: usize,
    pub clips: Vec<crate::wire::EvidenceClip>,
}

/// A sealed chunk waiting for upload. The ciphertext lives in a spool file on disk, never in memory:
/// on a weak link minutes of 2.5 Mbit/s video pile up (~19 MB a minute), and a phone kills the whole
/// process, node included, once that sits in RAM.
#[derive(Clone, Debug)]
struct PendingChunk {
    spool: std::path::PathBuf,
    len: u64,
    hash_hex: String,
    slice_root_hex: String,
}

enum StreamerMsg {
    Segment {
        path: String,
        camera: String,
        stream_id: String,
        auto_rollover: bool,
        sha256: String,
        start_secs: u64,
        end_secs: u64,
    },
    FlushAndStop(std::sync::mpsc::Sender<StreamedEvidenceSummary>),
}

/// Background streaming BCAEN uploader (§8): accepts finalized local `.mp4` segments while the case
/// is running, encrypts them into 256 KiB chunks under `evidence_key`, uploads each chunk to the
/// case's Blossom archivist(s) with backoff retry/resume, and anchors a Merkle root over all chunk
/// hashes at close. Local files remain untouched on disk as fallback when the link is weak.
pub struct EvidenceStreamer {
    tx: std::sync::mpsc::Sender<StreamerMsg>,
    queued_segments: usize,
}

impl EvidenceStreamer {
    pub fn spawn(
        node_name: String,
        case_id: String,
        evidence_key: [u8; 32],
        keys: Keypair,
        archivists: Vec<String>,
    ) -> Self {
        let (tx, rx) = std::sync::mpsc::channel::<StreamerMsg>();
        std::thread::spawn(move || {
            let mut next_chunk_idx = 0usize;
            let mut pending: std::collections::VecDeque<PendingChunk> = std::collections::VecDeque::new();
            // All sealed chunk hashes in order (uploaded + still pending): anchored as merkle_root + count
            // so chunks uploaded after close (or handed over from the phone) verify against the commitment.
            let mut all_sealed_hashes: Vec<[u8; 32]> = Vec::new();
            let mut uploaded_count = 0usize;
            let mut blobs: Vec<(String, u64)> = Vec::new();
            let mut slice_roots: Vec<String> = Vec::new();
            let mut ok_archivists: HashSet<String> = HashSet::new();
            let mut segments_uploaded = 0usize;
            let mut clips: Vec<crate::wire::EvidenceClip> = Vec::new();
            let mut backoff_secs = 1u64;
            let mut next_retry_at = std::time::Instant::now();
            let mut rate_window_start = std::time::Instant::now();
            let mut rate_window_bytes = 0u64;
            let mut flush_reply: Option<std::sync::mpsc::Sender<StreamedEvidenceSummary>> = None;
            let mut flush_deadline: Option<std::time::Instant> = None;
            let mut post_close_deadline: Option<std::time::Instant> = None;

            let emit_status = |up: usize, pend: usize, segs: usize, all_hashes: &[[u8; 32]]| {
                let root = if all_hashes.is_empty() {
                    String::new()
                } else {
                    hex::encode(merkle_root_hashes(all_hashes))
                };
                crate::events::emit(crate::events::Event::EvidenceUploadStatus {
                    node: node_name.clone(),
                    case: case_id.clone(),
                    chunks_uploaded: up,
                    chunks_pending: pend,
                    segments_uploaded: segs,
                    merkle_root: root,
                });
            };

            loop {
                // Drain any newly queued segments without blocking if work is pending.
                let wait = if !pending.is_empty() {
                    std::time::Duration::from_millis(200)
                } else {
                    std::time::Duration::from_millis(500)
                };
                match rx.recv_timeout(wait) {
                    Ok(StreamerMsg::Segment {
                        path,
                        camera,
                        stream_id,
                        auto_rollover,
                        sha256: seg_sha256,
                        start_secs,
                        end_secs,
                    }) => {
                        // read 256 KiB at a time, seal, and spool the ciphertext next to the segment
                        const MAX_PROBE_BYTES: usize = 16 * 1024 * 1024;
                        let spool_dir = std::path::PathBuf::from(format!("{path}.bcaen"));
                        let res = (|| -> std::io::Result<(u64, usize, Option<u64>)> {
                            use std::io::Read;
                            std::fs::create_dir_all(&spool_dir)?;
                            let mut f = std::fs::File::open(&path)?;
                            let mut buf = vec![0u8; EVIDENCE_CHUNK];
                            let mut probe: Vec<u8> = Vec::new();
                            let mut probe_ok = true;
                            let (mut total, mut n_chunks) = (0u64, 0usize);
                            loop {
                                let mut filled = 0;
                                while filled < buf.len() {
                                    let k = f.read(&mut buf[filled..])?;
                                    if k == 0 {
                                        break;
                                    }
                                    filled += k;
                                }
                                if filled == 0 {
                                    break;
                                }
                                if probe_ok {
                                    if probe.len().saturating_add(filled) <= MAX_PROBE_BYTES {
                                        probe.extend_from_slice(&buf[..filled]);
                                    } else {
                                        probe.clear();
                                        probe_ok = false;
                                    }
                                }
                                let blob = seal_chunk(&evidence_key, &case_id, next_chunk_idx, &buf[..filled]);
                                let h = sha256(&blob);
                                let spool = spool_dir.join(format!("{next_chunk_idx:06}"));
                                std::fs::write(&spool, &blob)?;
                                all_sealed_hashes.push(h);
                                pending.push_back(PendingChunk {
                                    spool,
                                    len: blob.len() as u64,
                                    hash_hex: hex::encode(h),
                                    slice_root_hex: hex::encode(slice_root(&blob)),
                                });
                                next_chunk_idx += 1;
                                total += filled as u64;
                                n_chunks += 1;
                                if filled < buf.len() {
                                    break;
                                }
                            }
                            let video_secs = if probe_ok {
                                bitaid_core::packages::mp4_duration_secs(&probe)
                            } else {
                                None
                            };
                            Ok((total, n_chunks, video_secs))
                        })();
                        match res {
                            Ok((total, n_chunks, video_secs)) if n_chunks > 0 => {
                                segments_uploaded += 1;
                                let mut checked_end = end_secs.max(start_secs);
                                if let Some(vs) = video_secs {
                                    if let Err(e) = bitaid_core::packages::check_clip_duration(start_secs, checked_end, vs) {
                                        crate::say!("[{node_name}] BCAEN {camera} clip duration mismatch ({e}); clamping to container length {vs}s");
                                        checked_end = start_secs.saturating_add(vs);
                                    }
                                }
                                if !seg_sha256.is_empty() {
                                    clips.push(crate::wire::EvidenceClip {
                                        clip_id: seg_sha256,
                                        camera: camera.clone(),
                                        stream_id,
                                        auto_rollover,
                                        start_secs,
                                        end_secs: checked_end,
                                    });
                                }
                                crate::say!(
                                    "[{node_name}] BCAEN queued {camera} segment ({} KiB, {} pending chunks)",
                                    total / 1024,
                                    pending.len()
                                );
                                emit_status(uploaded_count, pending.len(), segments_uploaded, &all_sealed_hashes);
                            }
                            Ok(_) => {}
                            Err(e) => {
                                crate::say!("[{node_name}] BCAEN could not read or spool {path}: {e}");
                            }
                        }
                    }
                    Ok(StreamerMsg::FlushAndStop(reply)) => {
                        flush_reply = Some(reply);
                        flush_deadline = Some(std::time::Instant::now() + std::time::Duration::from_secs(30));
                    }
                    Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                    Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                        if pending.is_empty() || post_close_deadline.is_none() {
                            break;
                        }
                        // recv_timeout returns at once on a closed channel: wait here instead, or the
                        // post-close drain spins a core while it backs off on a weak link
                        std::thread::sleep(wait);
                    }
                }

                // Upload next pending chunk if retry timer allows.
                if let Some(front) = pending.front() {
                    if std::time::Instant::now() >= next_retry_at && !archivists.is_empty() {
                        let mut any_ok = false;
                        let blob = match std::fs::read(&front.spool) {
                            Ok(b) => b,
                            Err(e) => {
                                crate::say!("[{node_name}] BCAEN spool {} unreadable ({e}); skipped", front.spool.display());
                                pending.pop_front();
                                continue;
                            }
                        };
                        for url in &archivists {
                            match upload(url, &keys, &case_id, &blob) {
                                Ok(_) => {
                                    any_ok = true;
                                    ok_archivists.insert(url.clone());
                                }
                                Err(e) => {
                                    crate::say!(
                                        "[{node_name}] BCAEN chunk {} to {url} failed ({e}); will retry",
                                        &front.hash_hex[..12.min(front.hash_hex.len())]
                                    );
                                }
                            }
                        }
                        if any_ok {
                            rate_window_bytes += blob.len() as u64;
                            let done = pending.pop_front().unwrap();
                            let _ = std::fs::remove_file(&done.spool);
                            if let Some(d) = done.spool.parent() {
                                let _ = std::fs::remove_dir(d); // only once empty
                            }
                            uploaded_count += 1;
                            blobs.push((done.hash_hex, done.len));
                            slice_roots.push(done.slice_root_hex);
                            backoff_secs = 1;
                            emit_status(uploaded_count, pending.len(), segments_uploaded, &all_sealed_hashes);
                        } else {
                            next_retry_at = std::time::Instant::now() + std::time::Duration::from_secs(backoff_secs);
                            backoff_secs = (backoff_secs * 2).min(15);
                        }
                    }
                }

                // Log measured BCAEN upload rate & backlog every 60 s while active.
                if rate_window_start.elapsed() >= std::time::Duration::from_secs(60) {
                    let secs = rate_window_start.elapsed().as_secs_f64().max(1.0);
                    let kbps = ((rate_window_bytes as f64) * 8.0 / 1000.0) / secs;
                    if rate_window_bytes > 0 || !pending.is_empty() {
                        crate::say!(
                            "[{node_name}] BCAEN upload {kbps:.0} kbps, backlog {}",
                            pending.len()
                        );
                    }
                    rate_window_start = std::time::Instant::now();
                    rate_window_bytes = 0;
                }

                if let Some(deadline) = flush_deadline {
                    if pending.is_empty() || std::time::Instant::now() >= deadline {
                        let root = if all_sealed_hashes.is_empty() {
                            String::new()
                        } else {
                            hex::encode(merkle_root_hashes(&all_sealed_hashes))
                        };
                        let summary = StreamedEvidenceSummary {
                            blobs: blobs.clone(),
                            slice_roots: slice_roots.clone(),
                            archivists: ok_archivists.iter().cloned().collect(),
                            merkle_root: root,
                            total_chunks: all_sealed_hashes.len(),
                            segments_uploaded,
                            clips: clips.clone(),
                        };
                        if let Some(reply) = flush_reply.take() {
                            let _ = reply.send(summary);
                        }
                        flush_deadline = None;
                        if pending.is_empty() {
                            break;
                        }
                        // Keep draining remaining spooled chunks after close (up to 30 min) so
                        // late-arriving blobs still reach BCAEN and match the anchored root+count.
                        post_close_deadline = Some(
                            std::time::Instant::now() + std::time::Duration::from_secs(1800),
                        );
                    }
                }

                if let Some(dl) = post_close_deadline {
                    if pending.is_empty() || std::time::Instant::now() >= dl {
                        break;
                    }
                }
            }
        });
        Self { tx, queued_segments: 0 }
    }

    #[allow(clippy::too_many_arguments)]
    pub fn queue_segment(
        &mut self,
        path: String,
        camera: String,
        stream_id: String,
        auto_rollover: bool,
        sha256: String,
        start_secs: u64,
        end_secs: u64,
    ) {
        self.queued_segments += 1;
        let _ = self.tx.send(StreamerMsg::Segment {
            path,
            camera,
            stream_id,
            auto_rollover,
            sha256,
            start_secs,
            end_secs,
        });
    }

    pub fn queued_count(&self) -> usize {
        self.queued_segments
    }

    pub fn finish(self) -> StreamedEvidenceSummary {
        let (reply_tx, reply_rx) = std::sync::mpsc::channel();
        let _ = self.tx.send(StreamerMsg::FlushAndStop(reply_tx));
        reply_rx
            .recv_timeout(std::time::Duration::from_secs(35))
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn merkle_root_hashes_is_deterministic_and_sensitive() {
        let h1 = sha256(b"chunk-1");
        let h2 = sha256(b"chunk-2");
        let h3 = sha256(b"chunk-3");
        let r_a = merkle_root_hashes(&[h1, h2, h3]);
        let r_b = merkle_root_hashes(&[h1, h2, h3]);
        let r_diff = merkle_root_hashes(&[h1, h3, h2]);
        assert_eq!(r_a, r_b);
        assert_ne!(r_a, r_diff);
        assert_eq!(merkle_root_hashes(&[h1]), h1);
    }
}

pub fn open_footage(evidence_key: &[u8; 32], case_id: &str, blobs: &[Vec<u8>]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    for (i, b) in blobs.iter().enumerate() {
        out.extend(crate::wire::decrypt(
            evidence_key,
            format!("{case_id}/{i}").as_bytes(),
            b,
        )?);
    }
    Some(out)
}

/// Fetches a case's log from an archivist: one signed event per line. Nothing in it is taken on
/// trust: each event is checked as if it had come over a link, and replayed against the chain.
pub fn fetch_log(server: &str, case: &str) -> Result<Vec<u8>, String> {
    let server = &crate::local_url(server);
    let resp = crate::http_for(server)
        .get(&if case.is_empty() { format!("{server}/log") } else { format!("{server}/log/{case}") })
        .timeout(std::time::Duration::from_secs(if server.contains(".onion") { 90 } else { 20 }))
        .call()
        .map_err(|e| e.to_string())?;
    let mut b = Vec::new();
    resp.into_reader().take(64 << 20).read_to_end(&mut b).map_err(|e| e.to_string())?;
    Ok(b)
}
