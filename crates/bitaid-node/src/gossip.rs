//! Core-to-Core gossip (Specification §7.1, B.2), the transport the protocol specifies: every Core
//! keeps direct links to peers, forwards each message it has not seen before to every other link,
//! and replays its recent log to a peer that connects, which is how a lagging node converges. Links
//! run over Tor onion services: a Core listens on a local port published as an onion service and
//! dials other Cores' onion addresses through its own Tor's SOCKS port, so no side ever needs an
//! inbound connection from the open internet, and no peer learns another's IP address. A phone app
//! is a thin client: one outbound link to its own Core, no listener.
//!
//! The unit carried is the signed event container of `nostr` (id, key, kind, tags, content, signature),
//! used here only as a self-verifying envelope; no relay is involved. Every message is verified
//! before it is stored, forwarded or delivered, so a peer can drop messages but never forge or alter
//! one. Not yet built: the DHT for peer discovery (peers come from a bootstrap list) and geofenced
//! forwarding (every message is flooded; subscribers filter by cell).
//!
//! Bonded links: there is no free tier. A Core opens every incoming link with a fresh challenge, and
//! the peer has 30 s to prove control of a link key with a stake on chain: an unspent, confirmed
//! output paying at least the link stake to that key alone. Until then the peer is sent nothing and
//! what it sends is dropped. A key cut for abuse (flooding, junk, oversized messages) is banned for an
//! hour, and one key holds at most two links at once, so a connection storm needs a stake per
//! connection. The stake is a fidelity bond: it costs the locked coins' time and a fresh output per
//! identity, and is not yet forfeitable (that needs the pool-co-signed path the role bonds have).
use crate::nostr::{now, Event, Filter};
use bitcoin::hashes::{sha256, Hash};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use std::collections::{HashMap, HashSet, VecDeque};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::{TcpListener, TcpStream, ToSocketAddrs};
use std::sync::mpsc::{
    channel, sync_channel, Receiver, RecvTimeoutError, Sender, SyncSender, TrySendError,
};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

/// How long a Core keeps messages to replay to peers that connect later.
pub const KEEP_SECS: u64 = 86_400;

/// How long this Core holds messages: KEEP_SECS, or less for local tests (BITAID_STORE_SECS) that
/// need a relay to have forgotten old messages, as a busy or day-old one has.
fn store_secs() -> u64 {
    crate::config::var("BITAID_STORE_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .map_or(KEEP_SECS, |v: u64| v.min(KEEP_SECS))
}

// Limits against a hostile peer. Anyone who knows a Core's onion address can connect and send
// whatever it likes; none of this lets it run code (messages are parsed into fixed structures and
// signatures checked), but without limits it could exhaust memory, threads or bandwidth.
/// Longest line (one message) a peer may send; a longer one closes the link.
pub const MAX_LINE: usize = 2 << 20;
/// Message ids remembered for de-duplication (oldest forgotten first).
pub const MAX_SEEN: usize = 200_000;
/// Messages kept to replay to peers that connect later.
pub const MAX_STORE: usize = 50_000;
/// Bytes those messages may take in all.
pub const MAX_STORE_BYTES: usize = 256 << 20;
/// Bytes of the log one source (the link that first brought a message, or this node) may hold.
/// When the log is full, the source holding the most loses its oldest first: a peer flooding its
/// own messages pushes out its own, never the cases and history other links brought.
pub const MAX_SOURCE_BYTES: usize = 32 << 20;
/// Incoming links at once; when full, the least useful established one makes room.
pub const MAX_IN: usize = 64;
/// A message dated further than this in the future is refused.
pub const FUTURE_SECS: u64 = 600;
/// New messages an incoming link may bring: a burst of this many, refilled at RATE per second.
pub const BURST: f64 = 20_000.0;
pub const RATE: f64 = 100.0;
/// Lines that are not valid signed messages an incoming link may send before it is closed.
pub const MAX_JUNK: u32 = 1_000;
/// Seconds a peer has to prove its link stake.
pub const PROOF_SECS: u64 = 30;
/// Links one link key may hold at once.
pub const PER_KEY: usize = 2;
/// How long a key cut for abuse is refused.
pub const BAN_SECS: u64 = 3_600;
/// How often the proven links' stakes are checked again (one thread for all links): a stake spent
/// after the proof ends its links. A chain backend that cannot be asked cuts no link.
pub const RECHECK_SECS: u64 = 600;
/// How a stake check that could not reach the chain backend begins its error.
pub const UNAVAILABLE: &str = "UNAVAILABLE";

/// What a dialling node proves with: its link key and the outpoint (`txid:vout`) of its stake.
#[derive(Clone)]
pub struct Credential {
    pub keys: Keypair,
    pub stake: String,
}

/// Checks a claimed stake: (link key, outpoint) → Ok if it is an unspent, confirmed output paying at
/// least the link stake to that key alone.
pub type Verify = Arc<dyn Fn(&XOnlyPublicKey, &str) -> Result<(), String> + Send + Sync>;

/// What a Core needs to demand proofs: the checker, and the addresses it is dialled at (a proof
/// signed for another address is refused, so a hostile Core cannot pass on a peer's proof).
#[derive(Clone)]
pub struct Demand {
    pub verify: Verify,
    pub names: Vec<String>,
}

/// The digest a link key signs: the domain tag, the Core's challenge and the address dialled.
pub fn link_digest(challenge: &[u8; 32], to: &str) -> [u8; 32] {
    let mut v = b"bitaid/link/v1".to_vec();
    v.extend_from_slice(challenge);
    v.extend_from_slice(to.as_bytes());
    sha256::Hash::hash(&v).to_byte_array()
}

/// The proof line a dialler sends in answer to `challenge`.
pub fn proof_line(c: &Credential, challenge: &[u8; 32], to: &str) -> String {
    proof_line_since(c, challenge, to, 0)
}

/// The proof line, with the time of the newest message the dialler has had over a link: the Core
/// replays only what came after (less SINCE_MARGIN). Not signed: a lie only costs the liar messages.
pub fn proof_line_since(c: &Credential, challenge: &[u8; 32], to: &str, since: u64) -> String {
    let secp = Secp256k1::new();
    let msg = Message::from_digest(link_digest(challenge, to));
    let sig = secp.sign_schnorr(&msg, &c.keys);
    serde_json::json!({"proof": {
        "key": c.keys.x_only_public_key().0.to_string(),
        "stake": c.stake,
        "to": to,
        "sig": hex::encode(sig.as_ref()),
    }, "run": boot(), "since": since})
    .to_string()
}

/// A number drawn once per process. Each side of a link states its own when the link opens, and
/// the other keeps its replay mark under it: a peer that has restarted has an empty memory and a
/// new number, so it is sent the whole log again. Stating a new one each time only costs the
/// peer its own bandwidth and tokens.
pub fn boot() -> u64 {
    static B: std::sync::OnceLock<u64> = std::sync::OnceLock::new();
    *B.get_or_init(rand::random)
}

fn boot_of(line: &[u8]) -> u64 {
    serde_json::from_slice::<serde_json::Value>(line)
        .ok()
        .and_then(|v| v.get("run").and_then(|b| b.as_u64()))
        .unwrap_or(0)
}

#[cfg(test)]
#[test]
fn proof_line_opens_with_the_proof() {
    // the listener tells a proof from other lines by how the line opens
    let c = Credential {
        keys: Keypair::new(&Secp256k1::new(), &mut rand::thread_rng()),
        stake: String::new(),
    };
    let l = proof_line(&c, &[7; 32], "x");
    assert!(l.starts_with("{\"proof\""));
    assert_eq!(boot_of(l.as_bytes()), boot());
}

/// A set that forgets its oldest members past `cap`.
pub struct Bounded {
    set: HashSet<String>,
    order: VecDeque<String>,
    cap: usize,
}

impl Bounded {
    pub fn new(cap: usize) -> Bounded {
        Bounded {
            set: HashSet::new(),
            order: VecDeque::new(),
            cap,
        }
    }
    pub fn contains(&self, k: &str) -> bool {
        self.set.contains(k)
    }
    pub fn insert(&mut self, k: String) {
        if self.set.insert(k.clone()) {
            self.order.push_back(k);
            while self.order.len() > self.cap {
                if let Some(old) = self.order.pop_front() {
                    self.set.remove(&old);
                }
            }
        }
    }
}

impl Default for Bounded {
    fn default() -> Bounded {
        Bounded::new(MAX_SEEN)
    }
}

struct Link {
    /// lines queued for this peer, shared with every other link (one copy of each message in memory);
    /// bounded, so a peer that stops reading is closed rather than queued for without end
    out: SyncSender<Arc<str>>,
    incoming: bool,
    /// address dialled for outbound links (empty for incoming links)
    peer: String,
    since: Instant,
    /// new, valid messages this link brought
    useful: u64,
    /// to close it from outside (eviction)
    stream: Option<TcpStream>,
    /// proved its stake (or one we dialled): only these are sent messages
    authed: bool,
    /// store admission source label (`key` once proven, otherwise `label`) for this link
    src_label: String,
}

/// The log of recent messages, accounted per source. A message is held by every link that brought
/// it, not only the first: a peer that races honest messages to this node and then floods cannot
/// take them down with its own, since dropping its share leaves them held by the honest links that
/// also delivered them. A message leaves the log when its last holder lets go (or it ages out).
#[derive(Default)]
pub struct Store {
    items: HashMap<String, (Event, Arc<str>, Vec<String>)>,
    /// when each kept message arrived here, by this node's clock (ids as in `items`)
    arrived: HashMap<String, u64>,
    /// ids in arrival order (entries already dropped are skipped and compacted away)
    order: VecDeque<String>,
    by_src: HashMap<String, VecDeque<String>>,
    /// bytes and messages each source holds (each holder is charged a message in full)
    src_bytes: HashMap<String, usize>,
    src_count: HashMap<String, usize>,
    bytes: usize,
    last_sweep: u64,
}

impl Store {
    pub fn len(&self) -> usize {
        self.items.len()
    }
    pub fn is_empty(&self) -> bool {
        self.items.is_empty()
    }
    /// The kept messages, oldest first.
    pub fn iter(&self) -> impl Iterator<Item = (&Event, &Arc<str>)> {
        self.order
            .iter()
            .filter_map(|id| self.items.get(id).map(|x| (&x.0, &x.1)))
    }
    /// The kept messages in the order they arrived, each with its arrival time here.
    pub fn iter_arrived(&self) -> impl Iterator<Item = (&Event, &Arc<str>, u64)> {
        self.order.iter().filter_map(|id| {
            self.items
                .get(id)
                .map(|x| (&x.0, &x.1, self.arrived.get(id).copied().unwrap_or(0)))
        })
    }
    /// Whether `src` holds message `id`.
    pub fn holds(&self, id: &str, src: &str) -> bool {
        self.items
            .get(id)
            .is_some_and(|x| x.2.iter().any(|o| o == src))
    }
    fn uncharge(&mut self, src: &str, n: usize) {
        if let Some(b) = self.src_bytes.get_mut(src) {
            *b = b.saturating_sub(n);
        }
        let empty = match self.src_count.get_mut(src) {
            Some(c) => {
                *c = c.saturating_sub(1);
                *c == 0
            }
            None => true,
        };
        if empty {
            self.src_bytes.remove(src);
            self.src_count.remove(src);
            self.by_src.remove(src);
        }
    }
    fn charge(&mut self, id: &str, src: &str, n: usize) {
        self.by_src
            .entry(src.into())
            .or_default()
            .push_back(id.into());
        *self.src_bytes.entry(src.into()).or_default() += n;
        *self.src_count.entry(src.into()).or_default() += 1;
    }
    /// Removes a message outright (aged out), releasing every holder's share.
    fn remove(&mut self, id: &str) {
        if let Some((_, l, owners)) = self.items.remove(id) {
            self.arrived.remove(id);
            self.bytes -= l.len();
            for o in owners {
                self.uncharge(&o, l.len());
            }
        }
    }
    /// `src` lets go of its oldest message; the message itself goes only if no one else holds it.
    fn drop_oldest(&mut self, src: &str) {
        while let Some(id) = self.by_src.get_mut(src).and_then(|q| q.pop_front()) {
            let Some(x) = self.items.get_mut(&id) else {
                continue;
            };
            let Some(i) = x.2.iter().position(|o| o == src) else {
                continue;
            };
            x.2.swap_remove(i);
            let (n, last) = (x.1.len(), x.2.is_empty());
            if last {
                self.items.remove(&id);
                self.arrived.remove(&id);
                self.bytes -= n;
            }
            self.uncharge(src, n);
            return;
        }
        self.src_bytes.remove(src);
        self.src_count.remove(src);
        self.by_src.remove(src);
    }
    /// Records that `src` also brought message `id`, already kept: it now shares holding it.
    pub fn also_from(&mut self, id: &str, src: &str) {
        let Some(x) = self.items.get_mut(id) else {
            return;
        };
        if x.2.iter().any(|o| o == src) {
            return;
        }
        x.2.push(src.into());
        let n = x.1.len();
        self.charge(id, src, n);
        while self.src_bytes.get(src).copied().unwrap_or(0) > MAX_SOURCE_BYTES {
            self.drop_oldest(src);
        }
    }
    pub fn insert(&mut self, e: Event, line: Arc<str>, src: &str, t: u64) {
        // an id already kept is not counted twice (its bytes would never be released)
        if self.items.contains_key(&e.id) {
            self.also_from(&e.id, src);
            return;
        }
        let n = line.len();
        let id = e.id.clone();
        self.order.push_back(id.clone());
        self.bytes += n;
        self.items.insert(id.clone(), (e, line, vec![src.into()]));
        self.arrived.insert(id.clone(), t);
        self.charge(&id, src, n);
        while self.src_bytes.get(src).copied().unwrap_or(0) > MAX_SOURCE_BYTES {
            self.drop_oldest(src);
        }
        // over the byte budget: the source holding the most bytes lets go of its oldest; over the
        // count: the source holding the most messages (small messages cannot push out others by count)
        while self.bytes > MAX_STORE_BYTES {
            let Some(big) = self
                .src_bytes
                .iter()
                .max_by_key(|x| *x.1)
                .map(|x| x.0.clone())
            else {
                break;
            };
            self.drop_oldest(&big);
        }
        while self.items.len() > MAX_STORE {
            let Some(big) = self
                .src_count
                .iter()
                .max_by_key(|x| *x.1)
                .map(|x| x.0.clone())
            else {
                break;
            };
            self.drop_oldest(&big);
        }
        // messages past the replay window go, swept at most once a minute
        if t >= self.last_sweep + 60 {
            self.last_sweep = t;
            let cutoff = t.saturating_sub(store_secs());
            let old: Vec<String> = self
                .items
                .iter()
                .filter(|x| x.1 .0.created_at < cutoff)
                .map(|x| x.0.clone())
                .collect();
            for id in old {
                self.remove(&id);
            }
        }
        let held: usize = self.src_count.values().sum();
        if self.order.len() > 2 * self.items.len() + 1_000
            || self.by_src.values().map(|q| q.len()).sum::<usize>() > 2 * held + 1_000
        {
            let items = &self.items;
            self.order.retain(|id| items.contains_key(id));
            for (src, q) in self.by_src.iter_mut() {
                q.retain(|id| items.get(id).is_some_and(|x| x.2.iter().any(|o| o == src)));
            }
        }
    }
}

#[derive(Default)]
struct Shared {
    seen: Bounded,
    store: Store,
    links: HashMap<u64, Link>,
    next: u64,
    /// incoming links accepted, counted from the moment of accepting (before the link's thread has
    /// registered it), so a burst of connections cannot slip past MAX_IN
    incoming: usize,
    /// link keys refused until the given time, and links held per key
    banned: HashMap<String, Instant>,
    per_key: HashMap<String, usize>,
    /// the stake each proven link proved with, checked again by one thread
    stakes: HashMap<u64, (XOnlyPublicKey, String)>,
    /// per peer (a proven key, or the address dialled): the arrival time, by this node's clock, up
    /// to which this node's log has reached it over earlier links. A replay to it starts there. It
    /// is this node's own record of what its own writes carried, never the peer's word and never a
    /// message's stated time, so a peer cannot starve itself or others by lying, clocks need not
    /// agree, and a message relayed late is still sent (it arrived late, so it lies past the mark).
    caught: HashMap<String, u64>,
}

/// How far before the mark a replay starts again, and how many of the last lines written are taken
/// as possibly lost in transit when a link ends.
pub const SINCE_MARGIN: u64 = 600;
pub const UNACKED_LINES: usize = 256;

/// Why a message was not admitted.
enum Admit {
    New(Arc<str>),
    Seen,
    Invalid,
}

/// Handle for sending and receiving link-local messages (`LightAsk` / `LightAnswer`, pairing,
/// and Home Node 2-of-2 forfeiture co-signing) over `Gossip` links without touching the gossip
/// replay store or flooding peers.
#[derive(Clone)]
pub struct LocalLink {
    shared: Arc<Mutex<Shared>>,
    ask_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
    answer_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
    answer_stash: AnswerStash,
    cosign_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
}

/// `LightAnswer`s taken off the shared answer channel by a thread waiting for a different request.
/// Several threads ask at once (the light client's follow loop, the sign gate's tip sources, the
/// anchor fetch); before this, a waiter dropped every answer that wasn't its own, so concurrent
/// asks timed out (field test 2026-12-05: both tip sources "timed out" at the sign gate while the
/// active-case follow loop was polling, and the caller's case aborted).
type AnswerStash = Arc<Mutex<std::collections::VecDeque<(u64, crate::wire::Envelope)>>>;

fn answer_id(env: &crate::wire::Envelope) -> Option<&str> {
    match &env.msg {
        crate::wire::Msg::LightAnswer { id, .. } => Some(id.as_str()),
        _ => None,
    }
}

fn cosign_reply_id(env: &crate::wire::Envelope) -> Option<&str> {
    match &env.msg {
        crate::wire::Msg::ForfeitCosignReply { id, .. } => Some(id.as_str()),
        _ => None,
    }
}

impl LocalLink {
    fn encode_local(raw_envelope: &[u8]) -> Result<Arc<str>, String> {
        if raw_envelope.len() > crate::wire::LIGHT_MAX_ANSWER_BYTES {
            return Err(format!(
                "local message too large: {} > {}",
                raw_envelope.len(),
                crate::wire::LIGHT_MAX_ANSWER_BYTES
            ));
        }
        let line = serde_json::json!({ "local": crate::wire::b64(raw_envelope) }).to_string();
        if line.len() > MAX_LINE {
            return Err(format!("local frame exceeds MAX_LINE: {}", line.len()));
        }
        Ok(line.into())
    }

    /// Sends a signed `LightAsk` or `LightAnswer` envelope to a single authenticated link.
    /// Never stores in the gossip replay log and never forwards to other peers.
    pub fn send_to(&self, link_id: u64, raw_envelope: &[u8]) -> Result<(), String> {
        let line = Self::encode_local(raw_envelope)?;
        let g = self.shared.lock().unwrap();
        let l = g
            .links
            .get(&link_id)
            .filter(|l| l.authed)
            .ok_or_else(|| format!("link {link_id} not connected or not authenticated"))?;
        l.out
            .try_send(line)
            .map_err(|_| format!("link {link_id} queue full or closed"))
    }

    /// Sends the Core's signed `PairReply` to a link that is still before its bond proof (the one
    /// unbonded `PairRequest` a phone may send while onboarding). Only a `PairReply` may go this way.
    pub fn send_pair_reply(&self, link_id: u64, raw_envelope: &[u8]) -> Result<(), String> {
        let env = crate::wire::verify(raw_envelope).map_err(|e| format!("bad pair reply: {e}"))?;
        if !matches!(env.msg, crate::wire::Msg::PairReply { .. }) {
            return Err("only a PairReply may go to an unauthenticated link".into());
        }
        let line = Self::encode_local(raw_envelope)?;
        let g = self.shared.lock().unwrap();
        let l = g
            .links
            .get(&link_id)
            .ok_or_else(|| format!("link {link_id} not connected"))?;
        l.out
            .try_send(line)
            .map_err(|_| format!("link {link_id} queue full or closed"))
    }

    /// Returns the IDs of all established outbound links (e.g. phone → Core or caller → workers).
    pub fn outbound_links(&self) -> Vec<u64> {
        let g = self.shared.lock().unwrap();
        let mut ids: Vec<u64> = g
            .links
            .iter()
            .filter(|(_, l)| !l.incoming && l.authed)
            .map(|(id, _)| *id)
            .collect();
        ids.sort_unstable();
        ids
    }

    /// Returns `(link_id, peer_addr)` for every established outbound link.
    pub fn outbound_peers(&self) -> Vec<(u64, String)> {
        let g = self.shared.lock().unwrap();
        let mut out: Vec<(u64, String)> = g
            .links
            .iter()
            .filter(|(_, l)| !l.incoming && l.authed)
            .map(|(id, l)| (*id, l.peer.clone()))
            .collect();
        out.sort_by_key(|(id, _)| *id);
        out
    }

    /// Sends a signed `LightAsk` envelope on an established outbound link, returning its link ID.
    pub fn send_outbound(&self, raw_envelope: &[u8]) -> Result<u64, String> {
        let line = Self::encode_local(raw_envelope)?;
        let g = self.shared.lock().unwrap();
        let (&link_id, l) = g
            .links
            .iter()
            .find(|(_, l)| !l.incoming && l.authed)
            .ok_or_else(|| "no established outbound link".to_string())?;
        l.out
            .try_send(line)
            .map_err(|_| format!("link {link_id} queue full or closed"))?;
        Ok(link_id)
    }

    /// Receives the next link-local `LightAsk` from any peer, waiting up to `timeout`.
    pub fn recv_ask(&self, timeout: Duration) -> Option<(u64, crate::wire::Envelope)> {
        self.ask_rx.lock().unwrap().recv_timeout(timeout).ok()
    }

    /// Non-blocking check for a link-local `LightAsk`.
    pub fn try_recv_ask(&self) -> Option<(u64, crate::wire::Envelope)> {
        self.ask_rx.lock().unwrap().try_recv().ok()
    }

    /// Receives the next link-local `LightAnswer` from any peer, waiting up to `timeout`.
    pub fn recv_answer(&self, timeout: Duration) -> Option<(u64, crate::wire::Envelope)> {
        self.answer_rx.lock().unwrap().recv_timeout(timeout).ok()
    }

    /// Waits for the `LightAnswer` whose `id` is `req_id`. Answers for other requests are kept in a
    /// shared stash for their own waiters instead of being dropped; the channel is read in short
    /// slices so concurrent waiters each get a turn.
    pub fn recv_answer_for(
        &self,
        req_id: &str,
        timeout: Duration,
    ) -> Option<(u64, crate::wire::Envelope)> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            {
                let mut st = self.answer_stash.lock().unwrap();
                if let Some(pos) = st.iter().position(|(_, e)| answer_id(e) == Some(req_id)) {
                    return st.remove(pos);
                }
            }
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            let slice = left.min(Duration::from_millis(100));
            let got = self.answer_rx.lock().unwrap().recv_timeout(slice).ok();
            if let Some((lid, env)) = got {
                if answer_id(&env) == Some(req_id) {
                    return Some((lid, env));
                }
                let mut st = self.answer_stash.lock().unwrap();
                if st.len() >= 64 {
                    st.pop_front();
                }
                st.push_back((lid, env));
            }
        }
    }

    /// Non-blocking check for a link-local `LightAnswer`.
    pub fn try_recv_answer(&self) -> Option<(u64, crate::wire::Envelope)> {
        self.answer_rx.lock().unwrap().try_recv().ok()
    }

    /// Receives a link-local `ForfeitCosignReply` from Home Node, waiting up to `timeout`.
    pub fn recv_cosign_reply(&self, timeout: Duration) -> Option<(u64, crate::wire::Envelope)> {
        self.cosign_rx.lock().unwrap().recv_timeout(timeout).ok()
    }

    /// Waits for a `ForfeitCosignReply` matching `req_id` up to `timeout`.
    pub fn recv_cosign_reply_for(
        &self,
        req_id: &str,
        timeout: Duration,
    ) -> Option<(u64, crate::wire::Envelope)> {
        let deadline = std::time::Instant::now() + timeout;
        loop {
            let left = deadline.saturating_duration_since(std::time::Instant::now());
            if left.is_zero() {
                return None;
            }
            let got = self.cosign_rx.lock().unwrap().recv_timeout(left).ok()?;
            if cosign_reply_id(&got.1) == Some(req_id) {
                return Some(got);
            }
        }
    }

    /// Returns true when the exact signed `raw_envelope` is in the local gossip store AND was
    /// delivered by at least one source other than `exclude_sender` or `exclude_link_id`
    /// (`stakes.get(&link_id)` / `links.get(&link_id).peer`). Prevents a compromised phone from
    /// satisfying `HomePolicy::require_log_match` merely by echoing its own request payload.
    pub fn has_logged_envelope_except(
        &self,
        raw_envelope: &[u8],
        exclude_link_id: u64,
        exclude_sender: &str,
    ) -> bool {
        let want = crate::wire::b64(raw_envelope);
        let g = self.shared.lock().unwrap();
        let link_key = g.stakes.get(&exclude_link_id).map(|(xo, _)| xo.to_string());
        let link_peer = g
            .links
            .get(&exclude_link_id)
            .map(|l| l.peer.as_str())
            .filter(|s| !s.is_empty());
        let link_src = g
            .links
            .get(&exclude_link_id)
            .map(|l| l.src_label.as_str())
            .filter(|s| !s.is_empty());
        g.store.items.values().any(|(ev, _, owners)| {
            ev.content == want
                && owners.iter().any(|o| {
                    o != exclude_sender
                        && link_key.as_deref() != Some(o.as_str())
                        && link_peer != Some(o.as_str())
                        && link_src != Some(o.as_str())
                })
        })
    }
}

pub struct Gossip {
    shared: Arc<Mutex<Shared>>,
    rx: Receiver<Event>,
    tx: Sender<Event>,
    ask_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
    answer_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
    answer_stash: AnswerStash,
    cosign_rx: Arc<Mutex<Receiver<(u64, crate::wire::Envelope)>>>,
    listen_addr: Option<std::net::SocketAddr>,
    subs: Vec<(String, Vec<Filter>)>,
    delivered: Bounded,
    pending: VecDeque<(String, Event)>,
    socks: Option<String>,
}

/// Connects through a SOCKS5 proxy (Tor) to `host:port`, the host resolved by the proxy, so
/// `.onion` addresses work and no DNS query leaves this machine.
///
/// The proxy may carry credentials, `user:password@host:port` (RFC 1929): the app's in-process Tor
/// (`bitaid-tor`) refuses any client without its secret, and isolates circuits by the username.
pub fn socks5_connect(proxy: &str, host: &str, port: u16) -> std::io::Result<TcpStream> {
    let (cred, addr) = match proxy.rsplit_once('@') {
        Some((c, a)) => (
            c.split_once(':')
                .map(|(u, p)| (u.to_string(), p.to_string())),
            a,
        ),
        None => (None, proxy),
    };
    let mut s = TcpStream::connect(addr)?;
    s.set_read_timeout(Some(Duration::from_secs(120)))?;
    match &cred {
        None => s.write_all(&[5, 1, 0])?,
        Some(_) => s.write_all(&[5, 1, 2])?,
    }
    let mut r = [0u8; 2];
    s.read_exact(&mut r)?;
    match (&cred, r) {
        (None, [5, 0]) => {}
        (Some((u, p)), [5, 2]) => {
            if u.len() > 255 || p.len() > 255 {
                return Err(std::io::Error::other("SOCKS5: credentials too long"));
            }
            let mut a = vec![1, u.len() as u8];
            a.extend_from_slice(u.as_bytes());
            a.push(p.len() as u8);
            a.extend_from_slice(p.as_bytes());
            s.write_all(&a)?;
            let mut st = [0u8; 2];
            s.read_exact(&mut st)?;
            if st[1] != 0 {
                return Err(std::io::Error::other("SOCKS5: credentials refused"));
            }
        }
        _ => {
            return Err(std::io::Error::other(
                "SOCKS5: no acceptable authentication",
            ))
        }
    }
    let h = host.as_bytes();
    let mut req = vec![5, 1, 0, 3, h.len() as u8];
    req.extend_from_slice(h);
    req.extend_from_slice(&port.to_be_bytes());
    s.write_all(&req)?;
    let mut head = [0u8; 4];
    s.read_exact(&mut head)?;
    if head[1] != 0 {
        return Err(std::io::Error::other(format!(
            "SOCKS5: connect refused (code {})",
            head[1]
        )));
    }
    let skip = match head[3] {
        1 => 4 + 2,
        4 => 16 + 2,
        3 => {
            let mut l = [0u8; 1];
            s.read_exact(&mut l)?;
            l[0] as usize + 2
        }
        _ => return Err(std::io::Error::other("SOCKS5: bad reply")),
    };
    let mut rest = vec![0u8; skip];
    s.read_exact(&mut rest)?;
    s.set_read_timeout(None)?;
    Ok(s)
}

fn split_addr(a: &str) -> Option<(String, u16)> {
    let (h, p) = a.rsplit_once(':')?;
    Some((h.to_string(), p.parse().ok()?))
}

/// Dials a peer: through SOCKS5 if a proxy is given or the host is an onion address, else directly.
pub fn dial(addr: &str, socks: Option<&str>) -> std::io::Result<TcpStream> {
    dial_as(addr, socks, crate::onion_only())
}

fn dial_as(addr: &str, socks: Option<&str>, onion_only: bool) -> std::io::Result<TcpStream> {
    let (host, port) =
        split_addr(addr).ok_or_else(|| std::io::Error::other("address must be host:port"))?;
    // onion addresses go through Tor; anything else (a Core on the same machine, a LAN test) directly,
    // since Tor refuses to connect to local addresses
    if onion_only && !host.ends_with(".onion") {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            format!("{host}: not an onion address, refused (BITAID_ONION_ONLY)"),
        ));
    }
    match socks {
        Some(p) if host.ends_with(".onion") => socks5_connect(p, &host, port),
        None if host.ends_with(".onion") => {
            Err(std::io::Error::other("an onion address needs --socks"))
        }
        _ => {
            let sa = (host.as_str(), port)
                .to_socket_addrs()?
                .next()
                .ok_or_else(|| std::io::Error::other("no address"))?;
            TcpStream::connect_timeout(&sa, Duration::from_secs(20))
        }
    }
}

fn admit(shared: &Arc<Mutex<Shared>>, e: &Event, src: &str) -> Admit {
    // LightAsk / LightAnswer are strictly link-local: drop if anyone attempts to flood them
    // inside a normal gossip Event.
    if crate::wire::is_light_b64(&e.content) {
        return Admit::Invalid;
    }
    let mut g = shared.lock().unwrap();
    if g.seen.contains(&e.id) {
        // a later deliverer shares holding it, so the first one cannot take it down alone
        g.store.also_from(&e.id, src);
        return Admit::Seen;
    }
    let t = now();
    // a message older than the replay window, or dated in the future, is a replay or a forgery
    // of time: refused before the signature is even checked
    // just past the window is not junk: an honest peer's replay can cross the edge in transit
    if e.created_at.saturating_add(KEEP_SECS) < t
        && e.created_at.saturating_add(KEEP_SECS + 600) >= t
    {
        return if e.verify() {
            Admit::Seen
        } else {
            Admit::Invalid
        };
    }
    if e.created_at.saturating_add(KEEP_SECS) < t || e.created_at > t + FUTURE_SECS || !e.verify() {
        return Admit::Invalid;
    }
    g.seen.insert(e.id.clone());
    let line: Arc<str> = serde_json::to_string(e).unwrap().into();
    g.store.insert(e.clone(), line.clone(), src, t);
    Admit::New(line)
}

/// Reads one line of at most MAX_LINE bytes: Ok(None) at the end of the stream, Err if too long.
fn read_line(r: &mut BufReader<TcpStream>, buf: &mut Vec<u8>) -> std::io::Result<Option<()>> {
    buf.clear();
    let n = r
        .by_ref()
        .take(MAX_LINE as u64 + 1)
        .read_until(b'\n', buf)?;
    if n == 0 {
        return Ok(None);
    }
    if buf.last() != Some(&b'\n') && buf.len() > MAX_LINE {
        return Err(std::io::Error::other("message longer than the limit"));
    }
    while buf.last() == Some(&b'\n') || buf.last() == Some(&b'\r') {
        buf.pop();
    }
    Ok(Some(()))
}

/// Makes room for a new incoming link if all slots are taken: a link still without its proof of stake
/// after 10 s is closed. A staked link is never closed to make room for a stranger, so a connection
/// storm cannot cut honest peers off; it can only hold free slots for the proof window, and filling
/// them with staked links takes a stake per two links. False if no slot can be freed.
fn make_room(shared: &Arc<Mutex<Shared>>) -> bool {
    let mut g = shared.lock().unwrap();
    if g.incoming < MAX_IN {
        g.incoming += 1;
        return true;
    }
    // only a link still without its proof after 10 s gives up its slot: a stranger never pushes out
    // a peer that has proved its stake, even one that only listens
    let victim = g
        .links
        .values()
        .filter(|l| l.incoming && !l.authed && l.since.elapsed() > Duration::from_secs(10))
        .min_by_key(|l| l.since);
    match victim.and_then(|l| l.stream.as_ref()) {
        Some(s) => {
            // the victim's slot passes to the newcomer (its own count is given back when it ends)
            crate::say!(
                "gossip: making room: closing {:?}, still without a proof",
                s.peer_addr().ok()
            );
            let _ = s.shutdown(std::net::Shutdown::Both);
            g.incoming += 1;
            true
        }
        None => false,
    }
}

/// Checks every proven link's stake once, outside the lock; closes the links whose stake no longer
/// holds, and forgets the stakes of links that have ended.
fn recheck(shared: &Arc<Mutex<Shared>>, verify: &Verify) {
    let todo: Vec<(u64, XOnlyPublicKey, String)> = {
        let mut g = shared.lock().unwrap();
        let live: std::collections::HashSet<u64> = g.links.keys().copied().collect();
        g.stakes.retain(|id, _| live.contains(id));
        g.stakes
            .iter()
            .map(|(id, (k, s))| (*id, *k, s.clone()))
            .collect()
    };
    let mut verdict: HashMap<String, Result<(), String>> = HashMap::new();
    for (id, xk, stake) in todo {
        let r = verdict
            .entry(format!("{xk}{stake}"))
            .or_insert_with(|| verify(&xk, &stake))
            .clone();
        match r {
            Err(e) if e.starts_with(UNAVAILABLE) => {
                crate::say!("gossip: link {id}: stake {stake} could not be checked ({e}); kept, checked again");
            }
            Err(e) => {
                crate::say!("gossip: link {id}: stake {stake} no longer holds ({e}); closing");
                let g = shared.lock().unwrap();
                if let Some(s) = g.links.get(&id).and_then(|l| l.stream.as_ref()) {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
            _ => {}
        }
    }
}

/// When each message from a link reached this node (its link's reader, before the node handles it),
/// so that a delay can be told apart: the network's, or the node's own while it was busy elsewhere.
static ARRIVED: Mutex<Option<HashMap<String, Instant>>> = Mutex::new(None);

/// When the message `id` arrived on a link, if it did and was recorded.
pub fn arrived(id: &str) -> Option<Instant> {
    ARRIVED.lock().ok()?.as_ref()?.get(id).copied()
}

fn note_arrival(id: &str) {
    if let Ok(mut m) = ARRIVED.lock() {
        let m = m.get_or_insert_with(HashMap::new);
        if m.len() > 50_000 {
            m.clear();
        }
        m.insert(id.to_string(), Instant::now());
    }
}

/// Queues `line` for every link but `except`; a link whose queue is full (a peer that stopped
/// reading) is closed.
fn forward(g: &Shared, line: &Arc<str>, except: Option<u64>) {
    for (lid, l) in g.links.iter() {
        if Some(*lid) != except && l.authed {
            if let Err(TrySendError::Full(_)) = l.out.try_send(line.clone()) {
                crate::say!("gossip: link {lid} not reading (its queue is full); closing it");
                if let Some(s) = &l.stream {
                    let _ = s.shutdown(std::net::Shutdown::Both);
                }
            }
        }
    }
}

/// Checks a proof line against `challenge`; Ok(link key) or why it was refused.
fn check_proof(
    shared: &Arc<Mutex<Shared>>,
    d: &Demand,
    challenge: &[u8; 32],
    line: &[u8],
) -> Result<(String, XOnlyPublicKey, String), String> {
    let v: serde_json::Value =
        serde_json::from_slice(line).map_err(|_| "not a proof".to_string())?;
    let p = v.get("proof").ok_or("not a proof")?;
    let field = |k: &str| p.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    let (key, stake, to, sig) = (field("key"), field("stake"), field("to"), field("sig"));
    if !d.names.is_empty() && !d.names.iter().any(|n| *n == to) {
        return Err(format!("proof signed for another address ({to})"));
    }
    let xk: XOnlyPublicKey = key.parse().map_err(|_| "bad key".to_string())?;
    // the key as one spelling: bans and the per-key limit must not be dodged by changing the case of a
    // hex letter (review finding, reproduced)
    let key = xk.to_string();
    let sig = hex::decode(&sig)
        .ok()
        .and_then(|b| schnorr::Signature::from_slice(&b).ok())
        .ok_or("bad signature")?;
    let msg = Message::from_digest(link_digest(challenge, &to));
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, &xk)
        .map_err(|_| "signature does not match the challenge".to_string())?;
    {
        let g = shared.lock().unwrap();
        if let Some(t) = g.banned.get(&key) {
            if Instant::now() < *t {
                return Err(format!("key {} banned", crate::pre(&key, 8)));
            }
        }
        if g.per_key.get(&key).copied().unwrap_or(0) >= PER_KEY {
            return Err(format!(
                "key {} already holds {PER_KEY} links",
                crate::pre(&key, 8)
            ));
        }
    }
    (d.verify)(&xk, &stake).map_err(|e| format!("stake {stake}: {e}"))?;
    let mut g = shared.lock().unwrap();
    // checked again under the lock: two links of one key proving at once
    let n = g.per_key.entry(key.clone()).or_insert(0);
    if *n >= PER_KEY {
        return Err(format!(
            "key {} already holds {PER_KEY} links",
            crate::pre(&key, 8)
        ));
    }
    *n += 1;
    Ok((key, xk, stake))
}

/// Parses and verifies a link-local `{"local":"<b64>"}` frame carrying a `LightAsk` or `LightAnswer`.
fn parse_local_frame(line: &[u8]) -> Result<crate::wire::Envelope, String> {
    let v: serde_json::Value =
        serde_json::from_slice(line).map_err(|_| "malformed local frame".to_string())?;
    let b64 = v
        .get("local")
        .and_then(|x| x.as_str())
        .ok_or("missing local payload")?;
    let raw = crate::wire::unb64(b64).ok_or_else(|| "bad base64 in local frame".to_string())?;
    if raw.len() > crate::wire::LIGHT_MAX_ANSWER_BYTES {
        return Err("local payload exceeds byte cap".into());
    }
    let env = crate::wire::verify(&raw).map_err(|e| format!("bad local envelope: {e}"))?;
    env.msg.check_light_bounds(raw.len())?;
    Ok(env)
}

#[allow(clippy::too_many_arguments)]
fn run_link(
    shared: Arc<Mutex<Shared>>,
    local: Sender<Event>,
    ask_tx: Sender<(u64, crate::wire::Envelope)>,
    answer_tx: Sender<(u64, crate::wire::Envelope)>,
    cosign_tx: Sender<(u64, crate::wire::Envelope)>,
    s: TcpStream,
    label: String,
    incoming: bool,
    demand: Option<Demand>,
    cred: Option<Credential>,
    to: String,
) {
    let _ = s.set_nodelay(true);
    let mut w = match s.try_clone() {
        Ok(w) => w,
        Err(_) => return,
    };
    // a Tor circuit to a phone can stall for a minute and recover: only a longer stall ends the link
    let _ = w.set_write_timeout(Some(Duration::from_secs(180)));
    let mut r = BufReader::new(match s.try_clone() {
        Ok(x) => x,
        Err(_) => return,
    });
    let mut buf = Vec::new();
    // every incoming link opens with a fresh challenge; a dialler answers it with its proof
    let challenge: [u8; 32] = rand::random();
    let mut first: Option<Vec<u8>> = None;
    // the peer's process number (see `boot`), part of the name its replay mark is kept under
    let mut peer_boot = 0u64;
    if incoming {
        let l = format!(
            "{{\"challenge\":\"{}\",\"run\":{}}}\n",
            hex::encode(challenge),
            boot()
        );
        if w.write_all(l.as_bytes()).is_err() {
            return;
        }
    } else {
        let _ = s.set_read_timeout(Some(Duration::from_secs(PROOF_SECS)));
        let got = read_line(&mut r, &mut buf);
        match &got {
            Ok(Some(())) => {}
            Ok(None) => crate::say!("gossip: {label}: closed before sending a challenge"),
            Err(e) => crate::say!("gossip: {label}: no challenge within {PROOF_SECS} s ({e})"),
        }
        if let Ok(Some(())) = got {
            peer_boot = boot_of(&buf);
            let v = serde_json::from_slice::<serde_json::Value>(&buf).ok();
            let ch = v
                .as_ref()
                .and_then(|v| {
                    v.get("challenge")
                        .and_then(|c| c.as_str())
                        .map(String::from)
                })
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| <[u8; 32]>::try_from(b).ok());
            match (ch, &cred) {
                (Some(ch), Some(c)) => {
                    let l = proof_line(c, &ch, &to) + "\n";
                    if w.write_all(l.as_bytes()).is_err() {
                        return;
                    }
                }
                (Some(_), None) => crate::say!(
                    "gossip: {label}: the Core asks for a link stake and this node has none"
                ),
                // a Core that opens with a message, not a challenge: keep it
                (None, _) => first = Some(buf.clone()),
            }
        }
        let _ = s.set_read_timeout(None);
    }
    let must_prove = incoming && demand.is_some();
    let (otx, orx) = sync_channel::<Arc<str>>(MAX_STORE + 10_000);
    // the arrival times of the lines replayed to this peer, in the order queued, and how many
    // lines the writer has written: together, how far this node's log has reached the peer
    let replayed: Arc<Mutex<Vec<u64>>> = Arc::new(Mutex::new(vec![]));
    let written = Arc::new(std::sync::atomic::AtomicUsize::new(0));
    let rp = replayed.clone();
    let replay = move |g: &Shared, tx: &SyncSender<Arc<str>>, peer: &str| {
        // the recent log first, in arrival order, so a peer that connects late catches up; nothing
        // within a minute of leaving the window is sent (the peer would count it as stale junk),
        // and nothing that arrived here before the mark earlier links to this peer reached
        let fresh = now().saturating_sub(KEEP_SECS) + 60;
        let from = g
            .caught
            .get(peer)
            .copied()
            .unwrap_or(0)
            .saturating_sub(SINCE_MARGIN);
        let mut times = rp.lock().unwrap();
        for (e, l, at) in g.store.iter_arrived() {
            if e.created_at >= fresh && at >= from && tx.try_send(l.clone()).is_ok() {
                times.push(at);
            }
        }
    };
    let built = now();
    let id = {
        let mut g = shared.lock().unwrap();
        g.next += 1;
        let id = g.next;
        if !must_prove {
            replay(&g, &otx, &format!("{to}#{peer_boot}"));
        }
        g.links.insert(
            id,
            Link {
                out: otx.clone(),
                incoming,
                peer: to.clone(),
                since: Instant::now(),
                useful: 0,
                stream: s.try_clone().ok(),
                authed: !must_prove,
                src_label: label.clone(),
            },
        );
        id
    };
    let wl = label.clone();
    let wr = written.clone();
    std::thread::spawn(move || {
        // Send a tiny keepalive every 4 min (well inside Tor's ~10 min idle circuit timeout) so
        // idle links stay up without churning circuits and draining phone battery.
        const KEEPALIVE_SECS: u64 = 240;
        loop {
            match orx.recv_timeout(Duration::from_secs(KEEPALIVE_SECS)) {
                Ok(line) => {
                    if let Err(e) = w
                        .write_all(line.as_bytes())
                        .and_then(|_| w.write_all(b"\n"))
                    {
                        crate::say!("gossip: write to {wl} failed ({e}); closing the link");
                        // the reader side ends with it, so the peer redials and catches up from the replay
                        let _ = w.shutdown(std::net::Shutdown::Both);
                        break;
                    }
                    wr.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {
                    if let Err(e) = w.write_all(b"{\"ping\":1}\n") {
                        crate::say!("gossip: keepalive to {wl} failed ({e}); closing the link");
                        let _ = w.shutdown(std::net::Shutdown::Both);
                        break;
                    }
                }
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => break,
            }
        }
    });
    let mut key: Option<String> = None;
    let mut junk = 0u32;
    let mut why: Option<String> = None;
    if must_prove {
        let d = demand.as_ref().unwrap();
        let end = Instant::now() + Duration::from_secs(PROOF_SECS);
        let _ = s.set_read_timeout(Some(Duration::from_secs(PROOF_SECS)));
        why = Some(loop {
            if Instant::now() > end {
                break ": no proof of stake in time".into();
            }
            match read_line(&mut r, &mut buf) {
                Ok(Some(())) => {}
                Ok(None) => break String::new(),
                Err(e)
                    if matches!(
                        e.kind(),
                        std::io::ErrorKind::WouldBlock | std::io::ErrorKind::TimedOut
                    ) =>
                {
                    break ": no proof of stake in time".into()
                }
                Err(e) => break format!(": {e}"),
            }
            if buf.starts_with(b"{\"local\"") {
                // Allow a single unbonded PairRequest during phone onboarding: forward to
                // light_server, wait briefly for the signed PairReply to flush, then close
                // the link immediately (never granting gossip access without a bond proof).
                if let Ok(env) = parse_local_frame(&buf) {
                    if matches!(env.msg, crate::wire::Msg::PairRequest { .. }) {
                        let before = written.load(std::sync::atomic::Ordering::Relaxed);
                        let _ = ask_tx.send((id, env));
                        let wait_end = Instant::now() + Duration::from_secs(5);
                        while Instant::now() < wait_end
                            && written.load(std::sync::atomic::Ordering::Relaxed) == before
                        {
                            std::thread::sleep(Duration::from_millis(25));
                        }
                        break String::new();
                    }
                }
                junk += 1;
                if junk > MAX_JUNK {
                    break ": too many lines before a proof".into();
                }
                continue;
            }
            if !buf.starts_with(b"{\"proof\"") {
                // anything else before the proof is dropped unread
                junk += 1;
                if junk > MAX_JUNK {
                    break ": too many lines before a proof".into();
                }
                continue;
            }
            match check_proof(&shared, d, &challenge, &buf) {
                Ok((k, xk, stake)) => {
                    peer_boot = boot_of(&buf);
                    key = Some(k);
                    // the stake is checked again while the link lasts (see RECHECK_SECS)
                    shared.lock().unwrap().stakes.insert(id, (xk, stake));
                    break String::new();
                }
                Err(e) => break format!(": no valid proof of stake ({e})"),
            }
        });
        if key.is_some() {
            why = None;
            let _ = s.set_read_timeout(None);
            let mut g = shared.lock().unwrap();
            replay(
                &g,
                &otx,
                &format!("{}#{peer_boot}", key.as_deref().unwrap_or("")),
            );
            if let Some(l) = g.links.get_mut(&id) {
                l.authed = true;
                l.src_label = key.clone().unwrap_or_else(|| label.clone());
            }
            drop(g);
            crate::say!(
                "gossip: link up ({label}), key {}",
                crate::pre(key.as_deref().unwrap_or(""), 16)
            );
        }
    } else {
        crate::say!("gossip: link up ({label})");
    }
    drop(otx);
    // an incoming link (a peer we did not choose) is rate-limited: a burst, then RATE new messages a
    // second; links we dialled ourselves are trusted with their replay of a full log
    let (mut tokens, mut t0) = (BURST, Instant::now());
    let why = match why {
        Some(w) => w,
        None => loop {
            if let Some(f) = first.take() {
                buf = f;
            } else {
                match read_line(&mut r, &mut buf) {
                    Ok(Some(())) => {}
                    Ok(None) => break String::new(),
                    Err(e) => break format!(": {e}"),
                }
            }
            if buf == b"{\"ping\":1}" {
                continue;
            }
            if buf.starts_with(b"{\"local\"") {
                if incoming {
                    tokens = (tokens + t0.elapsed().as_secs_f64() * RATE).min(BURST);
                    t0 = Instant::now();
                    tokens -= 1.0;
                    if tokens < 0.0 {
                        break ": flooding (local messages above the rate limit)".into();
                    }
                }
                match parse_local_frame(&buf) {
                    Ok(env) => match env.msg {
                        crate::wire::Msg::LightAsk { .. }
                        | crate::wire::Msg::PairRequest { .. }
                        | crate::wire::Msg::ForfeitCosignRequest { .. } => {
                            let _ = ask_tx.send((id, env));
                        }
                        crate::wire::Msg::LightAnswer { .. }
                        | crate::wire::Msg::PairReply { .. } => {
                            let _ = answer_tx.send((id, env));
                        }
                        crate::wire::Msg::ForfeitCosignReply { .. } => {
                            let _ = cosign_tx.send((id, env));
                        }
                        _ => {
                            junk += 1;
                            if incoming && junk > MAX_JUNK {
                                break ": too many invalid local messages".into();
                            }
                        }
                    },
                    Err(_) => {
                        junk += 1;
                        if incoming && junk > MAX_JUNK {
                            break ": too many malformed local messages".into();
                        }
                    }
                }
                continue;
            }
            let e = match std::str::from_utf8(&buf)
                .ok()
                .and_then(|l| serde_json::from_str::<Event>(l).ok())
            {
                Some(e) => e,
                None => {
                    junk += 1;
                    if incoming && junk > MAX_JUNK {
                        break ": too many malformed lines".into();
                    }
                    continue;
                }
            };
            let line = match admit(&shared, &e, key.as_deref().unwrap_or(&label)) {
                // a copy of what this node already has is cheap but not free: resending the log
                // over and over drains the link's allowance too, at a fiftieth of a new message
                Admit::Seen => {
                    if incoming {
                        tokens = (tokens + t0.elapsed().as_secs_f64() * RATE).min(BURST);
                        t0 = Instant::now();
                        tokens -= 0.02;
                        if tokens < 0.0 {
                            break ": flooding (copies above the rate limit)".into();
                        }
                    }
                    continue;
                }
                Admit::Invalid => {
                    junk += 1;
                    if incoming && junk > MAX_JUNK {
                        break ": too many invalid messages".into();
                    }
                    continue;
                }
                Admit::New(l) => l,
            };
            if incoming {
                tokens = (tokens + t0.elapsed().as_secs_f64() * RATE).min(BURST);
                t0 = Instant::now();
                tokens -= 1.0;
                if tokens < 0.0 {
                    break ": flooding (new messages above the rate limit)".into();
                }
            }
            // forward to every other link, deliver locally
            let mut g = shared.lock().unwrap();
            if let Some(l) = g.links.get_mut(&id) {
                l.useful += 1;
            }
            forward(&g, &line, Some(id));
            drop(g);
            note_arrival(&e.id);
            let _ = local.send(e);
        },
    };
    let abuse = why.contains("flooding")
        || why.contains("malformed")
        || why.contains("invalid messages")
        || why.contains("longer than the limit");
    {
        let mut g = shared.lock().unwrap();
        g.links.remove(&id);
        if incoming {
            g.incoming = g.incoming.saturating_sub(1);
        }
        if let Some(k) = &key {
            if let Some(n) = g.per_key.get_mut(k) {
                *n = n.saturating_sub(1);
            }
            if abuse {
                g.banned
                    .insert(k.clone(), Instant::now() + Duration::from_secs(BAN_SECS));
            }
        }
    }
    // close the socket outright: the writer thread may be blocked sending to a peer that stopped
    // reading, and would otherwise hold the socket (and itself) open for ever
    let _ = s.shutdown(std::net::Shutdown::Both);
    // how far this node's log reached the peer over this link: all but the last lines written
    // (taken as lost in transit). The next link to it starts its replay there, so a link that
    // keeps dropping still gets the whole log across, a piece at a time.
    {
        let peer = if incoming {
            key.clone().unwrap_or_default()
        } else {
            to.clone()
        };
        let done = written
            .load(std::sync::atomic::Ordering::Relaxed)
            .saturating_sub(UNACKED_LINES);
        let times = replayed.lock().unwrap();
        let mark = match times.get(done) {
            Some(at) => Some(*at),
            // the whole replay crossed (and more): everything that had arrived when it was built
            None if !times.is_empty() || done > 0 => Some(built),
            None => None,
        };
        if let (Some(m), false) = (mark, peer.is_empty()) {
            let mut g = shared.lock().unwrap();
            // marks of processes long gone: the map is small, and is emptied rather than let grow
            if g.caught.len() > 10_000 {
                g.caught.clear();
            }
            let c = g.caught.entry(format!("{peer}#{peer_boot}")).or_insert(0);
            *c = (*c).max(m);
        }
    }
    let banned = match (&key, abuse) {
        (Some(k), true) => format!(
            "; key {} banned for {} min",
            crate::pre(&k, 16),
            BAN_SECS / 60
        ),
        _ => String::new(),
    };
    crate::say!("gossip: link down ({label}){why}{banned}");
}

impl Gossip {
    /// `listen`: local address to accept peers on (published as an onion service), if any;
    /// `peers`: Cores to dial and keep dialled; `socks`: Tor's SOCKS port, for onion peers.
    pub fn start(
        listen: Option<&str>,
        peers: &[String],
        socks: Option<&str>,
    ) -> std::io::Result<Gossip> {
        Self::start_with(listen, peers, socks, None, None)
    }

    /// As `start`, with bonded links: `demand` makes this Core require a proof of stake on every
    /// incoming link; `cred` is what this node proves with when it dials.
    pub fn start_with(
        listen: Option<&str>,
        peers: &[String],
        socks: Option<&str>,
        demand: Option<Demand>,
        cred: Option<Credential>,
    ) -> std::io::Result<Gossip> {
        Self::start_with_own(listen, peers, socks, demand, cred, None)
    }

    /// As `start_with`, and `own` = (address of the owner's own Core, the paired identity
    /// credential with no stake): that one dial proves with `own`; every other dial with `cred`.
    pub fn start_with_own(
        listen: Option<&str>,
        peers: &[String],
        socks: Option<&str>,
        demand: Option<Demand>,
        cred: Option<Credential>,
        own: Option<(String, Credential)>,
    ) -> std::io::Result<Gossip> {
        let shared = Arc::new(Mutex::new(Shared::default()));
        let (tx, rx) = channel();
        let (ask_tx, ask_rx) = channel();
        let (answer_tx, answer_rx) = channel();
        let (cosign_tx, cosign_rx) = channel();
        if let Some(d) = demand.clone() {
            let sh = shared.clone();
            std::thread::spawn(move || loop {
                std::thread::sleep(Duration::from_secs(RECHECK_SECS));
                recheck(&sh, &d.verify);
            });
        }
        let mut listen_addr = None;
        if let Some(addr) = listen {
            let l = TcpListener::bind(addr)?;
            listen_addr = l.local_addr().ok();
            let (sh, t, atx, ntx, ctx, demand) = (
                shared.clone(),
                tx.clone(),
                ask_tx.clone(),
                answer_tx.clone(),
                cosign_tx.clone(),
                demand.clone(),
            );
            std::thread::spawn(move || {
                for s in l.incoming().flatten() {
                    if !make_room(&sh) {
                        // every slot is held by a link too new to judge: refuse this one
                        let _ = s.shutdown(std::net::Shutdown::Both);
                        continue;
                    }
                    let (sh, t, atx, ntx, ctx, d) = (
                        sh.clone(),
                        t.clone(),
                        atx.clone(),
                        ntx.clone(),
                        ctx.clone(),
                        demand.clone(),
                    );
                    let label = s
                        .peer_addr()
                        .map(|a| format!("incoming {a}"))
                        .unwrap_or("incoming".into());
                    std::thread::spawn(move || {
                        run_link(sh, t, atx, ntx, ctx, s, label, true, d, None, String::new())
                    });
                }
            });
        }
        for p in peers {
            let (sh, t, atx, ntx, ctx, p, sx, c) = (
                shared.clone(),
                tx.clone(),
                ask_tx.clone(),
                answer_tx.clone(),
                cosign_tx.clone(),
                p.clone(),
                socks.map(String::from),
                match &own {
                    Some((addr, oc)) if addr == p => Some(oc.clone()),
                    _ => cred.clone(),
                },
            );
            // keep the link up: redial with backoff whenever it drops
            std::thread::spawn(move || {
                let mut wait = 1u64;
                loop {
                    let t0 = Instant::now();
                    match dial(&p, sx.as_deref()) {
                        Ok(s) => run_link(
                            sh.clone(),
                            t.clone(),
                            atx.clone(),
                            ntx.clone(),
                            ctx.clone(),
                            s,
                            format!("to {p}"),
                            false,
                            None,
                            c.clone(),
                            p.clone(),
                        ),
                        Err(e) => crate::say!("gossip: cannot reach {p}: {e}"),
                    }
                    if t0.elapsed() > Duration::from_secs(120) {
                        wait = 1;
                    }
                    std::thread::sleep(Duration::from_secs(wait));
                    wait = (wait * 2).min(120);
                }
            });
        }
        Ok(Gossip {
            shared,
            rx,
            tx,
            ask_rx: Arc::new(Mutex::new(ask_rx)),
            answer_rx: Arc::new(Mutex::new(answer_rx)),
            answer_stash: Arc::new(Mutex::new(std::collections::VecDeque::new())),
            cosign_rx: Arc::new(Mutex::new(cosign_rx)),
            listen_addr,
            subs: vec![],
            delivered: Bounded::new(MAX_SEEN),
            pending: VecDeque::new(),
            socks: socks.map(String::from),
        })
    }

    pub fn listen_addr(&self) -> Option<std::net::SocketAddr> {
        self.listen_addr
    }

    /// Returns a clonable handle for link-local `LightAsk` / `LightAnswer` exchange.
    pub fn local_link(&self) -> LocalLink {
        LocalLink {
            shared: self.shared.clone(),
            ask_rx: self.ask_rx.clone(),
            answer_rx: self.answer_rx.clone(),
            answer_stash: self.answer_stash.clone(),
            cosign_rx: self.cosign_rx.clone(),
        }
    }

    /// Number of events currently stored in the gossip replay log (for diagnostics and tests).
    pub fn store_len(&self) -> usize {
        self.shared.lock().unwrap().store.len()
    }

    pub fn links(&self) -> usize {
        self.shared.lock().unwrap().links.len()
    }

    /// Waits until at least `n` links are up, or `timeout`.
    pub fn wait_links(&self, n: usize, timeout: Duration) -> usize {
        let end = Instant::now() + timeout;
        while self.links() < n && Instant::now() < end {
            std::thread::sleep(Duration::from_millis(200));
        }
        self.links()
    }

    pub fn socks(&self) -> Option<&str> {
        self.socks.as_deref()
    }

    /// Sends to every link, and to this node's own subscriptions (as a relay echoes).
    pub fn publish(&self, e: &Event) {
        if let Admit::New(line) = admit(&self.shared, e, "self") {
            forward(&self.shared.lock().unwrap(), &line, None);
            let _ = self.tx.send(e.clone());
        }
    }

    /// Adds a local subscription and delivers matching messages already in the log.
    pub fn subscribe(&mut self, id: &str, filters: Vec<Filter>) {
        let stored: Vec<Event> = self
            .shared
            .lock()
            .unwrap()
            .store
            .iter()
            .map(|x| x.0.clone())
            .collect();
        for e in stored {
            if !self.delivered.contains(&e.id) && filters.iter().any(|f| f.matches(&e)) {
                self.delivered.insert(e.id.clone());
                self.pending.push_back((id.to_string(), e));
            }
        }
        self.subs.retain(|(i, _)| i != id);
        self.subs.push((id.into(), filters));
    }

    pub fn unsubscribe(&mut self, id: &str) {
        self.subs.retain(|(i, _)| i != id);
    }

    pub fn next_event(&mut self, timeout: Duration) -> Option<(String, Event)> {
        if let Some(x) = self.pending.pop_front() {
            return Some(x);
        }
        let end = Instant::now() + timeout;
        loop {
            let left = end.saturating_duration_since(Instant::now());
            match self.rx.recv_timeout(left) {
                Ok(e) => {
                    if self.delivered.contains(&e.id) {
                        continue;
                    }
                    if let Some((sid, _)) = self
                        .subs
                        .iter()
                        .find(|(_, fs)| fs.iter().any(|f| f.matches(&e)))
                    {
                        self.delivered.insert(e.id.clone());
                        return Some((sid.clone(), e));
                    }
                }
                Err(RecvTimeoutError::Timeout) | Err(RecvTimeoutError::Disconnected) => {
                    return None
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    #[test]
    fn onion_only_refuses_anything_else() {
        let e = dial_as("127.0.0.1:9", None, true).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        let e = dial_as("example.com:80", Some("127.0.0.1:1"), true).unwrap_err();
        assert_eq!(e.kind(), std::io::ErrorKind::PermissionDenied);
        // an onion still goes to the proxy (refused here only because none listens)
        let e = dial_as("abc.onion:80", Some("127.0.0.1:1"), true).unwrap_err();
        assert_ne!(e.kind(), std::io::ErrorKind::PermissionDenied);
    }

    use super::*;

    fn ev(id: usize, t: u64, size: usize) -> (Event, Arc<str>) {
        let e = Event {
            id: format!("{id:064x}"),
            pubkey: String::new(),
            created_at: t,
            kind: 1,
            tags: vec![],
            content: "x".repeat(size),
            sig: String::new(),
        };
        let l: Arc<str> = serde_json::to_string(&e).unwrap().into();
        (e, l)
    }

    #[test]
    fn a_flooding_source_pushes_out_only_its_own() {
        let t = now();
        let mut s = Store::default();
        for i in 0..100 {
            let (e, l) = ev(i, t, 1_000);
            s.insert(e, l, "honest", t);
        }
        // one source sends far past the log's whole byte budget, in big messages
        for i in 100..(100 + (MAX_STORE_BYTES / (1 << 20)) * 3) {
            let (e, l) = ev(i, t, 1 << 20);
            s.insert(e, l, "flooder", t);
        }
        assert!(s.bytes <= MAX_STORE_BYTES);
        assert!(s.src_bytes["flooder"] <= MAX_SOURCE_BYTES);
        assert_eq!(
            s.src_bytes["honest"],
            s.by_src["honest"].len() * s.iter().next().unwrap().1.len()
        );
        assert_eq!(s.by_src["honest"].len(), 100, "the honest history stays");
        // many sources at once: the log stays within budget and the honest one still keeps its own
        for k in 0..20 {
            for i in 0..40 {
                let (e, l) = ev(10_000 + k * 100 + i, t, 1 << 20);
                s.insert(e, l, &format!("flood{k}"), t);
            }
        }
        assert!(s.bytes <= MAX_STORE_BYTES);
        assert_eq!(s.by_src["honest"].len(), 100);
    }

    #[test]
    fn racing_honest_messages_first_does_not_let_a_flooder_drop_them() {
        let t = now();
        let mut s = Store::default();
        // the attacker delivers 100 honest cases first; the honest link brings the same ones after
        for i in 0..100 {
            let (e, l) = ev(i, t, 1_000);
            s.insert(e.clone(), l.clone(), "racer", t);
            s.insert(e, l, "honest", t);
        }
        assert_eq!(s.len(), 100);
        // then floods far past every budget
        for i in 100..(100 + (MAX_STORE_BYTES / (1 << 20)) * 3) {
            let (e, l) = ev(i, t, 1 << 20);
            s.insert(e, l, "racer", t);
        }
        assert!(s.bytes <= MAX_STORE_BYTES);
        assert!(s.src_bytes["racer"] <= MAX_SOURCE_BYTES);
        for i in 0..100 {
            assert!(
                s.holds(&format!("{i:064x}"), "honest"),
                "honest case {i} kept"
            );
        }
        // and the count limit: tiny messages from many fresh sources still leave the honest ones
        for k in 0..60 {
            for i in 0..1_000 {
                let (e, l) = ev(1_000_000 + k * 1_000 + i, t, 1);
                s.insert(e, l, &format!("tiny{k}"), t);
            }
        }
        assert!(s.len() <= MAX_STORE);
        for i in 0..100 {
            assert!(s.holds(&format!("{i:064x}"), "honest"));
        }
        // a message held by one source alone does go when that source lets go
        let held: usize = s.src_count.values().sum();
        assert_eq!(
            held,
            s.by_src
                .values()
                .map(|q| q.iter().filter(|id| s.items.contains_key(*id)).count())
                .sum::<usize>()
        );
    }

    #[test]
    fn a_spent_stake_ends_its_link_and_an_unreachable_backend_ends_none() {
        use std::io::Read;
        let l = TcpListener::bind("127.0.0.1:0").unwrap();
        let addr = l.local_addr().unwrap();
        let sh = Arc::new(Mutex::new(Shared::default()));
        let mut far = vec![];
        let k = bitcoin::secp256k1::Keypair::from_seckey_slice(
            &bitcoin::secp256k1::Secp256k1::new(),
            &[7u8; 32],
        )
        .unwrap()
        .x_only_public_key()
        .0;
        for (id, stake) in [(1u64, "ok"), (2, "spent"), (3, "down")] {
            let near = TcpStream::connect(addr).unwrap();
            let (f, _) = l.accept().unwrap();
            f.set_read_timeout(Some(Duration::from_millis(300)))
                .unwrap();
            far.push(f);
            let (out, _rx) = std::sync::mpsc::sync_channel(1);
            let mut g = sh.lock().unwrap();
            g.links.insert(
                id,
                Link {
                    out,
                    incoming: true,
                    peer: String::new(),
                    since: Instant::now(),
                    useful: 0,
                    stream: Some(near),
                    authed: true,
                    src_label: String::new(),
                },
            );
            g.stakes.insert(id, (k, stake.into()));
            std::mem::forget(_rx);
        }
        let v: Verify = Arc::new(|_, s: &str| match s {
            "ok" => Ok(()),
            "down" => Err(format!("{UNAVAILABLE}: connection refused")),
            _ => Err("spent, or not an output".into()),
        });
        recheck(&sh, &v);
        let mut b = [0u8; 1];
        let closed: Vec<bool> = far
            .iter_mut()
            .map(|f| matches!(f.read(&mut b), Ok(0)))
            .collect();
        assert_eq!(closed, vec![false, true, false]);
    }

    #[test]
    fn old_messages_leave_the_log() {
        let t = now();
        let mut s = Store::default();
        let (e, l) = ev(1, t - KEEP_SECS - 10, 10);
        s.insert(e, l, "a", t - 120);
        let (e, l) = ev(2, t, 10);
        s.insert(e, l, "a", t);
        assert_eq!(s.len(), 1);
        assert_eq!(s.iter().next().unwrap().0.id, format!("{:064x}", 2));
    }

    #[test]
    fn light_messages_are_link_local_never_flooded_or_stored() {
        let secp = Secp256k1::new();
        let phone_kp = Keypair::new(&secp, &mut rand::thread_rng());
        let core_kp = Keypair::new(&secp, &mut rand::thread_rng());

        let core = Gossip::start(Some("127.0.0.1:0"), &[], None).unwrap();
        let addr = core.listen_addr().unwrap().to_string();
        let phone = Gossip::start(None, std::slice::from_ref(&addr), None).unwrap();
        let mut bystander = Gossip::start(None, std::slice::from_ref(&addr), None).unwrap();
        bystander.subscribe("all", vec![Filter::default()]);

        assert_eq!(core.wait_links(2, Duration::from_secs(5)), 2);
        assert_eq!(phone.wait_links(1, Duration::from_secs(5)), 1);
        assert_eq!(bystander.wait_links(1, Duration::from_secs(5)), 1);

        let ask = crate::wire::Msg::LightAsk {
            id: "01".repeat(16),
            locator: vec![],
            txids: vec![],
            outpoints: vec![],
            case_id: None,
            from_height: 0,
            from_index: 0,
            anchor_hash: None,
        };
        let ask_raw = crate::wire::sign(&phone_kp, 10, ask.clone());
        let phone_local = phone.local_link();
        let core_local = core.local_link();
        let bystander_local = bystander.local_link();

        phone_local.send_outbound(&ask_raw).unwrap();
        let (link_id, got_ask) = core_local
            .recv_ask(Duration::from_secs(5))
            .expect("core receives link-local LightAsk");
        assert_eq!(got_ask.msg, ask);

        let ans = crate::wire::Msg::LightAnswer {
            id: "01".repeat(16),
            ask_hash: crate::wire::light_ask_hash(&ask),
            tip_height: 10,
            tip_hash: "aa".repeat(32),
            headers_from: 10,
            headers: vec![],
            txs: vec![],
            outputs: vec![],
            records: vec![],
            records_through: (10, u32::MAX),
            covers: vec![],
        };
        let ans_raw = crate::wire::sign(&core_kp, 10, ans.clone());
        core_local.send_to(link_id, &ans_raw).unwrap();
        let (_plid, got_ans) = phone_local
            .recv_answer(Duration::from_secs(5))
            .expect("phone receives link-local LightAnswer");
        assert_eq!(got_ans.msg, ans);

        // Neither LightAsk nor LightAnswer entered the gossip replay store or reached bystander.
        assert_eq!(core.store_len(), 0);
        assert_eq!(phone.store_len(), 0);
        assert_eq!(bystander.store_len(), 0);
        assert!(bystander_local
            .recv_ask(Duration::from_millis(200))
            .is_none());
        assert!(bystander_local
            .recv_answer(Duration::from_millis(200))
            .is_none());
        assert!(bystander.next_event(Duration::from_millis(200)).is_none());

        // Attempting to smuggle a LightAsk inside a regular flooded gossip Event is dropped by admit().
        let smuggled = Event::new(
            &phone_kp,
            crate::nostr::kind::CASE,
            vec![],
            crate::wire::b64(&ask_raw),
        );
        phone.publish(&smuggled);
        assert_eq!(phone.store_len(), 0);
        assert_eq!(core.store_len(), 0);
        assert!(bystander.next_event(Duration::from_millis(300)).is_none());

        // has_logged_envelope_except rejects events only delivered by the excluded phone link/sender,
        // and accepts once an independent peer (bystander) delivers the same signed envelope.
        let dummy_raw = b"signed-alert-payload-bytes";
        let phone_id = hex::encode(phone_kp.x_only_public_key().0.serialize());
        let ev = Event::new(
            &phone_kp,
            crate::nostr::kind::CASE,
            vec![],
            crate::wire::b64(dummy_raw),
        );
        phone.publish(&ev);
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            !core_local.has_logged_envelope_except(dummy_raw, link_id, &phone_id),
            "envelope seen only from phone must not pass require_log_match"
        );
        let ev2 = Event::new(
            &core_kp,
            crate::nostr::kind::CASE,
            vec![],
            crate::wire::b64(dummy_raw),
        );
        bystander.publish(&ev2);
        std::thread::sleep(Duration::from_millis(200));
        assert!(
            core_local.has_logged_envelope_except(dummy_raw, link_id, &phone_id),
            "envelope also observed from independent mesh peer must pass require_log_match"
        );
    }
}
