//! What every role shares: an identity, a transport (Core-to-Core gossip, or relays for the earlier
//! tests), a chain connection, case keys, and a mailbox that
//! keeps messages until the step that needs them asks for them.
use crate::chain::Rpc;
use crate::gossip::{Credential, Demand, Gossip, Verify};
use crate::nostr::{kind, Client, Event, Filter};
use crate::wire::{self, b64, unb64, Envelope, Msg};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use musig2::secp::{Point, Scalar};
use std::collections::{HashMap, VecDeque};
use std::sync::Arc;
use std::time::{Duration, Instant};

/// How messages travel: the Specification's gossip between Cores (over Tor onion services), or
/// Nostr relays, kept only as the stand-in used by the earlier device tests.
pub enum Net {
    Gossip(Gossip),
    Relays(Client),
}

impl Net {
    pub fn publish(&self, e: &Event) {
        match self {
            Net::Gossip(g) => g.publish(e),
            Net::Relays(c) => c.publish(e),
        }
    }
    pub fn subscribe(&mut self, id: &str, f: Vec<Filter>) {
        match self {
            Net::Gossip(g) => g.subscribe(id, f),
            Net::Relays(c) => c.subscribe(id, f),
        }
    }
    pub fn next_event(&mut self, t: Duration) -> Option<(String, Event)> {
        match self {
            Net::Gossip(g) => g.next_event(t),
            Net::Relays(c) => c.next_event(t),
        }
    }
    pub fn relay_count(&self) -> usize {
        match self {
            Net::Gossip(g) => g.links(),
            Net::Relays(c) => c.relay_count(),
        }
    }
    pub fn local_link(&self) -> Option<crate::gossip::LocalLink> {
        match self {
            Net::Gossip(g) => Some(g.local_link()),
            Net::Relays(_) => None,
        }
    }
}

/// Bounds on what a hostile peer can make a node hold (see `gossip` for the link-level limits).
///
/// Messages of a *kept* case (one whose funded alert this node has checked, or that it takes part
/// in) are never pushed out by other traffic: author keys cost nothing, so no rule that ranks authors
/// can tell a flood from a busy honest party. A kept case is bounded instead, per sender: a case's
/// insiders (holders of its key) may each record `PER_SENDER_SEALED` messages in it, anyone else
/// `PER_SENDER_OPEN` plain ones (its archivists and the pool more, `PER_OFFICE`), from at most
/// `OPEN_SENDERS` distinct keys. Past a bound the newest
/// is not recorded, so what a case was built on (its alert, roster, incident) is never displaced.
/// Everything else shares the remaining room, oldest out first.
pub const MAX_BACKLOG: usize = 20_000;
pub const MAX_LOCKED: usize = 5_000;
pub const MAX_ADDRESSES: usize = 20_000;
pub const MAX_HISTORY: usize = 100_000;
pub const PER_SENDER_SEALED: usize = 256;
pub const PER_SENDER_OPEN: usize = 64;
/// The case's archivists and its pool do the case's work: one relayer seats, replaces and pays whole
/// review panels, and each signing round takes several messages. Under a stranger's bound a long review
/// silenced its own relayer, on every node, for good. They get a bound of their own that grows with the
/// chain, so no outage, however long, uses it up - but only the archivists of the roster the chain
/// confirmed and the pool whose key the case is under, only for the messages that work takes
/// (`office_msg`), and a long message counts as several (`weight`).
pub const PER_OFFICE: usize = 1_536;
pub const PER_OFFICE_BLOCK: usize = 4;
/// Archivists a case's roster can give that bound to: a caller names them, so not without end.
pub const OFFICE_ARCHIVISTS: usize = 16;
/// Blocks a review's missing log is waited for before the node goes on without it (`reviews_unread`).
pub const UNREAD_WAIT: u32 = 144;
/// How long after its commitment a review can still have bills to collect, for reading it again.
const REVIEW_LIVE: u32 = 1_008;
pub const OPEN_SENDERS: usize = 1_024;
pub const SEALED_SENDERS: usize = 256;

/// What a kept case has recorded, per sender, to bound it.
#[derive(Default)]
struct Kept {
    sealed: HashMap<String, usize>,
    open: HashMap<String, usize>,
    /// the case's oracle key, when known: what a bond offered for the case must be under
    oracle: Option<bitcoin::secp256k1::XOnlyPublicKey>,
    /// the archivists of its confirmed roster, the block they were last looked for at, and the block
    /// this node first recorded the case at
    archivists: Vec<String>,
    looked: Option<u32>,
    since: Option<u32>,
    /// each sender's plain anchored messages on record
    timed: HashMap<String, Timed>,
    /// the caller, and whoever a pool member's list counts among those that came: room is theirs whoever
    /// else crowds the case
    parties: std::collections::HashSet<String>,
    /// who each key was named by, of the pool: one member alone makes nobody a party
    named: HashMap<String, std::collections::HashSet<String>>,
}

/// A message whose block is known and that is not on record: its sender was past its bound, or was a stranger
/// in a crowded case. If an earlier anchor of it is read, or its sender turns out to be a party, it is read
/// again: what a node leaves out must not depend on what reached it first.
struct Spare {
    height: u32,
    sender: String,
    case: String,
    /// while there is room for it; the archivists have it otherwise
    event: Option<Event>,
}
/// Spare messages held whole.
const SPARE_EVENTS: usize = 4_096;
/// What the lists of checkpoints that no block anchors yet may hold: anyone can write one for nothing. The
/// oldest go first, and one that a block anchors after all is then a gap that the archivists fill.
const FRESH_LEAVES: usize = 400_000;
/// Messages listed by anchored checkpoints; past it, the lists of the older half of the blocks go.
const LISTED: usize = 1_000_000;
/// The subscription of a message that is read again: whoever acts on it had it before.
const AGAIN: &str = "\0again";

/// Spare messages remembered at all.
const SPARE: usize = 200_000;
/// Messages asked for in one step, and how many blocks the list of an anchor made here is kept for.
const ASKED: usize = 512;
const OWN_LIST_BLOCKS: u32 = 1_008;

/// Why nothing came of an event.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Unread {
    /// a message that counts from its block, and no block anchors it yet
    Wait,
    /// no key here opens it
    Sealed,
    /// it says nothing that counts, to any node: what it holds is no message of its sender, or is none that a
    /// block times
    Nothing,
    /// it was read before
    Known,
}

/// One sender's plain anchored messages of a case. What an unsigned case's record is made of must not depend
/// on the order in which a node received them (§3.6), so past a stranger's bound the first `PER_KEY` + 1 by
/// block are recorded all the same: with those a node knows of every block whether more than `PER_KEY` came
/// by then, and has all of them if not.
#[derive(Default)]
struct Timed(HashMap<[u8; 32], TimedAt>);

struct TimedAt {
    height: u32,
    /// the event that carried it
    id: String,
    /// recorded only as one of the first
    extra: bool,
}

#[cfg(test)]
#[test]
fn a_crowded_record_is_the_same_in_whatever_order_it_came() {
    use rand::seq::SliceRandom;
    let key = |i: usize| bitaid_core::hashes::sha256(&i.to_le_bytes());
    let bound = crate::keeping::PER_KEY;
    // what a node with this arrival order says of each block: the messages anchored by then, or too many
    let read = |v: &[(usize, u32)], within: usize| -> Vec<Option<std::collections::BTreeSet<usize>>> {
        let (mut t, mut has) = (Timed::default(), HashMap::<String, (usize, u32)>::new());
        for (n, (i, h)) in v.iter().enumerate() {
            let id = format!("{n}");
            if n < within {
                t.within(key(*i), *h, &id);
            } else if let Some(out) = t.beyond(key(*i), *h, &id) {
                out.iter().for_each(|x| assert!(has.remove(x).is_some()));
            } else {
                continue;
            }
            has.insert(id, (*i, *h));
        }
        assert!(has.len() <= within + bound + 1, "{}", has.len());
        (0..=60).map(|by| {
            let s: std::collections::BTreeSet<usize> = has.values().filter(|x| x.1 <= by).map(|x| x.0).collect();
            (s.len() <= bound).then_some(s)
        }).collect()
    };
    // 300 messages over 60 blocks, some of them anchored twice, and one block with more than the bound
    let mut v: Vec<(usize, u32)> = (0..300).map(|i| (i, 1 + (i as u32 * 7) % 60)).collect();
    v.extend((0..80).map(|i| (i, 1 + (i as u32 * 11) % 60)));
    let truth: Vec<Option<std::collections::BTreeSet<usize>>> = (0..=60).map(|by| {
        let s: std::collections::BTreeSet<usize> = v.iter().filter(|x| x.1 <= by).map(|x| x.0).collect();
        (s.len() <= bound).then_some(s)
    }).collect();
    assert!(truth.iter().any(|x| x.is_none()) && truth.iter().any(|x| x.as_ref().is_some_and(|s| s.len() > 20)));
    let newest_first = { let mut x = v.clone(); x.sort_by_key(|m| std::cmp::Reverse(m.1)); x };
    let mut orders = vec![newest_first];
    for _ in 0..30 {
        v.shuffle(&mut rand::thread_rng());
        orders.push(v.clone());
    }
    for o in &orders {
        assert_eq!(read(o, PER_SENDER_OPEN), truth);
        assert_eq!(read(o, 0), truth);
    }
}

impl Timed {
    /// The sender's bound let this one in.
    fn within(&mut self, m: [u8; 32], height: u32, id: &str) {
        if self.0.get(&m).is_none_or(|x| height < x.height) {
            self.0.insert(m, TimedAt { height, id: id.into(), extra: false });
        }
    }

    /// Whether to record one that the bound refused, and the events that leave the record for it.
    fn beyond(&mut self, m: [u8; 32], height: u32, id: &str) -> Option<Vec<String>> {
        let most = crate::keeping::PER_KEY + 1;
        if self.0.get(&m).is_some_and(|x| x.height <= height)
            || self.0.iter().filter(|(k, x)| **k != m && x.height <= height).count() >= most
        {
            return None;
        }
        let mut out = vec![];
        // (the same message under a later block says nothing more)
        out.extend(self.0.insert(m, TimedAt { height, id: id.into(), extra: true }).filter(|x| x.extra).map(|x| x.id));
        if self.0.values().filter(|x| x.extra).count() > most {
            let last = self.0.iter().filter(|x| x.1.extra).max_by_key(|x| (x.1.height, *x.0)).map(|x| *x.0);
            out.extend(last.and_then(|k| self.0.remove(&k)).map(|x| x.id));
        }
        Some(out)
    }
}

/// The messages the case's work takes: seating, disclosing and signing. An archivist or a pool member
/// sends anything else under a stranger's bound.
fn office_msg(m: &Msg) -> bool {
    matches!(m, Msg::Escalate { .. } | Msg::Seated { .. } | Msg::Reseated { .. } | Msg::ReviewSeats { .. }
        | Msg::ReviewKey { .. } | Msg::FeePaid { .. } | Msg::TierCommitted { .. } | Msg::SeizureRequest { .. }
        | Msg::SeizureSig { .. } | Msg::CosignRequest { .. } | Msg::PoolCommit { .. } | Msg::PoolPackage { .. }
        | Msg::PoolSigShare { .. } | Msg::AttestShare { .. } | Msg::ForfeitCosignReply { .. } | Msg::WithdrawalAuth { .. }
        | Msg::StorageQuote { .. } | Msg::HostCall { .. })
}

/// Of the reviews whose log is missing at `tip`, those missing for less than UNREAD_WAIT blocks. One that
/// arrived is forgotten; one waited for in vain stays given up on for as long as it is missing.
fn still_waited_for(since: &mut HashMap<String, u32>, mut missing: Vec<String>, tip: u32) -> Vec<String> {
    since.retain(|c, _| missing.contains(c));
    missing.retain(|c| *since.entry(c.clone()).or_insert(tip) + UNREAD_WAIT > tip);
    missing
}

/// What a message of `bytes` counts for against its sender's bound.
fn weight(bytes: usize) -> usize {
    1 + bytes / 8_192
}

/// How many plain messages of one case a sender may record.
fn open_bound(office: bool, since: u32, now: u32) -> usize {
    if office {
        PER_OFFICE.saturating_add(PER_OFFICE_BLOCK.saturating_mul(now.saturating_sub(since) as usize))
    } else {
        PER_SENDER_OPEN
    }
}

/// Drops, in one pass, the oldest tenth of the entries `keep` does not protect (amortised: a flood
/// past the bound costs one sweep per tenth of it, not a shift per message).
/// Opens a case's message with whichever key does: this node's own first, then each one a party offered.
fn open_with(own: Option<[u8; 32]>, offered: Option<&HashMap<String, [u8; 32]>>, case: &str, raw: &[u8]) -> Option<([u8; 32], Vec<u8>)> {
    let keys = own.into_iter().chain(offered.into_iter().flat_map(|m| m.values().copied()));
    keys.into_iter().find_map(|k| Some((k, wire::decrypt(&k, case.as_bytes(), raw)?)))
}

fn trim<T>(v: &mut VecDeque<T>, cap: usize, kept: impl Fn(&T) -> bool) {
    if v.len() <= cap {
        return;
    }
    let mut drop = (v.len() - cap).max(cap / 10);
    v.retain(|x| {
        if drop > 0 && !kept(x) {
            drop -= 1;
            false
        } else {
            true
        }
    });
    // everything left is kept and still over the bound: the oldest go all the same (a bound that
    // nothing can enforce is no bound, and every push would sweep the whole list for nothing)
    while v.len() > cap + cap / 10 {
        v.pop_front();
    }
}
/// Live coordination + tactical scene channel state attached to `Node` while a caller or
/// responder is in a seated case, so `Node::pull` keeps pumping stills, voice clips, positions,
/// on-scene attestations, and resolution signals through ballot, arbitration, and settlement.
pub struct ActiveChannelPump {
    pub case_id: String,
    pub me: String,
    pub caller_id: String,
    pub seats: Vec<String>,
    pub coord_key: Option<[u8; 32]>,
    pub scene_key: Option<[u8; 32]>,
    pub rl: crate::scene::ChannelRateLimiter,
    pub reg: crate::scene::UnitMemberRegistry,
    pub resolved: crate::scene::ResolvedTracker,
    pub alert_point: Option<(f64, f64)>,
    pub seen_hist: usize,
    pub sent_on_scene: bool,
    pub sent_resolve: bool,
    pub cancelled: bool,
    /// Optional initial responder fix `(lat, lon, accuracy_m, at_secs)` carried into seating so
    /// stationary responders already near the caller publish `"pos"` and verify on-scene at once.
    pub initial_pos: Option<(f64, f64, f32, u64)>,
    pub last_pos_sent: Option<(f64, f64, Instant)>,
    pub last_pos_log: Option<Instant>,
    pub last_pos_rx_log: Option<Instant>,
    /// Every point the caller has reported for this case (the alert anchor first, then live
    /// `"pos"` updates; capped, the anchor is never dropped). A seat counts as on scene when it is
    /// within 150 m of ANY of them, so a caller cannot deny arrival by moving the point away.
    pub caller_trail: Vec<(f64, f64)>,
}

impl ActiveChannelPump {
    /// Records a caller-reported point: it becomes the live `alert_point` and joins the trail.
    pub fn note_caller_point(&mut self, la: f64, lo: f64) {
        if self.caller_trail.is_empty() {
            if let Some(p) = self.alert_point {
                self.caller_trail.push(p);
            }
        }
        if self.caller_trail.len() >= 64 {
            self.caller_trail.remove(1.min(self.caller_trail.len() - 1));
        }
        self.caller_trail.push((la, lo));
        self.alert_point = Some((la, lo));
    }

    /// The caller-reported point nearest to `(la, lo)` (the arrival anchor for Q5 checks).
    pub fn arrival_anchor(&self, la: f64, lo: f64) -> Option<(f64, f64)> {
        self.caller_trail
            .iter()
            .copied()
            .chain(self.alert_point)
            .min_by(|a, b| {
                crate::scene::haversine_m(la, lo, a.0, a.1)
                    .total_cmp(&crate::scene::haversine_m(la, lo, b.0, b.1))
            })
    }
}

/// Blocks a sender's claimed height may run ahead of this node's chain.
pub const MAX_AHEAD: u32 = 6;

pub struct Node {
    /// called on every message as it is read off the network, before anything else handles it: for
    /// what must not wait on the main loop (an archivist admitting a case's uploaders while it is busy
    /// convening a review)
    pub observer: Option<Box<dyn FnMut(&Envelope)>>,
    pub name: String,
    pub keys: Keypair,
    pub client: Net,
    pub rpc: std::sync::Arc<Rpc>,
    /// Phone-side light client when `BITAID_CHAIN=core` (replaces background RPC reads).
    pub light: Option<std::sync::Arc<crate::light_client::CoreLight>>,
    pub case_keys: HashMap<String, [u8; 32]>,
    /// the key each party of a case says is the case's, for a node that no party answers for: all are
    /// tried, so a wrong one opens nothing and displaces nothing
    offered_keys: HashMap<String, HashMap<String, [u8; 32]>>,
    /// a responder whose footage is not saved yet, in a case that may end unsigned (§3.6): the pool's
    /// members, whose lists say who is seated
    pub footage_due: Option<Vec<String>>,
    /// where each service that announced itself says it is found: identity → (key, address), its latest word
    pub addresses: HashMap<String, (String, String)>,
    /// and when it may try again, after a try that did not save it
    pub footage_retry: Option<Instant>,
    /// verified messages not yet asked for
    backlog: VecDeque<(Envelope, Event)>,
    /// The exact location of each case, sealed to this node, as it arrived: noted the moment it is
    /// received, whatever the node is busy with (a responder must be able to set out at once)
    /// the sealed exact location received for each case this node accepted, from its caller alone:
    /// anyone can send one, so a forged one must neither shadow the caller's nor take its place
    /// (review of M4 step 1)
    pub places: HashMap<String, Vec<(String, String, Instant)>>,
    /// what this node expects of a case's location once it has accepted the alert: the caller who
    /// sends it and the commitment the alert made to it. Only a location that matches both is shown
    /// to an app (`Event::Location`)
    pub place_expect: HashMap<String, (String, String)>,
    /// Latest live caller position per case, from sealed `CallerUpdate` `"pos"` (joining window).
    pub caller_live_pos: HashMap<String, (f64, f64)>,
    /// Cases whose acceptance this responder confirmed; only these emit `Event::Location`.
    pub location_open: std::collections::HashSet<String>,
    /// when the node itself read each case's location (it may have arrived earlier, while busy)
    pub places_read: HashMap<String, Instant>,
    /// When the node last read its links: a long gap means the role was busy elsewhere while
    /// messages waited (logged, for the phone's slow steps)
    last_pull: Instant,
    /// every verified message this node has read, in arrival order: replayed by `arb::Replay`
    pub history: Vec<Envelope>,
    /// Per-case outgoing still rate limiter and pre-roster buffer (up to 2 newest stills).
    still_rl: crate::scene::ChannelRateLimiter,
    pending_stills: HashMap<String, VecDeque<(String, String, u64, String)>>,
    /// Per-case streaming BCAEN uploaders (§8) and pre-roster segment buffers.
    pub(crate) evidence_archivists: HashMap<String, Vec<String>>,
    pub(crate) evidence_streamers: HashMap<String, crate::blossom::EvidenceStreamer>,
    /// Cases whose `Msg::Evidence` has already been committed; never spawn a second streamer for them.
    pub(crate) evidence_committed: std::collections::HashSet<String>,
    pending_segments: HashMap<String, VecDeque<(String, String, String, bool, String, u64, u64)>>,
    /// Active seated-case coord + scene channel pump (runs on every `Node::pull`).
    pub(crate) active_channel: Option<ActiveChannelPump>,
    /// subscriptions whose messages only go to the history (read by replays), never to the mailbox
    history_only: std::collections::HashSet<String>,
    /// encrypted case messages whose key has not arrived yet
    locked: VecDeque<Event>,
    /// timed messages (see `Msg::timed`) no block has anchored yet, with the subscription each came
    /// by and the chain height when it arrived. They are delivered, at the height that anchors
    /// them, once the chain does.
    parked: VecDeque<(String, Event, u32)>,
    /// checkpoints read: message id -> the roots it is listed under
    listed: HashMap<String, Vec<String>>,
    /// checkpoint roots whose list this node has read
    roots: HashMap<String, u32>,
    /// lists of checkpoints that no block is known to anchor, in the order they came
    fresh: HashMap<String, Vec<String>>,
    fresh_order: VecDeque<String>,
    fresh_leaves: usize,
    /// the last block whose anchors were looked up among them
    settled: u32,
    spare: HashMap<String, Spare>,
    spare_events: usize,
    /// anchored messages that nothing can be read from, or that no key here opens (then with the case):
    /// they are here, so they are no gap
    void: HashMap<String, String>,
    /// what the archivists were asked for in vain: the block to ask at again, and how often so far
    gaps_asked: HashMap<String, (u32, u32)>,
    gaps_at: (u32, std::collections::HashSet<(u32, u32)>),
    /// the lists of anchors made here, and when: sent again once a block holds the root. A list sent before is
    /// one among any number that anyone writes for nothing, and need not be kept by anybody
    own_lists: HashMap<String, (Vec<String>, u32)>,
    /// BITAID_DEAF_AFTER (a test): once a message of this kind has arrived, the links' case messages
    /// are dropped, as a device whose link keeps dropping loses them
    deaf: (Option<String>, bool),
    /// BITAID_TEST_LOSE=kind+n: the n messages it lets through
    let_through: std::collections::HashSet<String>,
    /// this node's own timed messages not yet anchored: id -> the chain height when sent
    /// this node's own timed messages: the tip when sent, and how long it waits before anchoring
    /// one the checkpoints left out
    own_timed: HashMap<String, (u32, u32)>,
    /// ids this node has put in an anchor of its own, and the chain height when it did
    anchoring: HashMap<String, u32>,
    /// a pool member anchors checkpoints of what it holds: (its turn, of how many)
    pub anchorer: Option<(u32, u32)>,
    /// messages held back by BITAID_LAG: (when they are let through, subscription, event)
    lagged: VecDeque<(Instant, String, Event)>,
    /// an archivist keeps each case's open messages here, one signed event per line in
    /// `log-<case>`, each timed one after the checkpoint that anchors it: what `/log/<case>` serves
    pub log_dir: Option<std::path::PathBuf>,
    /// the id of every event read
    ids: std::collections::HashSet<String>,
    /// those read from an archivist's log and not yet seen on a link
    arch_ids: std::collections::HashSet<String>,
    /// transactions this node holds a tier commitment message for
    committed: std::collections::HashSet<String>,
    /// the (case, tier) of each tier commitment message held: another record on the chain for the
    /// same tier is one no panel made (anyone can write a record)
    tiers_read: std::collections::HashSet<(String, u32)>,
    /// cases whose log some archivist served here, with the tip then: a record of theirs already
    /// three blocks deep then and still unexplained is one no panel made
    fetched: HashMap<String, u32>,
    /// the cases the archivists list, when last asked, and the tip then: a case none of them held
    /// has no log to read for the records that were three blocks deep
    archive_list: Option<(std::collections::HashSet<String>, u32)>,
    /// archivists known (announced, or BITAID_ARCHIVES): where a case's log is fetched from
    pub archives: Vec<String>,
    /// whether this node reads past tiers it holds no messages for from the archivists (those whose
    /// work depends on every arbitrator's record: pool members, arbitrators, archivists, a party
    /// drawing a panel)
    pub follow_tiers: bool,
    /// cases whose log was asked for: (when, how many times)
    asked: HashMap<String, (Instant, u32)>,
    synced_tip: u32,
    /// cases and events taken from archivists so far
    pub from_archive: (u32, u32),
    anchored_last: u32,
    ticked: Instant,
    /// How long to wait between ticks: twice the last tick's own time, at least 1 s, at most 60 s.
    /// Over Tor a tick's chain reads take seconds; a node must not spend most of its time in them.
    tick_gap: Duration,
    /// A message already taken from the links to see whether more were waiting (see `pull_inner`)
    peeked: Option<(String, Event)>,
    /// When the archives were last asked for unread cases (in an app, at most once a minute: each
    /// ask crosses Tor, on the message thread)
    cases_asked: Option<Instant>,
    /// cases whose messages other traffic never pushes out, with their per-sender counts
    kept: HashMap<String, Kept>,
    /// the pool this node works with: its co-signing key and its members (see PER_OFFICE)
    pub pool_members: (String, std::collections::HashSet<String>),
    /// signing rounds under way for this node's distributions, polled and never waited on
    pub rounds: crate::pool::BillRounds,
    /// reviewed cases whose log this node lacks, and since which block (see `reviews_unread`)
    unread_since: HashMap<String, u32>,
    pub t0: Instant,
    last_sent: Instant,
    pace_ms: u64,
    height_cache: u32,
    height_at: Option<Instant>,
    pub passed: u32,
    pub failed: u32,
}

/// x-only key of a scalar, as a `bitcoin` key.
pub fn xo(s: &Scalar) -> XOnlyPublicKey {
    let p: Point = *s * musig2::secp::G;
    XOnlyPublicKey::from_slice(&p.serialize_xonly()).unwrap()
}

pub fn scalar_hex(s: &Scalar) -> String {
    hex::encode(s.serialize())
}

/// The link stake a node locks to dial a Core, for a link that receives (Specification §7.1: 20,000
/// sats; a relaying Core's is larger): a fidelity bond per identity. Scaled by SAT_SCALE on a test
/// chain, never below LINK_STAKE_FLOOR (an output must stay above dust).
pub const LINK_STAKE: u64 = 20_000;
pub const LINK_STAKE_FLOOR: u64 = 1_000;

/// The link stake in sats on this chain.
pub fn link_stake() -> u64 {
    crate::sats(LINK_STAKE).max(LINK_STAKE_FLOOR)
}

/// The script a link stake pays to: the link key alone (taproot, key path only).
pub fn link_spk(k: &XOnlyPublicKey) -> bitcoin::ScriptBuf {
    bitcoin::ScriptBuf::new_p2tr(&Secp256k1::verification_only(), *k, None)
}

/// Returns true if `pk_hex` (64-hex x-only pubkey) is registered in the Core owner's paired
/// device list (`BITAID_OWN_KEYS` or `BITAID_OWN_KEYS_FILE`). Paired devices on the owner's own
/// Home Node are exempt from the 20,000-sat third-party link stake (§7.1 / B.4).
pub fn is_own_paired_key(pk_hex: &str) -> bool {
    let want = pk_hex.trim().to_ascii_lowercase();
    if want.len() != 64 {
        return false;
    }
    if let Ok(raw) = crate::config::var("BITAID_OWN_KEYS") {
        if raw.split(',').any(|k| k.trim().eq_ignore_ascii_case(&want)) {
            return true;
        }
    }
    if let Ok(paths) = crate::config::var("BITAID_OWN_KEYS_FILE") {
        for p in paths.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
            if let Ok(txt) = std::fs::read_to_string(p) {
                if txt
                    .split(|c: char| c == ',' || c.is_whitespace())
                    .any(|k| k.trim().eq_ignore_ascii_case(&want))
                {
                    return true;
                }
            }
        }
    }
    false
}

/// A Core's check of a claimed link stake: paired owner devices in `own.keys` are exempt; all
/// third-party peers must prove an unspent, confirmed output paying at least the link stake to
/// the key alone.
pub fn link_verifier() -> Verify {
    let rpc = Arc::new(Rpc::from_env());
    Arc::new(move |k: &XOnlyPublicKey, stake: &str| {
        if is_own_paired_key(&k.to_string()) {
            return Ok(());
        }
        let op: bitcoin::OutPoint = stake.parse().map_err(|_| "not an outpoint".to_string())?;
        // a stake whose spend waits in the mempool no longer holds; a backend that cannot be asked
        // says nothing either way (the error starts with `UNAVAILABLE`, and a link is not cut for it)
        let (out, conf) = match rpc.utxo_state(&op) {
            Err(e) => return Err(format!("{}: {e}", crate::gossip::UNAVAILABLE)),
            Ok(None) => return Err("spent, or not an output".into()),
            Ok(Some(x)) => x,
        };
        if conf == 0 {
            return Err("not yet in a block".into());
        }
        if out.script_pubkey != link_spk(k) {
            return Err("does not pay the key".into());
        }
        if out.value.to_sat() < link_stake() {
            return Err(format!("{} sats, below the link stake", out.value.to_sat()));
        }
        Ok(())
    })
}

/// Several link credentials at once (the hostile-peer test needs seven): the usable ones kept, the
/// rest made in one transaction and one confirmation.
pub fn link_credentials(names: &[&str], rpc: &Rpc) -> Vec<Credential> {
    let dir = crate::config::var("BITAID_LINK_DIR").unwrap_or_else(|_| {
        format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into()))
    });
    let _ = std::fs::create_dir_all(&dir);
    let secp = Secp256k1::new();
    let load = |name: &str| -> Option<Credential> {
        let v: serde_json::Value =
            serde_json::from_str(&match crate::secrets::read(&format!("link_{name}.json"), &format!("{dir}/link_{name}.json")) {
                Ok(t) => t?,
                Err(e) => crate::stop(3, format!("[{name}] LINK_KEY_UNREADABLE: link_{name}.json exists but cannot be read ({e}); not making a new one")),
            })
            .ok()?;
        let sk = SecretKey::from_slice(&hex::decode(v["secret"].as_str()?).ok()?).ok()?;
        let kp = Keypair::from_secret_key(&secp, &sk);
        let stake = v["stake"].as_str()?.to_string();
        let (o, _) = rpc.confirmed_utxo(&stake.parse().ok()?)?;
        (o.script_pubkey == link_spk(&kp.x_only_public_key().0) && o.value.to_sat() >= link_stake())
            .then_some(Credential { keys: kp, stake })
    };
    let mut have: Vec<Option<Credential>> = names.iter().map(|n| load(n)).collect();
    let missing: Vec<usize> = (0..names.len()).filter(|i| have[*i].is_none()).collect();
    if !missing.is_empty() {
        let kps: Vec<Keypair> = missing.iter().map(|_| Keypair::new(&secp, &mut rand::thread_rng())).collect();
        let pay: Vec<(bitcoin::ScriptBuf, u64)> =
            kps.iter().map(|k| (link_spk(&k.x_only_public_key().0), link_stake())).collect();
        crate::say!("gossip: locking {} link stakes of {} sats in one transaction (once; reused while unspent)", kps.len(), link_stake());
        match rpc.pay_many(&pay) {
            Err(e) => crate::say!("gossip: cannot lock the link stakes ({e})"),
            Ok(txid) => {
            rpc.confirm(&[txid]);
            for (i, kp) in missing.iter().zip(kps) {
                let spk = link_spk(&kp.x_only_public_key().0);
                if let Some(vout) = (0..(pay.len() as u32 + 2)).find(|v| {
                    rpc.utxo(&bitcoin::OutPoint { txid, vout: *v }).map(|o| o.script_pubkey == spk).unwrap_or(false)
                }) {
                    let stake = format!("{txid}:{vout}");
                    let _ = crate::secrets::write(
                        &format!("link_{}.json", names[*i]),
                        &format!("{dir}/link_{}.json", names[*i]),
                        &serde_json::json!({"secret": hex::encode(kp.secret_bytes()), "stake": stake, "who": names[*i]}).to_string(),
                    );
                    have[*i] = Some(Credential { keys: kp, stake });
                }
            }
            }
        }
    }
    have.into_iter().flatten().collect()
}

/// This node's link credential: kept in BITAID_LINK_DIR (default ~/.bitaid) as link_<name>.json and
/// reused while its stake stays unspent; otherwise a new key and stake are made and confirmed (on a
/// test chain the secret is kept, so the stake can be spent back). BITAID_LINK_STAKE=0: none.
pub fn link_credential(name: &str, rpc: &Rpc) -> Option<Credential> {
    if crate::config::var("BITAID_LINK_STAKE").map(|v| v == "0").unwrap_or(false) {
        return None;
    }
    let dir = crate::config::var("BITAID_LINK_DIR").unwrap_or_else(|_| {
        format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into()))
    });
    let _ = std::fs::create_dir_all(&dir);
    let path = format!("{dir}/link_{name}.json");
    let secp = Secp256k1::new();
    let usable = |kp: &Keypair, stake: &str| {
        stake
            .parse::<bitcoin::OutPoint>()
            .ok()
            .and_then(|op| rpc.confirmed_utxo(&op))
            .map(|(o, _)| {
                o.script_pubkey == link_spk(&kp.x_only_public_key().0)
                    && o.value.to_sat() >= link_stake()
            })
            .unwrap_or(false)
    };
    let file = format!("link_{name}.json");
    let kept = match crate::secrets::read(&file, &path) {
        Ok(t) => t,
        // never a new key and stake in place of one that may exist
        Err(e) => crate::stop(3, format!("[{name}] LINK_KEY_UNREADABLE: {file} exists but cannot be read ({e}); not making a new one")),
    };
    if let Some(t) = kept {
        if let Ok(v) = serde_json::from_str::<serde_json::Value>(&t) {
            let kp = v["secret"]
                .as_str()
                .and_then(|h| hex::decode(h).ok())
                .and_then(|b| SecretKey::from_slice(&b).ok())
                .map(|sk| Keypair::from_secret_key(&secp, &sk));
            let stake = v["stake"].as_str().unwrap_or("").to_string();
            if let Some(kp) = kp {
                if usable(&kp, &stake) {
                    return Some(Credential { keys: kp, stake });
                }
            }
        }
    }
    let kp = Keypair::new(&secp, &mut rand::thread_rng());
    let spk = link_spk(&kp.x_only_public_key().0);
    crate::say!("[{name}] gossip: locking a link stake of {} sats (once; reused while unspent)", link_stake());
    let txid = match rpc.pay_many(&[(spk.clone(), link_stake())]) {
        Ok(t) => t,
        Err(e) => {
            // a Core refuses a link without a stake, so dialling on would only loop link up / link
            // down: stop here and say why
            crate::stop(3, format!("[{name}] LINK_STAKE_FAILED: cannot lock a link stake of {} sats ({e}); the wallet behind BITAID_RPC needs funds", link_stake()));
        }
    };
    rpc.confirm(&[txid]);
    let Some(vout) = (0..8u32).find(|v| {
        rpc.utxo(&bitcoin::OutPoint { txid, vout: *v })
            .map(|o| o.script_pubkey == spk)
            .unwrap_or(false)
    }) else {
        crate::stop(3, format!("[{name}] LINK_STAKE_FAILED: the link stake {txid} was sent but its output cannot be found"));
    };
    let stake = format!("{txid}:{vout}");
    let _ = crate::secrets::write(
        &file,
        &path,
        &serde_json::json!({"secret": hex::encode(kp.secret_bytes()), "stake": stake, "who": name}).to_string(),
    );
    Some(Credential { keys: kp, stake })
}

/// (tests, regtest only) Whether this node is told to lose messages of this kind: `kind`, or `kind+3` for those
/// after the first three, which `seen` counts.
fn lost(var: &str, e: &Event, seen: &mut std::collections::HashSet<String>) -> bool {
    let Ok(v) = crate::config::var(var) else { return false };
    let (kind, first) = v.split_once('+').map_or((v.as_str(), 0), |(k, n)| (k, n.parse().unwrap_or(0)));
    if e.tag("t") != Some(kind) || !crate::chain::on_regtest() {
        return false;
    }
    if seen.len() < first {
        seen.insert(e.id.clone());
    }
    !seen.contains(&e.id)
}

impl Node {
    pub fn new(name: &str, relays: &[String], rpc: Rpc, secret: Option<[u8; 32]>) -> Node {
        let secp = Secp256k1::new();
        let keys = match secret {
            Some(s) => Keypair::from_secret_key(&secp, &SecretKey::from_slice(&s).unwrap()),
            None => Keypair::new(&secp, &mut rand::thread_rng()),
        };
        let mut c = Client::new();
        let client = &mut c;
        for r in relays {
            crate::say!("[{name}] connecting to relay {r} …");
            let mut ok = false;
            for _ in 0..60 {
                if client.add_relay(r).is_ok() {
                    ok = true;
                    break;
                }
                std::thread::sleep(Duration::from_secs(1));
            }
            if !ok {
                crate::say!("[{name}] could not reach relay {r}");
            }
        }
        Self::with_net(name, Net::Relays(c), rpc, keys)
    }

    /// A node on Core-to-Core gossip: `listen` (if this is a Core others dial), `peers` to dial,
    /// `socks` (Tor) for onion peers. Waits up to `wait` for at least one link.
    pub fn gossip(
        name: &str,
        listen: Option<&str>,
        peers: &[String],
        socks: Option<&str>,
        rpc: Rpc,
        secret: Option<[u8; 32]>,
        wait: Duration,
    ) -> Node {
        // bonded links: a Core demands a proof of stake on every incoming link (BITAID_OPEN_LINKS=1
        // opens them, for tests); a node that dials proves with its link stake
        let demand = match listen {
            Some(l) if crate::config::var("BITAID_OPEN_LINKS").is_err() => {
                let mut names = vec![l.to_string()];
                if let Ok(v) = crate::config::var("BITAID_LINK_NAMES") {
                    names.extend(v.split(',').map(|x| x.trim().to_string()).filter(|x| !x.is_empty()));
                }
                Some(Demand {
                    verify: link_verifier(),
                    names,
                })
            }
            _ => None,
        };
        // Paired device dialling its own Core (§7.1): that one dial proves with the paired identity
        // key in the Core's `own.keys` and no stake. Every other peer (tip sources, other Cores)
        // still gets the staked link key, funded only if there is such a peer.
        let own = match (crate::config::var("BITAID_OWN_CORE").ok().as_deref(), secret, crate::config::var("BITAID_CORE_PEER")) {
            (Some("1"), Some(s), Ok(core)) if peers.iter().any(|p| *p == core) => {
                let kp = Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&s).unwrap());
                crate::say!("[{name}] gossip: own Core link proves with the paired key, no stake");
                Some((core, Credential { keys: kp, stake: String::new() }))
            }
            _ => None,
        };
        let others = peers.iter().any(|p| own.as_ref().is_none_or(|(c, _)| c != p));
        let cred = if others { link_credential(name, &rpc) } else { None };
        let g = Gossip::start_with_own(listen, peers, socks, demand, cred, own).expect("gossip listen");
        if let Some(l) = listen {
            crate::say!("[{name}] gossip: listening on {l}");
        }
        for p in peers {
            crate::say!(
                "[{name}] gossip: dialling {p}{} …",
                if socks.is_some() { " through Tor" } else { "" }
            );
        }
        if !peers.is_empty() {
            let n = g.wait_links(1, wait);
            if n == 0 {
                crate::say!("[{name}] gossip: no peer reachable yet; continuing, links retry in the background");
            }
        }
        Self::with_net(name, Net::Gossip(g), rpc, Self::keypair(secret))
    }

    fn keypair(secret: Option<[u8; 32]>) -> Keypair {
        let secp = Secp256k1::new();
        match secret {
            Some(s) => Keypair::from_secret_key(&secp, &SecretKey::from_slice(&s).unwrap()),
            None => Keypair::new(&secp, &mut rand::thread_rng()),
        }
    }

    fn with_net(name: &str, client: Net, rpc: Rpc, keys: Keypair) -> Node {
        let mut n = Self::bare(name, client, rpc, keys);
        // in an app the chain is read by a thread of its own, never on the message thread —
        // unless `BITAID_CHAIN=core` is active, in which case `CoreLight::follow` replaces it
        if crate::events::attached() && crate::config::var("BITAID_CHAIN").as_deref() != Ok("core")
        {
            Rpc::follow(&n.rpc);
        }
        // every node reads the checkpoints: they say which messages each anchor on chain timestamps
        n.client.subscribe("anchors", vec![Filter::kinds(&[kind::ANCHOR])]);
        // Keep registry-case history (bond registrations and 2FA enrolments/removals) from eviction.
        n.keep(&crate::arb::registry_case());
        n
    }

    fn bare(name: &str, client: Net, rpc: Rpc, keys: Keypair) -> Node {
        Node {
            name: name.into(),
            keys,
            client,
            rpc: std::sync::Arc::new(rpc),
            light: None,
            case_keys: HashMap::new(),
            offered_keys: HashMap::new(),
            footage_due: None,
            addresses: HashMap::new(),
            footage_retry: None,
            backlog: VecDeque::new(),
            places: HashMap::new(),
            place_expect: HashMap::new(),
            caller_live_pos: HashMap::new(),
            location_open: std::collections::HashSet::new(),
            places_read: HashMap::new(),
            last_pull: Instant::now(),
            history: vec![],
            still_rl: crate::scene::ChannelRateLimiter::default(),
            pending_stills: HashMap::new(),
            evidence_archivists: HashMap::new(),
            evidence_streamers: HashMap::new(),
            evidence_committed: std::collections::HashSet::new(),
            pending_segments: HashMap::new(),
            active_channel: None,
            observer: None,
            history_only: Default::default(),
            locked: VecDeque::new(),
            parked: VecDeque::new(),
            listed: HashMap::new(),
            roots: Default::default(),
            fresh: HashMap::new(),
            fresh_order: VecDeque::new(),
            fresh_leaves: 0,
            settled: 0,
            spare: HashMap::new(),
            spare_events: 0,
            void: HashMap::new(),
            gaps_asked: HashMap::new(),
            gaps_at: Default::default(),
            own_lists: HashMap::new(),
            let_through: Default::default(),
            deaf: (crate::config::var("BITAID_DEAF_AFTER").ok().filter(|v| !v.is_empty()), false),
            own_timed: HashMap::new(),
            anchoring: HashMap::new(),
            anchorer: None,
            lagged: VecDeque::new(),
            log_dir: None,
            ids: Default::default(),
            arch_ids: Default::default(),
            committed: Default::default(),
            tiers_read: Default::default(),
            fetched: Default::default(),
            archive_list: None,
            archives: crate::config::var("BITAID_ARCHIVES")
                .map(|v| v.split(',').filter(|x| !x.is_empty()).map(String::from).collect())
                .unwrap_or_default(),
            follow_tiers: false,
            asked: HashMap::new(),
            synced_tip: 0,
            from_archive: (0, 0),
            anchored_last: 0,
            ticked: Instant::now(),
            tick_gap: Duration::from_secs(1),
            peeked: None,
            cases_asked: None,
            kept: HashMap::new(),
            pool_members: Default::default(),
            rounds: Default::default(),
            unread_since: HashMap::new(),
            t0: Instant::now(),
            last_sent: Instant::now() - Duration::from_secs(10),
            pace_ms: crate::config::var("BITAID_PACE_MS")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(400),
            height_cache: 0,
            height_at: None,
            passed: 0,
            failed: 0,
        }
    }

    pub fn me(&self) -> String {
        hex::encode(self.keys.x_only_public_key().0.serialize())
    }

    pub fn log(&self, s: &str) {
        crate::say!(
            "[{} {:>7.2}s] {s}",
            self.name,
            self.t0.elapsed().as_secs_f64()
        );
        crate::events::emit(crate::events::Event::Log { node: self.name.clone(), text: s.to_string() });
    }

    pub fn check(&mut self, what: &str, ok: bool, detail: &str) {
        crate::events::emit(crate::events::Event::Check {
            node: self.name.clone(),
            what: what.to_string(),
            ok,
            detail: detail.to_string(),
        });
        if ok {
            self.passed += 1;
        } else {
            self.failed += 1;
        }
        let d = if detail.is_empty() {
            String::new()
        } else {
            format!(" — {detail}")
        };
        println!(
            "[{}] {} {what}{d}",
            if ok { "PASS" } else { "FAIL" },
            self.name
        );
        self.log(&format!("{} {what}{d}", if ok { "PASS" } else { "FAIL" }));
    }

    /// Signs and publishes; `enc` encrypts with the case key (the relay then sees only tags).
    pub fn send(
        &mut self,
        k: u16,
        tags: Vec<Vec<String>>,
        msg: Msg,
        enc: Option<&str>,
    ) -> String {
        self.send_with_raw(k, tags, msg, enc).0
    }

    fn send_with_raw(
        &mut self,
        k: u16,
        mut tags: Vec<Vec<String>>,
        msg: Msg,
        enc: Option<&str>,
    ) -> (String, Vec<u8>) {
        let name = msg.name();
        let timed = msg.timed();
        if let Msg::TierCommitted { txid, case_id, tier, .. } = &msg {
            self.committed.insert(txid.clone());
            self.tiers_read.insert((case_id.to_string(), *tier));
        }
        let h = self.height();
        let bytes = wire::sign(&self.keys, h, msg);
        let content = match enc {
            Some(case) => {
                let key = self.case_keys[case];
                tags.push(vec!["enc".into(), "1".into()]);
                b64(&wire::encrypt(&key, case.as_bytes(), &bytes))
            }
            None => b64(&bytes),
        };
        tags.push(vec!["t".into(), name.into()]);
        let e = Event::new(&self.keys, k, tags, content);
        // pace publishing: public relays rate-limit bursts from one key
        let gap = Duration::from_millis(self.pace_ms);
        let since = self.last_sent.elapsed();
        if since < gap {
            std::thread::sleep(gap - since);
        }
        self.client.publish(&e);
        // (tests) BITAID_TEST_GARBAGE: with its footage this node sends messages that say nothing, tagged as ones
        // that a block must time, in the open and as if sealed
        if name == "evidence" && crate::config::var("BITAID_TEST_GARBAGE").is_ok_and(|x| x == self.name) {
            for enc in [vec![], vec![vec!["enc".to_string(), "1".into()]]] {
                let c = e.tag("c").unwrap_or_default().to_string();
                let t = [vec![vec!["c".into(), c], vec!["t".into(), "flag".into()]], enc].concat();
                self.client.publish(&Event::new(&self.keys, k, t, b64(b"nothing")));
            }
        }
        self.last_sent = Instant::now();
        if timed {
            // a seat offer anchors itself as soon as one checkpoint has left it out: its draw counts
            // offers anchored up to two blocks before it, and two periods would come too late, so
            // one anchorer could keep it out of the draw (review finding)
            let p = crate::checkpoint_blocks();
            let wait = if matches!(name, "seat-offer" | "seated" | "reseated" | "relock-request") { p + 2 } else { 2 * p + 2 };
            let h = self.height();
            self.own_timed.insert(e.id.clone(), (h, wait));
        }
        (e.id, bytes)
    }

    /// The first block that anchors message `id` on chain: alone, or in a checkpoint this node has
    /// the list of. Under `BITAID_CHAIN=core`, reads from `CoreLight` with zero RPC calls.
    pub fn anchor_height(&self, id: &str) -> Option<u32> {
        let roots = self.listed.get(id);
        if let Some(cl) = &self.light {
            return std::iter::once(id)
                .chain(roots.into_iter().flatten().map(|r| r.as_str()))
                .filter_map(|r| cl.anchored(r))
                .min();
        }
        self.rpc.ledger(|l| {
            std::iter::once(id)
                .chain(roots.into_iter().flatten().map(|r| r.as_str()))
                .filter_map(|r| l.anchored(r))
                .min()
        })
    }

    /// Waits until the chain anchors message `id` (one of this node's own), and returns the block.
    pub fn wait_anchored(&mut self, id: &str, timeout: Duration) -> Option<u32> {
        let end = Instant::now() + timeout;
        loop {
            if let Some(cl) = &self.light {
                let _ = cl.sync_anchors(Duration::from_secs(2));
            } else {
                self.rpc.sync();
            }
            if let Some(h) = self.anchor_height(id) {
                return Some(h);
            }
            if Instant::now() >= end {
                return None;
            }
            self.pull(Duration::from_millis(500));
        }
    }

    /// Once a second: delivers the parked messages the chain now anchors, and anchors what is this
    /// node's to anchor. A pool member anchors a checkpoint of every timed message it holds, on its
    /// turn; any node anchors its own timed message that no checkpoint took up in time.
    fn tick(&mut self) {
        if self.ticked.elapsed() < self.tick_gap {
            return;
        }
        let t0 = Instant::now();
        self.ticked = t0;
        self.tick_inner();
        self.tick_gap = (t0.elapsed() * 2).clamp(Duration::from_secs(1), Duration::from_secs(60));
    }

    /// Reads the parked messages that the chain now anchors.
    fn deliver(&mut self, tip: u32) {
        for (sub, e, at) in std::mem::take(&mut self.parked) {
            let got = if self.anchor_height(&e.id).is_some() { self.take(&e) } else { Err(Unread::Wait) };
            match got {
                Ok(env) if sub != AGAIN && !self.history_only.contains(&sub) => self.push_backlog(env, e),
                Err(Unread::Wait) if tip.saturating_sub(at) < 4_032 => self.parked.push_back((sub, e, at)),
                _ => {}
            }
        }
    }

    fn tick_inner(&mut self) {
        self.settle();
        if self.follow_tiers && !self.archives.is_empty() {
            self.rpc.sync();
            self.sync_cases();
        }
        if self.parked.is_empty() && self.own_timed.is_empty() {
            return;
        }
        let tip = if let Some(cl) = &self.light {
            let min_gap = if cl.is_active_case() {
                Duration::from_secs(2)
            } else {
                Duration::from_secs(cl.median_block_spacing_secs().max(60))
            };
            let _ = cl.sync_anchors(min_gap);
            crate::light_client::ChainSource::height(cl.as_ref())
        } else {
            self.rpc.sync();
            self.rpc.ledger(|l| l.tip()).unwrap_or(0)
        };
        self.settle();
        self.deliver(tip);
        let own: Vec<String> = self.own_timed.keys().cloned().collect();
        for id in own {
            if self.anchor_height(&id).is_some() {
                self.own_timed.remove(&id);
            }
        }
        // anchor
        let period = crate::checkpoint_blocks();
        let retry = period + 3;
        self.anchoring.retain(|_, h| tip.saturating_sub(*h) < retry);
        let mut leaves: Vec<String> = vec![];
        if let Some((turn, of)) = self.anchorer {
            // on this member's turn, everything parked; out of turn, what has waited two periods
            let mine = (tip / period) % of.max(1) == turn && tip.saturating_sub(self.anchored_last) >= period;
            // (what is parked in the open was read, and counts from its block. Of what is sealed only its case is
            // known, so it has to be one this member follows; its sender can anchor any other)
            let theirs = |e: &Event| e.tag("enc") != Some("1") || e.tag("c").is_some_and(|c| self.kept.contains_key(c));
            for (_, e, at) in self.parked.iter().filter(|x| theirs(&x.1)) {
                if (mine || tip.saturating_sub(*at) >= 2 * period + 2) && !self.anchoring.contains_key(&e.id) {
                    leaves.push(e.id.clone());
                }
            }
        }
        // this node's own, left out for two periods
        for (id, (at, wait)) in &self.own_timed {
            if tip.saturating_sub(*at) >= *wait && !self.anchoring.contains_key(id) && !leaves.contains(id) {
                leaves.push(id.clone());
            }
        }
        leaves.sort();
        leaves.dedup();
        leaves.truncate(4_096);
        let Some(root) = crate::ledger::checkpoint_root(&leaves) else { return };
        let Some(r32) = wire::h32(&root) else { return };
        // whether it is published or not, these are not tried again for a few blocks
        for l in &leaves {
            self.anchoring.insert(l.clone(), tip);
        }
        self.anchored_last = tip;
        match self.rpc.record(&crate::ledger::anchor_record(&r32)) {
            Ok(txid) => {
                if leaves.len() > 1 {
                    self.own_lists.retain(|_, l| tip.saturating_sub(l.1) < OWN_LIST_BLOCKS);
                    self.own_lists.insert(root.clone(), (leaves.clone(), tip));
                    self.send(kind::ANCHOR, vec![], Msg::Checkpoint { leaves: leaves.clone() }, None);
                }
                self.log(&format!("anchored {} message(s) — {}", leaves.len(), crate::pre(&txid.to_string(), 16)));
            }
            Err(e) => self.log(&format!("anchor not published: {e}")),
        }
    }

    /// Reads a checkpoint's list. It counts for nothing until a block anchors its root: anyone can write a
    /// list, so one that no block bears out must never take the place of one that a block does.
    fn note_checkpoint(&mut self, leaves: &[String]) {
        if leaves.len() < 2 || leaves.len() > 4_096 {
            return;
        }
        let Some(root) = crate::ledger::checkpoint_root(leaves) else { return };
        if self.roots.contains_key(&root) || self.fresh.contains_key(&root) {
            return;
        }
        let at = match &self.light {
            Some(cl) => cl.anchored(&root),
            None => self.rpc.ledger(|l| l.anchored(&root)),
        };
        if let Some(h) = at {
            return self.list(root, leaves.to_vec(), h);
        }
        // (a short list costs some room too)
        let weight = |l: &[String]| l.len() + 8;
        self.fresh_leaves += weight(leaves);
        self.fresh.insert(root.clone(), leaves.to_vec());
        self.fresh_order.push_back(root);
        while self.fresh_leaves > FRESH_LEAVES {
            let Some(r) = self.fresh_order.pop_front() else { break };
            if let Some(l) = self.fresh.remove(&r) {
                self.fresh_leaves -= weight(&l);
            }
        }
    }

    /// Looks up the lists that waited for a block among the anchors of the blocks read since.
    fn settle(&mut self) {
        let mut found: Vec<(u32, String)> = match &self.light {
            Some(cl) => self.fresh.keys().chain(self.own_lists.keys()).filter_map(|r| Some((cl.anchored(r)?, r.clone()))).collect(),
            None => {
                let (tip, v) = self.rpc.ledger(|l| {
                    let tip = l.tip().unwrap_or(0);
                    if tip == self.settled {
                        return (tip, vec![]);
                    }
                    // (some blocks again, in case the last ones were replaced)
                    let from = self.settled.min(tip).saturating_sub(10);
                    (tip, l.anchors.iter().filter(|a| a.1 >= from && (self.fresh.contains_key(&a.0) || self.own_lists.contains_key(&a.0))).map(|a| (a.1, a.0.clone())).collect())
                });
                self.settled = tip;
                v
            }
        };
        found.sort();
        found.dedup_by(|a, b| a.1 == b.1);
        for (h, root) in found {
            let waited = self.fresh.remove(&root);
            if let Some(l) = &waited {
                self.fresh_leaves -= l.len() + 8;
            }
            let own = self.own_lists.remove(&root).map(|x| x.0);
            if let Some(leaves) = &own {
                self.send(kind::ANCHOR, vec![], Msg::Checkpoint { leaves: leaves.clone() }, None);
            }
            if let Some(l) = own.or(waited).filter(|_| !self.roots.contains_key(&root)) {
                self.list(root, l, h);
            }
        }
        if self.fresh_order.len() > 2 * self.fresh.len() + 1_000 {
            let fresh = &self.fresh;
            self.fresh_order.retain(|r| fresh.contains_key(r));
        }
    }

    /// Takes the list of a checkpoint that block `h` anchors.
    fn list(&mut self, root: String, leaves: Vec<String>, h: u32) {
        for l in &leaves {
            self.listed.entry(l.clone()).or_default().push(root.clone());
        }
        self.roots.insert(root.clone(), h);
        if self.log_dir.is_some() {
            // (whoever signs a list, its root is what the chain bears out)
            let m = wire::sign(&self.keys, h, Msg::Checkpoint { leaves: leaves.clone() });
            self.store(&root, &Event::new(&self.keys, kind::ANCHOR, vec![], b64(&m)));
        }
        self.count_earlier(&root, &leaves, h);
        if self.listed.len() > LISTED {
            // the lists and their roots go together: a block whose lists are gone is a gap, never a known one
            let mut hs: Vec<u32> = self.roots.values().copied().collect();
            hs.sort();
            let cut = hs[hs.len() / 2];
            self.roots.retain(|_, h| *h > cut);
            let roots = &self.roots;
            self.listed.retain(|_, v| {
                v.retain(|r| roots.contains_key(r));
                !v.is_empty()
            });
        }
    }

    /// A message counts from the first block that anchors it, on every node alike. One that was read when only
    /// a later checkpoint with it was known here counts from the earlier one as soon as that is read, and one
    /// that was left out for its later block is read again.
    fn count_earlier(&mut self, root: &str, leaves: &[String], at: u32) {
        let read: std::collections::HashSet<&String> = leaves.iter().filter(|l| self.ids.contains(*l)).collect();
        if read.is_empty() {
            return;
        }
        let mut cases: std::collections::BTreeSet<String> = Default::default();
        for x in self.history.iter_mut().filter(|x| x.height > at && x.msg.timed() && read.contains(&x.seen.id)) {
            x.height = at;
            let Some(c) = x.msg.case_id() else { continue };
            cases.insert(c.to_string());
            let t = self.kept.get_mut(c).and_then(|k| k.timed.get_mut(&x.sender)).filter(|_| !x.seen.sealed);
            // (by what it says: another event with the same message may be the one counted)
            if let Some(t) = t.and_then(|t| t.0.get_mut(&crate::keeping::digest(x))).filter(|t| t.height > at) {
                t.height = at;
                t.id = x.seen.id.clone();
            }
        }
        // a reader of an archivist's log must find the earlier block too
        if let (Some(dir), Some(line)) = (&self.log_dir, self.stored(root)) {
            use std::io::Write;
            for c in cases.iter().filter(|c| c.len() == 64 && c.bytes().all(|x| x.is_ascii_hexdigit())) {
                if let Ok(mut f) = std::fs::OpenOptions::new().append(true).open(dir.join(format!("log-{c}"))) {
                    let _ = f.write_all(line.as_bytes());
                }
            }
        }
        let l: Vec<String> = leaves.iter().filter(|l| self.spare.get(*l).is_some_and(|s| s.height > at)).cloned().collect();
        self.reread(l);
    }

    /// The chain height, refreshed at most every 10 s, so a slow chain connection never delays
    /// sending a message (the height in an envelope is informational). Under `BITAID_CHAIN=core`,
    /// reads from `CoreLight` with zero RPC calls.
    pub fn height(&mut self) -> u32 {
        if let Some(cl) = &self.light {
            let h = crate::light_client::ChainSource::height(cl.as_ref());
            self.height_cache = h;
            return h;
        }
        if self
            .height_at
            .map(|t| t.elapsed() > Duration::from_secs(10))
            .unwrap_or(true)
        {
            let h = self.rpc.height();
            if h > 0 || self.height_at.is_none() {
                self.height_cache = h;
            }
            self.height_at = Some(Instant::now());
        }
        self.height_cache
    }

    /// Marks a case as kept: its messages are no longer pushed out by other traffic (see MAX_HISTORY).
    pub fn keep(&mut self, case: &str) {
        self.kept.entry(case.into()).or_default();
    }
    /// The pool whose cases this node follows. It may be learned after some of their messages were read.
    pub fn set_pool(&mut self, key: &str, members: &[String]) {
        self.pool_members = (key.into(), members.iter().cloned().collect());
        crate::keeping::know_pool(key, members);
        for c in self.kept.keys().cloned().collect::<Vec<_>>() {
            self.recount(&c);
        }
    }

    /// Counts again whom the pool's lists on record name.
    fn recount(&mut self, case: &str) {
        let lists: Vec<(String, Vec<String>)> = self
            .history
            .iter()
            .filter_map(|e| match &e.msg {
                Msg::IntakeList { case_id, accepts, .. } if case_id == case => Some((e.sender.clone(), accepts.iter().map(|x| x.0.clone()).collect())),
                _ => None,
            })
            .collect();
        lists.into_iter().for_each(|(w, l)| self.name(case, &w, l));
    }

    /// Keeps a case and records its oracle key (from its checked alert).
    pub fn keep_under(&mut self, case: &str, oracle_key: &str, caller: &str) {
        let k = self.kept.entry(case.into()).or_default();
        k.oracle = wire::xonly(oracle_key);
        k.parties.insert(caller.into());
        // what came before the alert was recorded without a count
        for e in self.history.iter().filter(|e| e.height > 0 && !e.seen.sealed && e.msg.timed() && e.msg.case_id() == Some(case)) {
            k.timed.entry(e.sender.clone()).or_default().within(crate::keeping::digest(e), e.height, &e.seen.id);
        }
        self.welcome(case, [caller.into()].into());
        self.recount(case);
    }

    /// `by` lists `who` among those that came to a case. Named by most of the pool, a key is of the case, as it
    /// is for the intake (§3.6): room is its own from here on. One member alone could name any number.
    fn name(&mut self, case: &str, by: &str, who: Vec<String>) {
        let pool = &self.pool_members;
        let Some(k) = self.kept.get_mut(case) else { return };
        if !k.oracle.is_some_and(|o| o.to_string() == pool.0) || !pool.1.contains(by) {
            return;
        }
        let mut new = std::collections::HashSet::new();
        for w in who.into_iter().take(crate::stall_live::MAX_ACCEPTS) {
            let n = k.named.entry(w.clone()).or_default();
            n.insert(by.into());
            if 2 * n.len() > pool.1.len() && k.parties.insert(w.clone()) {
                new.insert(w);
            }
        }
        self.welcome(case, new);
    }

    /// What was left out of the record of those who turn out to be of the case is read again.
    fn welcome(&mut self, case: &str, new: std::collections::HashSet<String>) {
        if new.is_empty() {
            return;
        }
        let l: Vec<String> = self.spare.iter().filter(|(_, s)| s.case == case && new.contains(&s.sender)).map(|x| x.0.clone()).collect();
        self.reread(l);
    }

    /// Reads messages left out of the record again, from here or, if they are not held, from the archivists.
    fn reread(&mut self, ids: Vec<String>) {
        for id in ids {
            let Some(s) = self.spare.remove(&id) else { continue };
            self.ids.remove(&id);
            if let Some(e) = s.event {
                self.spare_events -= 1;
                self.parked.push_back((AGAIN.into(), e, s.height));
            }
        }
    }

    fn set_aside(&mut self, e: Option<&Event>, id: &str, height: u32, sender: &str, case: &str) {
        let event = e.filter(|_| self.spare_events < SPARE_EVENTS).cloned();
        self.spare_events += usize::from(event.is_some());
        self.spare.insert(id.into(), Spare { height, sender: sender.into(), case: case.into(), event });
        if self.spare.len() > SPARE {
            // (those of keys that no member of the pool ever named, which can have no part in the case)
            let kept = &self.kept;
            self.spare.retain(|_, s| kept.get(&s.case).is_some_and(|k| k.named.contains_key(&s.sender) || k.parties.contains(&s.sender)));
            self.spare_events = self.spare.values().filter(|s| s.event.is_some()).count();
        }
    }
    /// A case that is over (settled, refunded, its seizure distributed) is kept no longer: its
    /// messages age out of the history like any others.
    pub fn unkeep(&mut self, case: &str) {
        self.kept.remove(case);
    }

    pub fn send_case(&mut self, case: &str, to: &[String], msg: Msg, encrypted: bool) -> String {
        self.keep(case);
        let mut tags = vec![vec!["c".into(), case.into()]];
        for p in to {
            tags.push(vec!["p".into(), p.clone()]);
        }
        self.send(
            kind::CASE,
            tags,
            msg,
            if encrypted { Some(case) } else { None },
        )
    }

    /// Sends a cleartext case message and returns `(event_id, raw_signed_bytes)`.
    pub fn send_case_raw(&mut self, case: &str, to: &[String], msg: Msg) -> (String, Vec<u8>) {
        self.keep(case);
        let mut tags = vec![vec!["c".into(), case.into()]];
        for p in to {
            tags.push(vec!["p".into(), p.clone()]);
        }
        self.send_with_raw(kind::CASE, tags, msg, None)
    }

    pub fn subscribe(&mut self, id: &str, filters: Vec<Filter>) {
        self.client.subscribe(id, filters);
    }

    /// Reads every message matching `filters` into the history only (for replays across cases, such as
    /// arbitrators' momentum), not into the mailbox. Add it after the subscriptions whose messages the
    /// node acts on: a message goes to the first subscription it matches.
    pub fn subscribe_history(&mut self, id: &str, filters: Vec<Filter>) {
        self.history_only.insert(id.to_string());
        self.client.subscribe(id, filters);
    }

    fn decode(&mut self, e: &Event) -> Option<Envelope> {
        self.take(e).ok()
    }

    /// Reads an event, and accounts for it if a block anchors it. What says nothing to anybody is no gap: else
    /// anyone could have garbage anchored, and every node would wait for ever for what is in it.
    fn take(&mut self, e: &Event) -> Result<Envelope, Unread> {
        // BITAID_TEST_LOSE_ALL: nor from anywhere else
        if lost("BITAID_TEST_LOSE_ALL", e, &mut Default::default()) {
            return Err(Unread::Known);
        }
        let r = self.read(e);
        let timed = r.as_ref().map_or_else(|_| e.tag("t").is_some_and(wire::timed_name), |x| x.msg.timed());
        if timed && !matches!(r, Err(Unread::Wait | Unread::Known)) && self.anchor_height(&e.id).is_some() {
            if r == Err(Unread::Nothing) {
                self.void.insert(e.id.clone(), String::new());
            }
            self.store(&e.id, e);
        }
        r
    }

    fn read(&mut self, e: &Event) -> Result<Envelope, Unread> {
        let raw = unb64(&e.content).ok_or(Unread::Nothing)?;
        let bytes = if e.tag("enc") == Some("1") {
            let case = e.tag("c").ok_or(Unread::Nothing)?.to_string();
            let (own, offered) = (self.case_keys.get(&case).copied(), self.offered_keys.get(&case));
            match open_with(own, offered, &case, &raw) {
                Some((k, b)) => {
                    // (a key someone offered serves as the case's once it opens a message of it)
                    self.case_keys.entry(case).or_insert(k);
                    b
                }
                // no key here opens it (yet): kept, within a bound, in case the right one arrives. The one this
                // node has may be a wrong one
                None => {
                    if !self.locked.iter().any(|x| x.id == e.id) {
                        self.locked.push_back(e.clone());
                    }
                    if self.locked.len() > MAX_LOCKED {
                        let was: Vec<(String, String)> =
                            self.locked.iter().map(|x| (x.id.clone(), x.tag("c").unwrap_or_default().to_string())).collect();
                        let kept = &self.kept;
                        trim(&mut self.locked, MAX_LOCKED, |x| x.tag("c").is_some_and(|c| kept.contains_key(c)));
                        // one that a block anchors was here: if a key for its case comes, it is asked for again
                        let left: std::collections::HashSet<String> = self.locked.iter().map(|x| x.id.clone()).collect();
                        let gone: Vec<_> = was.into_iter().filter(|x| !left.contains(&x.0) && self.anchor_height(&x.0).is_some()).collect();
                        self.void.extend(gone);
                    }
                    return Err(Unread::Sealed);
                }
            }
        } else {
            raw
        };
        let env = wire::verify(&bytes).map_err(|_| Unread::Nothing)?;
        if crate::config::var("BITAID_DEBUG_RX").is_ok() {
            let mine = self.height();
            eprintln!("[{}] rx {} from {} h={} (mine {mine})", self.name, env.msg.name(), &env.sender[..8.min(env.sender.len())], env.height);
        }
        // the Bitaid signature and the event must be by the same key, written one way only (lower-case
        // hex): keys are compared as text, so another spelling of one key would count as another party
        if env.sender != e.pubkey
            || env.sender.len() != 64
            || !env.sender.bytes().all(|c| c.is_ascii_digit() || (b'a'..=b'f').contains(&c))
        {
            return Err(Unread::Nothing);
        }
        // a sender claiming to see blocks this node's chain does not have is lying or on another
        // chain; acting on it could set draws and deadlines by a future that never comes
        // (a timed one counts from its anchor, whatever it claims)
        if !env.msg.timed() && env.height > self.height() + MAX_AHEAD {
            self.height_at = None;
            let h = self.height();
            if h > 0 && env.height > h + MAX_AHEAD {
                self.log(&format!(
                    "refused {} from {}: claims height {} (chain at {h})",
                    env.msg.name(),
                    &env.sender[..8.min(env.sender.len())],
                    env.height
                ));
                return Err(Unread::Nothing);
            }
        }
        let mut env = env;
        env.seen = wire::Seen { id: e.id.clone(), sealed: e.tag("enc") == Some("1") };
        if let Msg::Checkpoint { leaves } = &env.msg {
            self.note_checkpoint(leaves);
            return Err(Unread::Nothing);
        }
        if let Msg::Announce { key, url, .. } = &env.msg {
            // (no case's message, so the history does not keep it)
            if url.starts_with("http") && url.len() <= 256 && key.len() <= 128 && (self.addresses.len() < MAX_ADDRESSES || self.addresses.contains_key(&env.sender)) {
                self.addresses.insert(env.sender.clone(), (key.clone(), url.clone()));
            }
        }
        match &env.msg {
            Msg::Announce { role, url, .. } if role == "archivist" && url.starts_with("http") => {
                if !self.archives.contains(url) && self.archives.len() < 64 {
                    self.archives.push(url.clone());
                }
            }
            Msg::TierCommitted { txid, case_id, tier, .. } => {
                self.committed.insert(txid.clone());
                self.tiers_read.insert((case_id.to_string(), *tier));
            }
            _ => {}
        }
        // a timed message counts from the block that anchors it, and not before
        if env.msg.timed() {
            env.height = self.anchor_height(&e.id).ok_or(Unread::Wait)?;
        }
        if !self.ids.insert(e.id.clone()) {
            // read before. A message first read from an archivist's log went into the record only;
            // when a link then brings it, it is still handed on, once, so whoever is working the
            // case acts on it. Anything else read twice is dropped
            return self.arch_ids.remove(&e.id).then_some(env).ok_or(Unread::Known);
        }
        if let Some(f) = self.observer.as_mut() {
            f(&env);
        }
        let now = if self.kept.is_empty() { 0 } else { self.height() };
        let size = weight(e.content.len());
        let office = e.tag("enc") != Some("1") && self.in_office(&env, size, now);
        let digest = (env.msg.timed() && !env.seen.sealed).then(|| crate::keeping::digest(&env));
        let mut out: Vec<String> = vec![];
        if let Some(case) = env.msg.case_id() {
            let pool = &self.pool_members;
            let record = match self.kept.get_mut(case) {
                // a kept case records each sender up to its bound; past it, the newest is not recorded
                Some(k) => {
                    let oracle = k.oracle;
                    let sealed = e.tag("enc") == Some("1");
                    let since = *k.since.get_or_insert(now);
                    let (m, cap) = if sealed {
                        (&mut k.sealed, PER_SENDER_SEALED)
                    } else {
                        (&mut k.open, open_bound(office, since, now))
                    };
                    // a new sender has room while the case's senders are under their bound; past
                    // it, only one whose message is backed on chain (an arbitrator's offer naming a
                    // live bond of its own) still gets in, so throwaway keys cannot fill a case and
                    // shut its arbitrators out. A sender refused is not remembered.
                    let bound = if sealed { SEALED_SENDERS } else { OPEN_SENDERS };
                    let room = m.contains_key(&env.sender)
                        || m.len() < bound
                        || k.parties.contains(&env.sender)
                        || pool.1.contains(&env.sender) && oracle.is_some_and(|o| o.to_string() == pool.0)
                        || (m.len() < 4 * bound
                            && oracle.is_some_and(|o| crate::arb::offer_backed(&self.rpc, &o, &env.msg)
                                // (or a bonded archival node, showing that it keeps the case)
                                || matches!(env.msg, Msg::HostProof { .. }) && crate::hosts::once_bonded(&self.history, &self.rpc, &o, &env.sender)));
                    let within = room && m.get(&env.sender).copied().unwrap_or(0) < cap;
                    if within {
                        *m.entry(env.sender.clone()).or_default() += if office { size } else { 1 };
                    }
                    match digest {
                        Some(d) if within => {
                            k.timed.entry(env.sender.clone()).or_default().within(d, env.height, &e.id);
                            true
                        }
                        Some(d) if room => match k.timed.entry(env.sender.clone()).or_default().beyond(d, env.height, &e.id) {
                            Some(x) => {
                                out = x;
                                true
                            }
                            None => false,
                        },
                        _ => within,
                    }
                }
                None => true,
            };
            if record {
                // the archive's log holds what the record holds, and no more: past its bound a sender
                // fills neither
                self.keep_log(e, &env);
                for id in out {
                    if let Some(i) = self.history.iter().rposition(|x| x.seen.id == id) {
                        let x = self.history.remove(i);
                        self.set_aside(None, &id, x.height, &x.sender, x.msg.case_id().unwrap_or_default());
                    }
                }
                self.history.push(env.clone());
                if self.history.len() > MAX_HISTORY {
                    self.trim_history();
                }
                if let Msg::IntakeList { case_id, accepts, .. } = &env.msg {
                    self.name(case_id, &env.sender, accepts.iter().map(|x| x.0.clone()).collect());
                }
            } else if env.msg.timed() {
                self.set_aside(Some(e), &e.id, env.height, &env.sender, case);
            }
        }
        Ok(env)
    }

    /// Whether this message is the case's own work (see PER_OFFICE). Asked only of a sender past a
    /// stranger's bound, and of the chain at most once a block per case.
    fn in_office(&mut self, env: &Envelope, size: usize, now: u32) -> bool {
        let Some(case) = env.msg.case_id().map(|c| c.to_string()) else { return false };
        let Some(k) = self.kept.get(&case) else { return false };
        if !office_msg(&env.msg) || k.open.get(&env.sender).copied().unwrap_or(0) + size <= PER_SENDER_OPEN {
            return false;
        }
        let pool = k.oracle.is_none_or(|o| o.to_string() == self.pool_members.0);
        if (pool && self.pool_members.1.contains(&env.sender)) || k.archivists.contains(&env.sender) {
            return true;
        }
        if !k.archivists.is_empty() || k.looked == Some(now) {
            return false;
        }
        let found = self.confirmed_archivists(&case);
        let k = self.kept.get_mut(&case).unwrap();
        k.looked = Some(now);
        k.archivists = found;
        k.archivists.contains(&env.sender)
    }

    /// The archivists of the one roster the case's caller signed and the chain confirmed: whoever else
    /// sends an alert or a roster under the case's name changes nothing.
    fn confirmed_archivists(&self, case: &str) -> Vec<String> {
        self.history
            .iter()
            .filter(|e| matches!(&e.msg, Msg::Alert { case_id, .. } if case_id == case))
            .filter_map(|e| crate::relock::decode_alert(e, &self.rpc))
            .filter(|a| a.case_hex == case)
            .find_map(|a| {
                let r = crate::arb::pinned_roster(&self.history, &a, &self.rpc)?;
                self.rpc.tx_height(&r.incident_txid.to_string())?;
                Some(r.archivists.into_iter().take(OFFICE_ARCHIVISTS).collect())
            })
            .unwrap_or_default()
    }

    /// Reviewed cases of the pool `oracle` whose record this node lacks and is still asking the
    /// archive for. What their seats reserved on a bond is unknown until then, so a new draw, and any
    /// move of a bond, waits. A record no archivist produces within UNREAD_WAIT blocks is nobody's, so
    /// one that is hidden delays and never stops.
    pub fn reviews_unread(&mut self, oracle: &str) -> Vec<String> {
        let Some(o) = wire::xonly(oracle) else { return vec![] };
        let tip = self.rpc.height();
        let v = self.unread_reviews(Some(&o));
        still_waited_for(&mut self.unread_since, v, tip)
    }

    fn unread_reviews(&self, oracle: Option<&bitcoin::secp256k1::XOnlyPublicKey>) -> Vec<String> {
        if self.archives.is_empty() {
            return vec![];
        }
        let mut v: Vec<(String, bool)> = self.rpc.ledger(|l| {
            let tip = l.tip().unwrap_or(0);
            l.tiers
                .iter()
                .filter(|t| crate::arb::is_review(t.tier) && t.height + 3 <= tip && t.height + REVIEW_LIVE > tip)
                .filter(|t| match oracle {
                    Some(o) => l.incident(&t.case, o).is_some(),
                    None => l.incidents.iter().any(|i| i.case == t.case),
                })
                .map(|t| (t.case.clone(), self.no_panel(&t.txid.to_string(), &t.case, t.tier, t.height)))
                .collect()
        });
        let gone = |c: &String| self.archive_list.as_ref().is_some_and(|(h, _)| !h.contains(c));
        v.retain(|(c, read)| !gone(c) && (!read || self.lost_basis(c)));
        let mut v: Vec<String> = v.into_iter().map(|x| x.0).collect();
        v.sort();
        v.dedup();
        v
    }

    /// A case whose alert or roster is no longer in the record: nothing of it can be replayed.
    fn lost_basis(&self, case: &str) -> bool {
        let has = |f: fn(&Msg) -> bool| self.history.iter().any(|e| f(&e.msg) && e.msg.case_id().is_some_and(|c| c == case));
        !has(|m| matches!(m, Msg::Alert { .. })) || !has(|m| matches!(m, Msg::Roster { .. }))
    }

    /// An archivist's record of a case: its open messages as signed, appended as they are read.
    fn keep_log(&mut self, e: &Event, env: &Envelope) {
        let (Some(dir), Some(case)) = (&self.log_dir, env.msg.case_id()) else { return };
        if e.tag("enc") == Some("1") || case.len() != 64 || !case.bytes().all(|c| c.is_ascii_hexdigit()) {
            return;
        }
        use std::io::Write;
        let mut lines = String::new();
        if env.msg.timed() {
            // with the checkpoint that anchors it, unless it is anchored under its own id
            let roots = self.listed.get(&e.id).cloned().unwrap_or_default();
            let first = self.rpc.ledger(|l| {
                roots.iter().filter_map(|r| l.anchored(r).map(|h| (h, r.clone()))).min()
            });
            if let Some(cp) = first.and_then(|(_, r)| self.stored(&r)) {
                lines.push_str(&cp);
            }
        }
        lines.push_str(&serde_json::to_string(e).unwrap_or_default());
        lines.push('\n');
        if let Ok(mut f) = std::fs::OpenOptions::new().create(true).append(true).open(dir.join(format!("log-{case}"))) {
            let _ = f.write_all(lines.as_bytes());
        }
    }

    /// The chain lists every tier commitment (ledger `TIER`). For each one this node holds no
    /// message for, it asks the archivists for the case's log and reads it as it reads any link:
    /// every event checked, every timed one counted from its anchor, the whole replayed against the
    /// chain. So what a node knows of past tiers (who sat, who dissented: momentum, inactivity) does
    /// not depend on what its links happened to carry, and a node that lacks a log knows it does.
    /// A record nobody has a log for is asked about a few times and then left: it is nobody's vote.
    pub fn sync_cases(&mut self) {
        if self.archives.is_empty() {
            return;
        }
        if crate::events::attached() && self.cases_asked.is_some_and(|t| t.elapsed() < Duration::from_secs(60)) {
            return;
        }
        self.cases_asked = Some(Instant::now());
        let tip = self.rpc.ledger(|l| l.tip()).unwrap_or(0);
        if tip == self.synced_tip {
            return;
        }
        self.synced_tip = tip;
        let mut cases = self.unread_cases();
        let now = Instant::now();
        cases.retain(|c| {
            self.asked.get(c).is_none_or(|(at, k)| *k < 6 && now.duration_since(*at) >= Duration::from_secs(15 << *k))
        });
        if cases.is_empty() {
            return;
        }
        // only what some archivist holds is asked for (one request each for their lists)
        let mut held: std::collections::HashSet<String> = Default::default();
        let mut answered = false;
        for url in &self.archives {
            if let Ok(b) = crate::blossom::fetch_log(url, "") {
                answered = true;
                held.extend(String::from_utf8_lossy(&b).lines().map(String::from));
            }
        }
        if answered {
            self.archive_list = Some((held.clone(), tip));
        }
        cases.retain(|c| held.contains(c));
        if cases.is_empty() {
            return;
        }
        // arbitrators' registrations (the review registry) are a case of their own
        cases.insert(0, crate::arb::registry_case());
        for c in cases.into_iter().take(12) {
            let k = self.asked.get(&c).map_or(0, |x| x.1);
            self.asked.insert(c.clone(), (now, k + 1));
            self.fetch_case(&c, tip, false);
        }
    }

    /// Reads one case's log from the archivists: every message not held yet. Returns how many.
    /// `deliver`: hand every message read to whoever works the case, young ones included (a node
    /// about to act on the case, whose links may have dropped some of them); otherwise a young one
    /// goes into the record only and waits for its link.
    pub fn fetch_case(&mut self, c: &str, tip: u32, deliver: bool) -> u32 {
        let c = c.to_string();
        {
            let mut got = 0;
            // a case that has aged out of the record is read again whole, less what is still there
            let lost = self.lost_basis(&c);
            let key = |e: &Envelope| (e.sender.clone(), serde_json::to_string(&e.msg).unwrap_or_default());
            let mut here: std::collections::HashSet<(String, String)> = if lost {
                self.history.iter().filter(|e| e.msg.case_id().is_some_and(|x| x == c)).map(key).collect()
            } else {
                Default::default()
            };
            for url in self.archives.clone() {
                let Ok(b) = crate::blossom::fetch_log(&url, &c) else { continue };
                for line in b.split(|x| *x == b'\n').filter(|l| !l.is_empty()) {
                    let Ok(e) = serde_json::from_slice::<Event>(line) else { continue };
                    if !e.verify() {
                        continue;
                    }
                    if self.ids.contains(&e.id) {
                        let held = !lost || unb64(&e.content).and_then(|b| wire::verify(&b).ok()).is_none_or(|x| !here.insert(key(&x)));
                        if held {
                            continue;
                        }
                        self.ids.remove(&e.id);
                    }
                    if let Some(env) = self.decode(&e) {
                        // older than any relay keeps: no link will bring it, so whoever works the case
                        // gets it from here (review finding: a node rejoining after a day lost the
                        // case's alert and roster); a younger one waits for its link, as before
                        if deliver || e.created_at.saturating_add(crate::gossip::KEEP_SECS) < crate::nostr::now() {
                            self.push_backlog(env, e.clone());
                        } else {
                            self.arch_ids.insert(e.id.clone());
                        }
                        got += 1;
                    }
                }
            }
            if got > 0 {
                self.fetched.insert(c.clone(), tip);
                self.from_archive.0 += 1;
                self.from_archive.1 += got;
                self.log(&format!("case {}: {got} message(s) read from the archive", crate::pre(&c, 8)));
            }
            got
        }
    }

    /// The height at which this node last read a case's log from the archive.
    pub fn fetched_at(&self, c: &str) -> Option<u32> {
        self.fetched.get(c).copied()
    }

    /// Tier records on the chain for a case that this node cannot account for: a commitment it does
    /// not hold, for a case whose log it has not read, or asked the archive for (`asked`, a height),
    /// since the record. A ruling waits on them: a higher tier recorded on the chain means the
    /// verdict below may not be the last. One the archive was asked about and lacks stands for no
    /// panel (anyone may write a record).
    pub fn unread_tier_records(&self, case: &str, asked: Option<u32>) -> usize {
        let from: u32 = crate::config::var("BITAID_INDEX_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        self.rpc.ledger(|l| {
            l.tiers
                .iter()
                .filter(|t| t.case == case && t.height >= from)
                .filter(|t| !self.committed.contains(&t.txid.to_string()) && !self.tier_read(case, t.tier))
                .filter(|t| !self.fetched.get(case).is_some_and(|at| t.height <= *at))
                .filter(|t| !asked.is_some_and(|at| t.height + 3 <= at))
                .count()
        })
    }

    /// An archivist keeps every message that a block anchors, readable here or not, whatever case it is of, and
    /// the list behind every anchor, each under the id that the chain or a list names: a node that lacks one
    /// asks for just that, and nobody's messages can take the place of another's.
    fn store(&self, id: &str, e: &Event) {
        let Some(f) = self.log_dir.as_ref().map(|d| d.join(crate::blossom::event_file(id))) else { return };
        if !f.exists() {
            let _ = std::fs::write(f, serde_json::to_string(e).unwrap_or_default() + "\n");
        }
    }

    fn stored(&self, id: &str) -> Option<String> {
        std::fs::read_to_string(self.log_dir.as_ref()?.join(crate::blossom::event_file(id))).ok()
    }

    /// Asks the archivists for what the chain anchors in blocks `from..=to` and this node cannot account for:
    /// first the lists it lacks, then what they name. Returns how many messages came.
    pub fn fill_gaps(&mut self, from: u32, to: u32) -> u32 {
        self.settle();
        if self.archives.is_empty() {
            return 0;
        }
        let tip = self.rpc.ledger(|l| l.tip()).unwrap_or(0);
        // (whoever waits asks at every step: the same is not looked for twice at one block)
        if self.gaps_at.0 != tip {
            self.gaps_at = (tip, Default::default());
        }
        if !self.gaps_at.1.insert((from, to)) {
            return 0;
        }
        let mut got = 0;
        // (a list, what it names, and once more for what did not fit)
        for _ in 0..3 {
            let mut want: Vec<String> = self.rpc.ledger(|l| {
                let within = |h: &u32| *h >= from && *h <= to;
                let open = l.anchors.iter().filter(|(r, h)| within(h) && !self.roots.contains_key(r) && !self.is_here(r)).map(|x| &x.0);
                let missing = self.listed.iter().filter(|x| !self.is_here(x.0));
                let missing = missing.filter(|(_, rs)| rs.iter().filter_map(|r| l.anchored(r)).min().is_some_and(|h| within(&h)));
                open.chain(missing.map(|x| x.0)).cloned().collect()
            });
            // anyone can pay to anchor what stands for nothing, and nobody has it: asked for ever more seldom
            want.retain(|id| self.gaps_asked.get(id).is_none_or(|x| tip >= x.0));
            want.sort();
            want.dedup();
            want.truncate(ASKED);
            if want.is_empty() {
                break;
            }
            let mut left: std::collections::HashSet<String> = want.into_iter().collect();
            let (all, turn) = (self.archives.len(), tip as usize);
            for url in (0..all.min(3)).map(|i| self.archives[(turn + i) % all].clone()).collect::<Vec<_>>() {
                let ids: Vec<&String> = left.iter().collect();
                let Ok(v) = crate::blossom::fetch_events(&url, &ids) else { continue };
                for e in v {
                    let list = match unb64(&e.content).and_then(|b| wire::verify(&b).ok()).map(|x| x.msg) {
                        Some(Msg::Checkpoint { leaves }) => crate::ledger::checkpoint_root(&leaves),
                        _ => None,
                    };
                    if !left.remove(list.as_ref().unwrap_or(&e.id)) || !e.verify() {
                        continue;
                    }
                    if let Some(env) = self.decode(&e) {
                        self.push_backlog(env, e);
                        got += 1;
                    }
                }
                if left.is_empty() {
                    break;
                }
            }
            for id in left {
                let x = self.gaps_asked.entry(id).or_default();
                *x = (tip + (1 << x.1.min(7)), x.1 + 1);
            }
            if self.gaps_asked.len() > 100_000 {
                self.gaps_asked.clear();
            }
            self.settle();
            self.deliver(tip);
        }
        if got > 0 {
            self.log(&format!("{got} anchored message(s) that never came read from the archive"));
        }
        got
    }

    /// Whether a message is held here, read or not.
    fn is_here(&self, id: &String) -> bool {
        self.ids.contains(id) || self.void.contains_key(id) || self.locked.iter().any(|x| x.id == *id)
    }

    /// Anchors on the chain in blocks `from..=to` that this node cannot account for: a root that is
    /// neither a checkpoint whose list it has read nor the id of a message it holds. Each may stand
    /// for a message this node has not received yet; a step that turns on what was anchored in those
    /// blocks (a verdict's finality: was it appealed?) waits until there are none.
    pub fn unexplained_anchors(&self, from: u32, to: u32) -> usize {
        self.rpc.ledger(|l| {
            l.anchors
                .iter()
                .filter(|(r, h)| *h >= from && *h <= to && !self.roots.contains_key(r) && !self.is_here(r))
                .count()
        })
    }

    /// Messages a checkpoint read here lists as anchored in blocks `from..=to` that this node does
    /// not hold (nor holds sealed, waiting for a key): a link dropped them. A step that turns on
    /// what was anchored then waits for them, or for the archive to be asked.
    pub fn missing_listed(&self, from: u32, to: u32) -> usize {
        self.rpc.ledger(|l| {
            self.listed
                .iter()
                .filter(|(id, _)| !self.is_here(id))
                .filter(|(_, rs)| rs.iter().filter_map(|r| l.anchored(r)).min().is_some_and(|h| h >= from && h <= to))
                .count()
        })
    }

    /// Whether this node can account for everything the chain anchors in blocks `from..=to`. Time
    /// never turns a no into a yes: "not found here" is not "never sent", and two nodes that each gave up
    /// on a different message would read two different cases (Astra's review of 25 December).
    pub fn knows_log(&self, from: u32, to: u32) -> bool {
        self.unexplained_anchors(from, to) + self.missing_listed(from, to) == 0
    }

    /// Cases with a message of the named kind (an appeal, say) held here until a block anchors it:
    /// received, but not yet counted.
    pub fn parked_cases(&self, name: &str) -> std::collections::HashSet<String> {
        self.parked
            .iter()
            .filter(|(_, e, _)| e.tag("t") == Some(name))
            .filter_map(|(_, e, _)| e.tag("c").map(String::from))
            .collect()
    }

    /// Cases with a tier commitment on the chain (from BITAID_INDEX_FROM on, if set) that this node
    /// holds no message for.
    pub fn unread_cases(&self) -> Vec<String> {
        let from: u32 = crate::config::var("BITAID_INDEX_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        let mut cases: Vec<String> = self.rpc.ledger(|l| {
            l.tiers
                .iter()
                // (three blocks deep: the links get their chance first)
                .filter(|t| t.height >= from && t.height + 3 <= l.tip().unwrap_or(0))
                .filter(|t| !self.no_panel(&t.txid.to_string(), &t.case, t.tier, t.height))
                .map(|t| t.case.clone())
                .collect()
        });
        // and cases whose incident is on the chain but of which this node holds nothing: a node that
        // joins, or rejoins, after the relays have let the case's first messages go reads it from
        // the archive (only nodes following cases ask: pool members, arbitrators, auditors)
        let known: std::collections::HashSet<String> = self.history.iter().filter_map(|e| e.msg.case_id().map(|c| c.to_string())).collect();
        let fresh: Vec<String> = self.rpc.ledger(|l| {
            l.incidents
                .iter()
                .filter(|i| i.height >= from && i.height + 3 <= l.tip().unwrap_or(0) && !known.contains(&i.case))
                // nothing to read where no archivist holds the case (an incident record anyone may
                // write for a case that never was), or where its log was read already
                .filter(|i| !self.fetched.contains_key(&i.case))
                .filter(|i| !self.archive_list.as_ref().is_some_and(|(h, at)| i.height + 3 <= *at && !h.contains(&i.case)))
                .map(|i| i.case.clone())
                .collect()
        });
        cases.extend(fresh);
        // and recent reviews whose alert or roster has aged out: bills may still rest on them
        cases.extend(self.unread_reviews(None));
        cases.sort();
        cases.dedup();
        cases
    }

    /// Whether this node holds the commitment of the tier a record names. Never by the number that later
    /// reviews of a case share: holding one of their commitments says nothing of another (Neon).
    fn tier_read(&self, case: &str, recorded: u32) -> bool {
        holds_tier(&self.tiers_read, case, recorded)
    }

    /// Whether a tier record needs no reading: a panel's commitment this node holds, or one no
    /// panel made: another record for a tier whose commitment is held, a record of a case whose
    /// log was read, or of a case no archivist holds and no link brought.
    fn no_panel(&self, txid: &str, case: &str, tier: u32, height: u32) -> bool {
        self.committed.contains(txid)
            || self.tier_read(case, tier)
            || self.fetched.get(case).is_some_and(|at| height + 3 <= *at)
            || self.archive_list.as_ref().is_some_and(|(h, at)| height + 3 <= *at && !h.contains(case) && !self.tiers_read.iter().any(|(c, _)| c == case))
    }

    /// Tier records on the chain (from BITAID_INDEX_FROM on) that no panel made, as far as this
    /// node can tell: anyone can write one, and none of them counts.
    pub fn records_no_panel(&self) -> usize {
        let from: u32 = crate::config::var("BITAID_INDEX_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
        self.rpc.ledger(|l| {
            l.tiers
                .iter()
                .filter(|t| t.height >= from && !self.committed.contains(&t.txid.to_string()) && self.no_panel(&t.txid.to_string(), &t.case, t.tier, t.height))
                .count()
        })
    }

    /// Drops the oldest tenth of the history that belongs to no kept case. If kept cases alone
    /// overfill it, the one holding the most is kept no more (it ages out like the rest) and the sweep
    /// runs again: filling one case never pushes another out. A review dropped this way is read again
    /// from the archive (`unread_reviews`).
    fn trim_history(&mut self) {
        loop {
            let mut drop = (self.history.len() - MAX_HISTORY).max(MAX_HISTORY / 10);
            let kept = &self.kept;
            self.history.retain(|x| {
                if drop > 0 && !x.msg.case_id().is_some_and(|c| kept.contains_key(c)) {
                    drop -= 1;
                    false
                } else {
                    true
                }
            });
            if self.history.len() <= MAX_HISTORY {
                return;
            }
            let mut held: HashMap<&str, usize> = HashMap::new();
            for c in self.history.iter().filter_map(|x| x.msg.case_id()).filter(|c| self.kept.contains_key(*c)) {
                *held.entry(c).or_default() += 1;
            }
            let largest = held.into_iter().max_by_key(|x| (x.1, x.0)).map(|x| x.0.to_string());
            match largest {
                Some(c) => {
                    self.kept.remove(&c);
                }
                None => return,
            }
        }
    }

    /// The key that `party` says is the case's. One from each party, and every one is tried on every
    /// message: whoever gives a wrong key, the caller included, keeps nothing from this node as long as
    /// one party gives the right one.
    pub fn offer_case_key(&mut self, case: &str, party: &str, key: [u8; 32]) {
        let l = self.offered_keys.entry(case.into()).or_default();
        if l.len() >= 16 && !l.contains_key(party) || l.insert(party.into(), key) == Some(key) {
            return;
        }
        self.void.retain(|_, c| c != case);
        self.read_locked();
    }

    pub fn add_case_key(&mut self, case: &str, key: impl AsRef<[u8]>) {
        let Ok(key) = <[u8; 32]>::try_from(key.as_ref()) else {
            self.log(&format!("case {}: unsealed key has the wrong length; ignored", crate::pre(case, 8)));
            return;
        };
        // what no key opened is asked for again, now that there is another
        if self.case_keys.insert(case.into(), key) != Some(key) {
            self.void.retain(|_, c| c != case);
        }
        self.read_locked();
    }

    fn read_locked(&mut self) {
        let locked = std::mem::take(&mut self.locked);
        for e in locked {
            if let Some(env) = self.decode(&e) {
                self.push_backlog(env, e);
            }
        }
    }

    pub(crate) fn pull(&mut self, timeout: Duration) -> bool {
        let gap = self.last_pull.elapsed();
        if gap >= Duration::from_secs(10) {
            crate::say!("[{}] no message read for {:.1} s: the role was busy elsewhere", self.name, gap.as_secs_f64());
        }
        let r = self.pull_inner(timeout);
        self.drain_scene_stills();
        self.drain_scene_voice();
        self.drain_evidence_segments();
        self.pump_active_channel();
        self.last_pull = Instant::now();
        r
    }

    /// Returns `true` if at least one seated unit for `case_id` is Q5-verified on scene
    /// (from the live scene channel tracker or an anchored `Msg::OnScene` in `self.history`).
    pub fn has_on_scene_seat(&self, case_id: &str) -> bool {
        if let Some(ch) = &self.active_channel {
            if ch.case_id == case_id && ch.resolved.on_scene_count() > 0 {
                return true;
            }
        }
        self.history.iter().any(|env| match &env.msg {
            Msg::OnScene {
                case_id: cc,
                accuracy_m,
                ..
            } if cc == case_id
                && accuracy_m.is_finite()
                && *accuracy_m >= 0.0 =>
            {
                self.active_channel
                    .as_ref()
                    .map(|ch| ch.seats.contains(&env.sender))
                    .unwrap_or(true)
            }
            _ => false,
        })
    }

    /// Returns `true` if the active case was genuinely cancelled before any seat arrived.
    pub fn is_case_cancelled(&self, case_id: &str) -> bool {
        self.active_channel
            .as_ref()
            .is_some_and(|ch| ch.case_id == case_id && ch.cancelled)
    }

    /// Pumps PR #49 coordination room (`coord_key`) and tactical scene channel (`scene_key`)
    /// messages and commands continuously on every `Node::pull` until the case ends.
    pub fn pump_active_channel(&mut self) {
        let Some(mut ch) = self.active_channel.take() else {
            return;
        };
        ch.resolved.set_total_seats(ch.seats.len());
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let cur_h = self.height();
        let end = self.history.len();
        for i in ch.seen_hist..end {
            let env = self.history[i].clone();
            match &env.msg {
                Msg::Accept {
                    case_id: cc,
                    mode,
                    lat,
                    lon,
                    accuracy_m,
                    ..
                } if cc == &ch.case_id
                    && crate::twofa::verify_envelope(&self.history, &env, cur_h).is_ok() =>
                {
                    let accept_pos = match (*lat, *lon) {
                        (Some(la), Some(lo)) => Some(crate::scene::SignedPos {
                            lat: la,
                            lon: lo,
                            accuracy_m: accuracy_m.unwrap_or(25.0),
                            at_secs: now_ts,
                        }),
                        _ => None,
                    };
                    ch.resolved.seed_accept(
                        &env.sender,
                        crate::seat_rank::TravelMode::parse(mode),
                        accept_pos,
                    );
                }
                Msg::OnScene {
                    case_id: cc,
                    accuracy_m,
                    ..
                } if cc == &ch.case_id
                    && ch.seats.contains(&env.sender)
                    && accuracy_m.is_finite()
                    && *accuracy_m >= 0.0 =>
                {
                    if ch.resolved.mark_on_scene(&env.sender) {
                        let cnt = ch.resolved.on_scene_count();
                        self.log(&format!(
                            "seat {} verified on scene (Q5, {} unit(s) on scene)",
                            crate::pre(&env.sender, 8),
                            cnt
                        ));
                        crate::events::emit(crate::events::Event::SeatOnScene {
                            node: self.name.clone(),
                            case: ch.case_id.clone(),
                            seat: env.sender.clone(),
                            on_scene_count: cnt,
                        });
                    }
                }
                Msg::Resolve { case_id: cc, .. } if cc == &ch.case_id => {
                    let is_caller = env.sender == ch.caller_id;
                    let is_seat = ch.seats.contains(&env.sender);
                    let newly_resolved = if is_caller {
                        let was = ch.resolved.resolved_at().is_some();
                        let h = ch.resolved.mark_resolved(env.height);
                        (!was).then_some(h)
                    } else if is_seat {
                        if ch.seats.len() <= 1 {
                            let was = ch.resolved.resolved_at().is_some();
                            let h = ch.resolved.mark_resolved(env.height);
                            (!was).then_some(h)
                        } else {
                            let was = ch.resolved.resolved_at().is_some();
                            let h = ch.resolved.record_resolved(&env.sender, env.height);
                            if !was { h } else { None }
                        }
                    } else {
                        None
                    };
                    if let Some(at_h) = newly_resolved {
                        self.log(&format!(
                            "case {} resolved at block {at_h} (incident-report commit window open)",
                            crate::pre(&ch.case_id, 8)
                        ));
                        crate::events::emit(crate::events::Event::SceneResolved {
                            node: self.name.clone(),
                            case: ch.case_id.clone(),
                            at_height: at_h,
                        });
                    }
                }
                Msg::Cancel {
                    case_id: cc,
                    at_height,
                    reason,
                } if cc == &ch.case_id && env.sender == ch.caller_id => {
                    let ch_h = (*at_height).max(env.height);
                    if ch.resolved.on_scene_count() > 0 {
                        let was = ch.resolved.resolved_at().is_some();
                        let at_h = ch.resolved.mark_resolved(ch_h);
                        if !was {
                            self.log(&format!(
                                "caller safe after seat on scene at height {at_h}: treated as resolution (§11.5)"
                            ));
                            crate::events::emit(crate::events::Event::SceneResolved {
                                node: self.name.clone(),
                                case: ch.case_id.clone(),
                                at_height: at_h,
                            });
                        }
                    } else {
                        ch.cancelled = true;
                        crate::events::emit(crate::events::Event::CaseCancelled {
                            node: self.name.clone(),
                            case: ch.case_id.clone(),
                            at_height: ch_h,
                            reason: reason.clone(),
                        });
                    }
                }
                Msg::CoordKey { case_id: cc, sealed }
                    if cc == &ch.case_id && env.sender == ch.caller_id && ch.coord_key.is_none() =>
                {
                    if let (Some(from), Ok(raw)) = (wire::xonly(&ch.caller_id), hex::decode(sealed)) {
                        if let Some(k) = wire::unseal(
                            &self.keys,
                            &from,
                            format!("{}/coord", ch.case_id).as_bytes(),
                            &raw,
                        )
                        .and_then(|v| <[u8; 32]>::try_from(v).ok())
                        {
                            ch.coord_key = Some(k);
                        }
                    }
                }
                Msg::UnitMember {
                    case_id: cc,
                    seat_key,
                    member_device_key,
                    role,
                    ..
                } if cc == &ch.case_id && env.sender == *seat_key && ch.seats.contains(seat_key) => {
                    let note_hash = format!("{}:{seat_key}:{member_device_key}:{i}", ch.case_id);
                    if ch
                        .reg
                        .register(seat_key, member_device_key, &note_hash, role, i as u64)
                        == crate::scene::RegisterMemberResult::Registered
                    {
                        crate::events::emit(crate::events::Event::UnitMemberAdded {
                            node: self.name.clone(),
                            case: ch.case_id.clone(),
                            seat: seat_key.clone(),
                            member_device_key: member_device_key.clone(),
                            role: role.clone(),
                        });
                    }
                }
                Msg::CoordPost {
                    case_id: cc,
                    sealed,
                    byte_len,
                } if cc == &ch.case_id => {
                    if let Some(ck) = ch.coord_key.as_ref() {
                        if ch.rl.allow_coord_post(&env.sender, true, *byte_len as usize, now_ts) {
                            if let Some(pt) =
                                crate::scene::open_channel(ck, &ch.case_id, "coord", sealed)
                            {
                                if let Ok(text) = String::from_utf8(pt) {
                                    crate::events::emit(crate::events::Event::CoordMessage {
                                        node: self.name.clone(),
                                        case: ch.case_id.clone(),
                                        sender: env.sender.clone(),
                                        text,
                                    });
                                }
                            }
                        }
                    }
                }
                Msg::SceneEvent {
                    case_id: cc,
                    kind,
                    sealed,
                    byte_len,
                    voice_secs,
                } if cc == &ch.case_id => {
                    if let Some(sk) = ch.scene_key.as_ref() {
                        let is_seated_or_caller = env.sender == ch.caller_id
                            || ch.seats.contains(&env.sender)
                            || ch.reg.parent_seat(&env.sender).is_some();
                        let bucket = ch
                            .reg
                            .parent_seat(&env.sender)
                            .unwrap_or(env.sender.as_str());
                        if ch.rl.allow_scene_event(
                            bucket,
                            is_seated_or_caller,
                            kind,
                            *byte_len as usize,
                            *voice_secs,
                            now_ts,
                        ) {
                            if let Some(pt) =
                                crate::scene::open_channel(sk, &ch.case_id, "scene", sealed)
                            {
                                let max_pt = if kind == "still" {
                                    crate::scene::STILL_MAX_BYTES
                                } else if kind == "voice" {
                                    crate::scene::VOICE_MAX_BYTES
                                } else {
                                    crate::scene::COORD_TEXT_MAX_BYTES
                                };
                                if pt.len() <= max_pt {
                                    if let Ok(body) = String::from_utf8(pt) {
                                        if kind == "still" {
                                            if let Ok(v) =
                                                serde_json::from_str::<serde_json::Value>(&body)
                                            {
                                                let cam = v["camera"].as_str().unwrap_or("back");
                                                let sha = v["sha256"].as_str().unwrap_or("");
                                                self.log(&format!(
                                                    "scene still received ({cam}, {} B, sha256={})",
                                                    body.len(),
                                                    crate::pre(sha, 16)
                                                ));
                                            }
                                        }
                                        // Live caller GPS updates on the tactical scene channel: update alert_point
                                        // and emit Event::Location so responders' maps and ETA follow the caller.
                                        if env.sender == ch.caller_id && kind == "pos" {
                                            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                                                if let (Some(la), Some(lo)) =
                                                    (v["lat"].as_f64(), v["lon"].as_f64())
                                                {
                                                    if la.is_finite()
                                                        && lo.is_finite()
                                                        && (-90.0..=90.0).contains(&la)
                                                        && (-180.0..=180.0).contains(&lo)
                                                    {
                                                        ch.note_caller_point(la, lo);
                                                        let acc = v["accuracy_m"].as_f64().unwrap_or(25.0);
                                                        self.log(&format!(
                                                            "caller live pos update ({la:.5}, {lo:.5}, ±{acc:.0} m)"
                                                        ));
                                                        crate::events::emit(crate::events::Event::Location {
                                                            node: self.name.clone(),
                                                            case: ch.case_id.clone(),
                                                            lat: la,
                                                            lon: lo,
                                                        });
                                                    }
                                                }
                                            }
                                        }
                                        // Derive on-scene status strictly from Q5-verified signed position
                                        // updates (never from self-declared clear/contact calls; §11.5, PR #50).
                                        if ch.seats.contains(&env.sender) {
                                            if kind == "pos" {
                                                if let Ok(v) =
                                                    serde_json::from_str::<serde_json::Value>(&body)
                                                {
                                                    if let (Some(la), Some(lo), Some((alat, alon))) = (
                                                        v["lat"].as_f64(),
                                                        v["lon"].as_f64(),
                                                        v["lat"].as_f64().zip(v["lon"].as_f64()).and_then(|(a, b)| ch.arrival_anchor(a, b)),
                                                    ) {
                                                        let acc = v["accuracy_m"]
                                                            .as_f64()
                                                            .unwrap_or(25.0)
                                                            as f32;
                                                        let at =
                                                            v["at"].as_u64().unwrap_or(now_ts);
                                                        let was_on =
                                                            ch.resolved.is_on_scene(&env.sender);
                                                        let now_on = ch.resolved.record_position(
                                                            &env.sender,
                                                            crate::scene::SignedPos {
                                                                lat: la,
                                                                lon: lo,
                                                                accuracy_m: acc,
                                                                at_secs: at,
                                                            },
                                                            now_ts,
                                                            alat,
                                                            alon,
                                                        );
                                                        if now_on && !was_on {
                                                            let cnt = ch.resolved.on_scene_count();
                                                            self.log(&format!(
                                                                "seat {} verified on scene (Q5, ±{acc:.0} m)",
                                                                crate::pre(&env.sender, 12)
                                                            ));
                                                            crate::events::emit(
                                                                crate::events::Event::SeatOnScene {
                                                                    node: self.name.clone(),
                                                                    case: ch.case_id.clone(),
                                                                    seat: env.sender.clone(),
                                                                    on_scene_count: cnt,
                                                                },
                                                            );
                                                        }
                                                        if env.sender != ch.me {
                                                            let now_inst = Instant::now();
                                                            if ch.last_pos_rx_log.map_or(true, |t| {
                                                                now_inst.duration_since(t)
                                                                    >= Duration::from_secs(30)
                                                            }) {
                                                                ch.last_pos_rx_log = Some(now_inst);
                                                                self.log(&format!(
                                                                    "scene pos received from {} ({la:.5}, {lo:.5}, ±{acc:.0} m)",
                                                                    crate::pre(&env.sender, 12)
                                                                ));
                                                            }
                                                        }
                                                        if now_on
                                                            && env.sender == ch.me
                                                            && !ch.sent_on_scene
                                                        {
                                                            ch.sent_on_scene = true;
                                                            self.send_case(
                                                                &ch.case_id,
                                                                &[],
                                                                Msg::OnScene {
                                                                    case_id: ch.case_id.clone(),
                                                                    lat: la,
                                                                    lon: lo,
                                                                    accuracy_m: acc,
                                                                    at_secs: at,
                                                                },
                                                                false,
                                                            );
                                                            self.log(&format!(
                                                                "sent anchored OnScene attestation (Q5 within 150 m, ±{acc:.0} m)"
                                                            ));
                                                        }
                                                    }
                                                }
                                            } else if kind == "resolved" {
                                                let was = ch.resolved.resolved_at().is_some();
                                                if let Some(at_h) = ch
                                                    .resolved
                                                    .record_resolved(&env.sender, env.height)
                                                {
                                                    if !was {
                                                        crate::events::emit(
                                                            crate::events::Event::SceneResolved {
                                                                node: self.name.clone(),
                                                                case: ch.case_id.clone(),
                                                                at_height: at_h,
                                                            },
                                                        );
                                                    }
                                                }
                                            }
                                        }
                                        crate::events::emit(crate::events::Event::SceneMessage {
                                            node: self.name.clone(),
                                            case: ch.case_id.clone(),
                                            sender: env.sender.clone(),
                                            kind: kind.clone(),
                                            body,
                                        });
                                    }
                                }
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        ch.seen_hist = end;

        // 2. Drain outgoing CoordPost commands (seated + standby with coord_key)
        while let Some(crate::commands::Command::CoordPost { text, .. }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::CoordPost { case, .. } if case == &ch.case_id)
            })
        {
            let trimmed: String = text.chars().take(crate::scene::COORD_TEXT_MAX_BYTES).collect();
            if trimmed.is_empty() || trimmed.len() > crate::scene::COORD_TEXT_MAX_BYTES {
                continue;
            }
            if let Some(ck) = ch.coord_key.as_ref() {
                let sealed =
                    crate::scene::seal_channel(ck, &ch.case_id, "coord", trimmed.as_bytes());
                self.send_case(
                    &ch.case_id,
                    &[],
                    Msg::CoordPost {
                        case_id: ch.case_id.clone(),
                        sealed,
                        byte_len: trimmed.len() as u16,
                    },
                    false,
                );
            }
        }

        // 3. Drain outgoing SceneCall commands (other than "callback", handled by drain_scene_voice)
        while let Some(crate::commands::Command::SceneCall { call, detail, .. }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::SceneCall { case, call, .. } if case == &ch.case_id && call != "callback")
            })
        {
            if let Some(sk) = ch.scene_key.as_ref() {
                let body = if detail.is_empty() {
                    call.clone()
                } else {
                    format!("{call}: {detail}")
                };
                let body_bytes = body.as_bytes();
                if body_bytes.len() <= crate::scene::COORD_TEXT_MAX_BYTES {
                    let sealed = crate::scene::seal_channel(sk, &ch.case_id, "scene", body_bytes);
                    self.send_case(
                        &ch.case_id,
                        &[],
                        Msg::SceneEvent {
                            case_id: ch.case_id.clone(),
                            kind: call.clone(),
                            sealed,
                            byte_len: body_bytes.len() as u16,
                            voice_secs: 0,
                        },
                        false,
                    );
                }
            }
            // If a seated responder calls RESOLVED, anchor Msg::Resolve on chain so the
            // 24 h incident-report window opens deterministically across all nodes (§9, PR #52).
            if call == "resolved"
                && ch.seats.contains(&ch.me)
                && !ch.sent_resolve
                && (ch.seats.len() <= 1 || ch.resolved.is_on_scene(&ch.me))
            {
                ch.sent_resolve = true;
                self.send_case(
                    &ch.case_id,
                    &[],
                    Msg::Resolve {
                        case_id: ch.case_id.clone(),
                        reason: "responder resolved".into(),
                    },
                    false,
                );
                self.log("sent anchored Resolve (responder called RESOLVED)");
            }
        }

        // 4. Drain manual "I'm here" on-scene arrival claims (seated units only; §11.5)
        while let Some(crate::commands::Command::ClaimOnScene {
            lat,
            lon,
            accuracy_m,
            at,
            ..
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::ClaimOnScene { case, .. } if case == &ch.case_id)
        }) {
            let has_fix = lat.is_finite()
                && lon.is_finite()
                && (-90.0..=90.0).contains(&lat)
                && (-180.0..=180.0).contains(&lon)
                && !(lat == 0.0 && lon == 0.0);
            if !has_fix {
                self.log("I'm here refused: no GPS fix yet (a claim must carry a real position)");
                continue;
            }
            // The manual claim follows the same Q5 rule as the automatic check (not gameable from
            // afar): a fix at most MAX_POS_ACCURACY_M wide, within 150 m of a point the caller reported.
            let acc = if accuracy_m.is_finite() && accuracy_m >= 0.0 { accuracy_m } else { 999.0 };
            if acc > crate::scene::MAX_POS_ACCURACY_M {
                self.log(&format!(
                    "I'm here refused: GPS too rough (±{acc:.0} m, needs ±{:.0} m or better)",
                    crate::scene::MAX_POS_ACCURACY_M
                ));
                continue;
            }
            if let Some((alat, alon)) = ch.arrival_anchor(lat, lon) {
                let d = crate::scene::haversine_m(lat, lon, alat, alon);
                if d > 150.0 {
                    self.log(&format!(
                        "I'm here refused: {d:.0} m from the caller (must be within 150 m)"
                    ));
                    continue;
                }
            }
            if ch.seats.contains(&ch.me) && !ch.sent_on_scene {
                ch.sent_on_scene = true;
                let (la, lo) = (lat, lon);
                let at_ts = if at > 0 { at } else { now_ts };
                if ch.resolved.mark_on_scene(&ch.me) {
                    let cnt = ch.resolved.on_scene_count();
                    crate::events::emit(crate::events::Event::SeatOnScene {
                        node: self.name.clone(),
                        case: ch.case_id.clone(),
                        seat: ch.me.clone(),
                        on_scene_count: cnt,
                    });
                }
                self.send_case(
                    &ch.case_id,
                    &[],
                    Msg::OnScene {
                        case_id: ch.case_id.clone(),
                        lat: la,
                        lon: lo,
                        accuracy_m: acc,
                        at_secs: at_ts,
                    },
                    false,
                );
                self.log(&format!(
                    "sent anchored OnScene claim (manual I'm here, ±{acc:.0} m)"
                ));
            }
        }

        // 4b. Drain live GPS fixes while seated (responder) or active (caller):
        // - Seated responders: verify Q5 on-scene locally and publish throttled `"pos"` scene events.
        // - Caller: update `alert_point` and publish throttled `"pos"` scene events so responders'
        //   maps, ETA, and Q5 arrival follow a moving caller or a refining GPS lock.
        let is_seated_me = ch.seats.contains(&ch.me);
        let is_caller_me = ch.me == ch.caller_id;
        if is_seated_me || is_caller_me {
            let mut latest_fix: Option<(f64, f64, f32, u64)> = ch.initial_pos.take().filter(|(la, lo, acc, _)| {
                la.is_finite()
                    && lo.is_finite()
                    && (-90.0..=90.0).contains(la)
                    && (-180.0..=180.0).contains(lo)
                    && acc.is_finite()
                    && *acc >= 0.0
            });
            while let Some(crate::commands::Command::Position {
                lat,
                lon,
                accuracy_m,
                at,
                stationary_since_fix: _,
            }) = crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::Position { .. })
            }) {
                if lat.is_finite()
                    && lon.is_finite()
                    && (-90.0..=90.0).contains(&lat)
                    && (-180.0..=180.0).contains(&lon)
                    && accuracy_m.is_finite()
                    && accuracy_m >= 0.0
                {
                    latest_fix = Some((lat, lon, accuracy_m, at));
                }
            }
            if let Some((la, lo, acc, raw_at)) = latest_fix {
                let at_ts = if raw_at > 0 { raw_at } else { now_ts };
                if is_caller_me {
                    ch.note_caller_point(la, lo);
                }
                if is_seated_me {
                if let Some((alat, alon)) = ch.arrival_anchor(la, lo) {
                    let was_on = ch.resolved.is_on_scene(&ch.me);
                    let now_on = ch.resolved.record_position(
                        &ch.me,
                        crate::scene::SignedPos {
                            lat: la,
                            lon: lo,
                            accuracy_m: acc,
                            at_secs: at_ts,
                        },
                        now_ts,
                        alat,
                        alon,
                    );
                    if now_on && !was_on {
                        let cnt = ch.resolved.on_scene_count();
                        self.log(&format!(
                            "seat {} verified on scene (local Q5, ±{acc:.0} m)",
                            crate::pre(&ch.me, 12)
                        ));
                        crate::events::emit(crate::events::Event::SeatOnScene {
                            node: self.name.clone(),
                            case: ch.case_id.clone(),
                            seat: ch.me.clone(),
                            on_scene_count: cnt,
                        });
                    }
                    if now_on && !ch.sent_on_scene {
                        ch.sent_on_scene = true;
                        self.send_case(
                            &ch.case_id,
                            &[],
                            Msg::OnScene {
                                case_id: ch.case_id.clone(),
                                lat: la,
                                lon: lo,
                                accuracy_m: acc,
                                at_secs: at_ts,
                            },
                            false,
                        );
                        self.log(&format!(
                            "sent anchored OnScene attestation (Q5 within 150 m, ±{acc:.0} m)"
                        ));
                    }
                }
                }
                if let Some(sk) = ch.scene_key.as_ref() {
                    let now_inst = Instant::now();
                    let on_scene = ch.resolved.is_on_scene(&ch.me);
                    let should_send = match ch.last_pos_sent {
                        None => true,
                        Some((prev_la, prev_lo, prev_t)) => {
                            let elapsed = now_inst.duration_since(prev_t);
                            let moved_m = crate::scene::haversine_m(la, lo, prev_la, prev_lo);
                            if elapsed < Duration::from_secs(crate::scene::POS_MIN_INTERVAL_SECS) {
                                false
                            } else if moved_m > 10.0 {
                                true
                            } else if !on_scene {
                                elapsed >= Duration::from_secs(10)
                            } else {
                                elapsed >= Duration::from_secs(30)
                            }
                        }
                    };
                    if should_send {
                        let payload = serde_json::json!({
                            "lat": la,
                            "lon": lo,
                            "accuracy_m": acc,
                            "at": at_ts,
                        })
                        .to_string();
                        if payload.len() <= crate::scene::COORD_TEXT_MAX_BYTES {
                            let sealed = crate::scene::seal_channel(
                                sk,
                                &ch.case_id,
                                "scene",
                                payload.as_bytes(),
                            );
                            self.send_case(
                                &ch.case_id,
                                &[],
                                Msg::SceneEvent {
                                    case_id: ch.case_id.clone(),
                                    kind: "pos".into(),
                                    sealed,
                                    byte_len: payload.len() as u16,
                                    voice_secs: 0,
                                },
                                false,
                            );
                            ch.last_pos_sent = Some((la, lo, now_inst));
                            if ch.last_pos_log.map_or(true, |t| {
                                now_inst.duration_since(t) >= Duration::from_secs(30)
                            }) {
                                ch.last_pos_log = Some(now_inst);
                                self.log(&format!(
                                    "scene pos sent ({la:.5}, {lo:.5}, ±{acc:.0} m)"
                                ));
                            }
                        }
                    }
                }
            }
        }

        // 5. Drain outgoing AddUnitMember commands (seated units only, max 8/seat)
        while let Some(crate::commands::Command::AddUnitMember {
            member_device_key,
            role,
            ..
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::AddUnitMember { case, .. } if case == &ch.case_id)
        }) {
            if let (Some(sk), Some(to)) = (ch.scene_key.as_ref(), wire::xonly(&member_device_key)) {
                let sealed_scene_key = hex::encode(wire::seal(
                    &self.keys,
                    &to,
                    format!("{}/scene", ch.case_id).as_bytes(),
                    sk,
                ));
                self.send_case(
                    &ch.case_id,
                    &[],
                    Msg::UnitMember {
                        case_id: ch.case_id.clone(),
                        seat_key: ch.me.clone(),
                        member_device_key,
                        role,
                        sealed_scene_key,
                    },
                    false,
                );
            }
        }

        self.active_channel = Some(ch);
    }

    /// Drains short PTT voice clips (<= 15 s) queued by the caller or seated responder and
    /// publishes them encrypted on `scene_key` (`case_key`).
    fn drain_scene_voice(&mut self) {
        while let Some(crate::commands::Command::SceneVoice {
            case,
            secs,
            sha256,
            audio_b64,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::SceneVoice { .. })
        }) {
            let Some(&sk) = self.case_keys.get(&case) else {
                continue;
            };
            let payload = serde_json::json!({
                "secs": secs,
                "sha256": sha256,
                "audio_b64": audio_b64,
            })
            .to_string();
            if payload.is_empty()
                || payload.len() > crate::scene::VOICE_MAX_BYTES
                || secs == 0
                || secs > crate::scene::VOICE_MAX_SECS
            {
                continue;
            }
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs();
            let me = self.me();
            if !self
                .still_rl
                .allow_scene_event(&me, true, "voice", payload.len(), secs, now_ts)
            {
                continue;
            }
            let sealed = crate::scene::seal_channel(&sk, &case, "scene", payload.as_bytes());
            self.send_case(
                &case,
                &[],
                Msg::SceneEvent {
                    case_id: case.clone(),
                    kind: "voice".into(),
                    sealed,
                    byte_len: payload.len().min(u16::MAX as usize) as u16,
                    voice_secs: secs,
                },
                false,
            );
            self.log(&format!(
                "scene voice sent ({secs}s, {} B, sha256={})",
                payload.len(),
                crate::pre(&sha256, 16)
            ));
        }
        // Drain opt-in off-Tor callback number shares sent on `scene_key` (seated units + caller only).
        while let Some(crate::commands::Command::SceneCall { case, call, detail }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::SceneCall { call, .. } if call == "callback")
            })
        {
            let Some(&sk) = self.case_keys.get(&case) else {
                continue;
            };
            let trimmed = detail.trim();
            if trimmed.is_empty() || trimmed.len() > crate::scene::COORD_TEXT_MAX_BYTES {
                continue;
            }
            let sealed = crate::scene::seal_channel(&sk, &case, "scene", trimmed.as_bytes());
            self.send_case(
                &case,
                &[],
                Msg::SceneEvent {
                    case_id: case.clone(),
                    kind: call,
                    sealed,
                    byte_len: trimmed.len() as u16,
                    voice_secs: 0,
                },
                false,
            );
            self.log("scene callback number shared (off-Tor opt-in, seated units only)");
        }
    }

    /// Drains finalized 60 s local recording segments queued by Android's `RecordingService` and
    /// feeds them to the case's background `EvidenceStreamer` once `case_key` and archivists are known.
    fn drain_evidence_segments(&mut self) {
        while let Some(crate::commands::Command::QueueEvidenceSegment {
            case,
            path,
            camera,
            stream_id,
            auto_rollover,
            sha256,
            start_secs,
            end_secs,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::QueueEvidenceSegment { .. })
        }) {
            self.pending_segments
                .entry(case)
                .or_default()
                .push_back((path, camera, stream_id, auto_rollover, sha256, start_secs, end_secs));
        }

        let ready_cases: Vec<String> = self
            .pending_segments
            .keys()
            .filter(|cid| {
                self.case_keys.contains_key(*cid)
                    && self
                        .evidence_archivists
                        .get(*cid)
                        .is_some_and(|a| !a.is_empty())
            })
            .cloned()
            .collect();

        for cid in ready_cases {
            if self.evidence_committed.contains(&cid) {
                if let Some(dropped) = self.pending_segments.remove(&cid) {
                    self.log(&format!(
                        "BCAEN evidence already committed for {}; dropping {} late segment(s)",
                        crate::pre(&cid, 8),
                        dropped.len()
                    ));
                }
                continue;
            }
            if !self.evidence_streamers.contains_key(&cid) {
                if let (Some(&ck), Some(arch)) = (
                    self.case_keys.get(&cid),
                    self.evidence_archivists.get(&cid).cloned(),
                ) {
                    let ek = bitaid_core::hashes::tagged("Bitaid/evidence-key", &ck);
                    let streamer = crate::blossom::EvidenceStreamer::spawn(
                        self.name.clone(),
                        cid.clone(),
                        ek,
                        self.keys,
                        arch,
                    );
                    self.evidence_streamers.insert(cid.clone(), streamer);
                }
            }
            if let (Some(streamer), Some(mut q)) = (
                self.evidence_streamers.get_mut(&cid),
                self.pending_segments.remove(&cid),
            ) {
                while let Some((path, camera, stream_id, auto_rollover, sha256, start_secs, end_secs)) = q.pop_front() {
                    streamer.queue_segment(path, camera, stream_id, auto_rollover, sha256, start_secs, end_secs);
                }
            }
        }
    }

    /// Drains any queued `Command::SceneStill` commands from the Android app, buffering up to 2
    /// newest stills while the case is still in the joining window (before `case_key` exists) and
    /// publishing them encrypted on `scene_key` (`case_key`) once the roster is formed.
    fn drain_scene_stills(&mut self) {
        while let Some(crate::commands::Command::SceneStill {
            case,
            camera,
            sha256,
            at_secs,
            jpeg_b64,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::SceneStill { .. })
        }) {
            let q = self.pending_stills.entry(case).or_default();
            if q.len() >= 4 {
                q.pop_front();
            }
            q.push_back((camera, sha256, at_secs, jpeg_b64));
        }
        // Flush at most ONE buffered still per case per pull (respecting the 15 s rate bucket
        // so back-to-back startup/buffered stills are staggered instead of silently dropped).
        let ready_cases: Vec<String> = self
            .pending_stills
            .keys()
            .filter(|cid| self.case_keys.contains_key(*cid))
            .cloned()
            .collect();
        for cid in ready_cases {
            let Some(&sk) = self.case_keys.get(&cid) else { continue };
            let next = self.pending_stills.get(&cid).and_then(|q| q.front().cloned());
            if let Some((camera, sha256, at_secs, jpeg_b64)) = next {
                if self.publish_scene_still(&cid, &sk, &camera, &sha256, at_secs, &jpeg_b64) {
                    if let Some(q) = self.pending_stills.get_mut(&cid) {
                        q.pop_front();
                        if q.is_empty() {
                            self.pending_stills.remove(&cid);
                        }
                    }
                }
            }
        }
    }

    /// Attempts to publish a still; returns `true` if sent (or permanently invalid/dropped),
    /// `false` if temporarily rate-limited so the caller can retry after the 15 s bucket opens.
    fn publish_scene_still(
        &mut self,
        case_id: &str,
        scene_key: &[u8; 32],
        camera: &str,
        sha256: &str,
        at_secs: u64,
        jpeg_b64: &str,
    ) -> bool {
        let payload = serde_json::json!({
            "camera": camera,
            "at": at_secs,
            "sha256": sha256,
            "jpeg_b64": jpeg_b64,
        })
        .to_string();
        if payload.is_empty() || payload.len() > crate::scene::STILL_MAX_BYTES {
            self.log(&format!(
                "scene still dropped ({camera}): size {} exceeds {} B cap",
                payload.len(),
                crate::scene::STILL_MAX_BYTES
            ));
            return true;
        }
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs();
        let me = self.me();
        if !self.still_rl.allow_scene_event(&me, true, "still", payload.len(), 0, now_ts) {
            return false;
        }
        let sealed = crate::scene::seal_channel(scene_key, case_id, "scene", payload.as_bytes());
        self.send_case(
            case_id,
            &[],
            Msg::SceneEvent {
                case_id: case_id.to_string(),
                kind: "still".into(),
                sealed,
                byte_len: payload.len().min(u16::MAX as usize) as u16,
                voice_secs: 0,
            },
            false,
        );
        self.log(&format!(
            "scene still sent ({camera}, {} B, sha256={})",
            payload.len(),
            crate::pre(sha256, 16)
        ));
        true
    }

    fn pull_inner(&mut self, timeout: Duration) -> bool {
        // BITAID_LAG: what arrives is held back as a slow link would hold it
        let got = match crate::lag() {
            _ if self.peeked.is_some() => self.peeked.take(),
            None if self.lagged.is_empty() => self.client.next_event(timeout),
            lag => {
                let due = |q: &VecDeque<(Instant, String, Event)>| q.iter().position(|x| x.0 <= Instant::now());
                if due(&self.lagged).is_none() {
                    if let Some((sub, e)) = self.client.next_event(timeout.min(Duration::from_millis(200))) {
                        self.lagged.push_back((Instant::now() + lag.unwrap_or_default(), sub, e));
                    }
                }
                due(&self.lagged).and_then(|i| self.lagged.remove(i)).map(|x| (x.1, x.2))
            }
        };
        // BITAID_TEST_LOSE: messages of this kind never come over this node's links (the archive has them)
        let got = got.filter(|(_, e)| !lost("BITAID_TEST_LOSE", e, &mut self.let_through));
        // BITAID_DEAF_AFTER: past the named kind, case messages from the links are lost
        let got = match got {
            Some((_, e)) if self.deaf.1 && e.tag("c").is_some() => None,
            g => {
                if let (Some(k), Some((_, e))) = (&self.deaf.0, &g) {
                    if e.tag("t") == Some(k.as_str()) && !self.deaf.1 {
                        self.deaf.1 = true;
                        eprintln!("test: deaf to case messages from here on (BITAID_DEAF_AFTER={k})");
                    }
                }
                g
            }
        };
        match got {
            Some((sub, e)) => {
                let t0 = Instant::now();
                let got = self.take(&e);
                // a timed message not yet anchored waits (see `tick`). So does a sealed one, if its tag names such
                // a kind: its id is all an anchor needs
                let waits = match &got {
                    Err(Unread::Wait) => true,
                    Err(Unread::Sealed) => e.tag("t").is_some_and(wire::timed_name) && self.anchor_height(&e.id).is_none(),
                    _ => false,
                };
                match got {
                    Ok(env) if !self.history_only.contains(&sub) => self.push_backlog(env, e),
                    Err(_) if waits && !self.parked.iter().any(|p| p.1.id == e.id) => {
                        let at = if let Some(cl) = &self.light {
                            crate::light_client::ChainSource::height(cl.as_ref())
                        } else {
                            self.rpc.ledger(|l| l.tip()).unwrap_or(0)
                        };
                        self.parked.push_back((sub, e, at));
                        if self.parked.len() > MAX_LOCKED {
                            self.parked.pop_front();
                        }
                    }
                    _ => {}
                }
                // more already waiting: handle them first, and tick once they are through (or
                // every 30 s at least): with a tick after each, a phone reaching its chain over
                // Tor read a location 226 s after it arrived, behind 15 messages and 15 ticks
                if crate::lag().is_none() && self.lagged.is_empty() && self.peeked.is_none() {
                    self.peeked = self.client.next_event(Duration::ZERO);
                }
                if self.peeked.is_none() || self.ticked.elapsed() >= Duration::from_secs(30) {
                    self.tick();
                }
                if t0.elapsed() >= Duration::from_secs(5) {
                    crate::say!("[{}] busy {:.1} s on one message (decode and tick) while others waited", self.name, t0.elapsed().as_secs_f64());
                }
                true
            }
            None => {
                self.tick();
                false
            }
        }
    }

    /// Puts a message back in the mailbox, to be handled again by a later `wait` (a message that
    /// arrived before what it depends on, such as an escalation before the tier below is on chain).
    pub fn defer(&mut self, env: Envelope, e: Event) {
        self.push_backlog(env, e);
    }

    /// The mailbox is bounded: past MAX_BACKLOG the oldest unhandled messages that belong to no kept
    /// case are dropped, so a flood of well-formed messages nobody acts on cannot grow it without end,
    /// nor push out the messages of the cases this node is working on.
    fn push_backlog(&mut self, env: Envelope, e: Event) {
        if let Msg::Place { case_id, sealed } = &env.msg {
            // kept only from the caller this node expects it from, once it has accepted the case: a
            // forged location, from any number of throwaway keys, takes no room the caller's needs
            // (review of M4 step 1: eight forgeries filled a per-case list before the caller's came)
            let expected = self.place_expect.get(case_id.as_str()).cloned().filter(|x| x.0 == env.sender);
            let have = self.places.get(case_id.as_str()).is_some_and(|v| !v.is_empty());
            if e.tag("p") == Some(self.me().as_str()) && expected.is_some() && !have {
                // when it reached the link, not when this node got round to it (both are reported)
                let at = crate::gossip::arrived(&e.id).unwrap_or_else(Instant::now);
                self.places_read.insert(case_id.to_string(), Instant::now());
                self.places.entry(case_id.to_string()).or_default().push((env.sender.clone(), sealed.clone(), at));
                // Event::Location (which unlocks "Open in Maps" and ACTIVE_CASE) is emitted by
                // the responder role only once it confirms acceptance (§14.1).
                let _ = open_place;
            }
        }
        if let Msg::CallerUpdate {
            case_id,
            kind,
            sealed,
        } = &env.msg
        {
            let expected = self
                .place_expect
                .get(case_id.as_str())
                .is_some_and(|x| x.0 == env.sender);
            if e.tag("p") == Some(self.me().as_str()) && expected {
                if let (Some(from_xo), Ok(ct)) = (wire::xonly(&env.sender), hex::decode(sealed)) {
                    if let Some(pt) = wire::unseal(
                        &self.keys,
                        &from_xo,
                        format!("{case_id}/update").as_bytes(),
                        &ct,
                    ) {
                        if let Ok(body) = String::from_utf8(pt) {
                            if kind == "pos" {
                                if let Ok(v) = serde_json::from_str::<serde_json::Value>(&body) {
                                    if let (Some(la), Some(lo)) = (v["lat"].as_f64(), v["lon"].as_f64()) {
                                        if la.is_finite()
                                            && lo.is_finite()
                                            && (-90.0..=90.0).contains(&la)
                                            && (-180.0..=180.0).contains(&lo)
                                        {
                                            if let Some(ch) = self.active_channel.as_mut() {
                                                if ch.case_id == *case_id {
                                                    ch.note_caller_point(la, lo);
                                                }
                                            }
                                            self.caller_live_pos.insert(case_id.to_string(), (la, lo));
                                            crate::say!("[{}] caller live pos update ({la:.5}, {lo:.5})", self.name);
                                            // Only a responder whose acceptance is confirmed gets the
                                            // map/ACTIVE_CASE update; a requester that has not accepted
                                            // keeps the point for later but the app is not switched over.
                                            if self.location_open.contains(case_id.as_str()) {
                                                crate::events::emit(crate::events::Event::Location {
                                                    node: self.name.clone(),
                                                    case: case_id.clone(),
                                                    lat: la,
                                                    lon: lo,
                                                });
                                            }
                                        }
                                    }
                                }
                            } else {
                                crate::say!("[{}] caller update ({kind}): {body}", self.name);
                                crate::events::emit(crate::events::Event::CallerUpdate {
                                    node: self.name.clone(),
                                    case: case_id.clone(),
                                    kind: kind.clone(),
                                    body,
                                });
                            }
                        }
                    }
                }
            }
        }
        self.backlog.push_back((env, e));
        let kept = &self.kept;
        trim(&mut self.backlog, MAX_BACKLOG, |x| x.0.msg.case_id().is_some_and(|c| kept.contains_key(c)));
    }

    /// The first message, old or new, for which `f` returns Some; others stay in the mailbox.
    pub fn wait<T>(
        &mut self,
        timeout: Duration,
        mut f: impl FnMut(&Envelope, &Event) -> Option<T>,
    ) -> Option<T> {
        let end = Instant::now() + timeout;
        loop {
            for i in 0..self.backlog.len() {
                let r = {
                    let (env, e) = &self.backlog[i];
                    f(env, e)
                };
                if let Some(t) = r {
                    self.backlog.remove(i);
                    return Some(t);
                }
            }
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                return None;
            }
            self.pull(left.min(Duration::from_millis(200)));
        }
    }

    /// Everything `f` accepts until `timeout` or until `enough` returns true.
    pub fn collect<T>(
        &mut self,
        timeout: Duration,
        mut f: impl FnMut(&Envelope, &Event) -> Option<T>,
        mut enough: impl FnMut(&[T]) -> bool,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let end = Instant::now() + timeout;
        while !enough(&out) {
            let left = end.saturating_duration_since(Instant::now());
            if left.is_zero() {
                break;
            }
            // in slices of two seconds, so a rule that depends on time (`enough` ending a wait some
            // while after the first answer) is asked again even when nothing more arrives
            if let Some(t) = self.wait(left.min(Duration::from_secs(2)), &mut f) {
                out.push(t);
            }
        }
        out
    }

    /// Everything `f` accepts until the chain reaches `height` (a protocol deadline, judged by this
    /// node's own chain tip) or until `enough` returns true. `cap` bounds the wait on a chain that
    /// stops producing blocks.
    pub fn collect_until<T>(
        &mut self,
        height: u32,
        cap: Duration,
        mut f: impl FnMut(&Envelope, &Event) -> Option<T>,
        mut enough: impl FnMut(&[T]) -> bool,
    ) -> Vec<T> {
        let mut out = Vec::new();
        let end = Instant::now() + cap;
        while !enough(&out) && self.tip() < height && Instant::now() < end {
            if let Some(t) = self.wait(Duration::from_secs(2), &mut f) {
                out.push(t);
            }
        }
        out
    }

    /// Forgets the cached height, so the next message is signed with the chain's height now (an
    /// escalation's height fixes its draw block, which must not be mined yet when it arrives).
    pub fn refresh_height(&mut self) {
        self.height_at = None;
    }

    /// The chain height for judging deadlines: as `height`, but refreshed every 2 s.
    pub fn tip(&mut self) -> u32 {
        if self
            .height_at
            .map(|t| t.elapsed() > Duration::from_secs(2))
            .unwrap_or(true)
        {
            self.height_at = None;
        }
        self.height()
    }

    /// Waits for the first announcement of `role`; returns (identity, key, url).
    pub fn find_service(
        &mut self,
        role: &str,
        timeout: Duration,
    ) -> Option<(String, String, String)> {
        let r = role.to_string();
        self.wait(timeout, |env, _| match &env.msg {
            Msg::Announce { role, key, url } if *role == r => {
                Some((env.sender.clone(), key.clone(), url.clone()))
            }
            _ => None,
        })
    }

    pub fn all_services(
        &mut self,
        role: &str,
        want: usize,
        timeout: Duration,
    ) -> Vec<(String, String, String)> {
        let r = role.to_string();
        let mut seen = std::collections::HashSet::new();
        self.collect(
            timeout,
            |env, _| match &env.msg {
                Msg::Announce { role, key, url }
                    if *role == r && seen.insert(env.sender.clone()) =>
                {
                    Some((env.sender.clone(), key.clone(), url.clone()))
                }
                _ => None,
            },
            |v| v.len() >= want,
        )
    }

    pub fn summary(&self) -> i32 {
        if self.light.is_some() || crate::config::var("BITAID_RPC_COUNT").is_ok() {
            let asks = self.light.as_ref().map(|cl| cl.ask_count()).unwrap_or(0);
            self.log(&format!(
                "chain stats: rpc_calls={}, light_asks={asks}",
                self.rpc.call_count()
            ));
        }
        crate::events::emit(crate::events::Event::Summary { node: self.name.clone(), passed: self.passed, failed: self.failed });
        println!(
            "[{}] {} passed, {} failed",
            self.name, self.passed, self.failed
        );
        if self.failed == 0 {
            0
        } else {
            1
        }
    }
}

pub fn point_hex(p: &Point) -> String {
    hex::encode(p.serialize())
}
pub fn point_from(s: &str) -> Option<Point> {
    Point::from_slice(&hex::decode(s).ok()?).ok()
}
pub fn scalar_from(s: &str) -> Option<Scalar> {
    Scalar::from_slice(&hex::decode(s).ok()?).ok()
}

fn holds_tier(held: &std::collections::HashSet<(String, u32)>, case: &str, recorded: u32) -> bool {
    recorded < crate::ledger::MANY_TIERS && held.contains(&(case.to_string(), recorded))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn one_commitment_of_a_later_review_says_nothing_of_the_others() {
        use crate::{arb::{REVIEW_ATTEMPT, REVIEW_BASE}, ledger::recorded_tier};
        let held: std::collections::HashSet<_> = [1, REVIEW_BASE, REVIEW_BASE + REVIEW_ATTEMPT, 255].map(|t| ("c".to_string(), t)).into();
        let read = |t: u32| super::holds_tier(&held, "c", recorded_tier(t));
        assert!(read(1) && read(REVIEW_BASE) && !read(2) && !read(REVIEW_BASE + 1));
        // the second review's rounds are recorded under the same number as its first panel
        assert!((0..4).all(|r| !read(REVIEW_BASE + REVIEW_ATTEMPT + r)));
    }

    /// A node that reads events straight, over a chain written by the test.
    struct Bench(Node, String);
    fn key(x: u8) -> Keypair {
        Keypair::from_seckey_slice(&Secp256k1::new(), &[x; 32]).unwrap()
    }
    fn id(k: &Keypair) -> String {
        k.x_only_public_key().0.to_string()
    }
    fn part(k: &Keypair, case: &str, x: usize) -> Event {
        say(k, case, Msg::SeatPart { case_id: case.into(), incident: format!("{x}"), nonces: vec![] })
    }
    fn say(k: &Keypair, case: &str, m: Msg) -> Event {
        let tags = vec![vec!["c".into(), case.into()], vec!["t".into(), m.name().into()]];
        Event::new(k, kind::CASE, tags, b64(&wire::sign(k, 1, m)))
    }
    fn list(k: &Keypair, ids: &[&str]) -> (Event, String) {
        let l: Vec<String> = ids.iter().map(|x| x.to_string()).collect();
        let root = crate::ledger::checkpoint_root(&l).unwrap();
        (Event::new(k, kind::ANCHOR, vec![], b64(&wire::sign(k, 1, Msg::Checkpoint { leaves: l }))), root)
    }
    impl Bench {
        fn new() -> Bench {
            let rpc = Rpc::new("http://127.0.0.1:1", "w");
            rpc.edit_ledger(|_| ());
            let mut n = Node::new("t", &[], rpc, None);
            (n.height_cache, n.height_at) = (200, Some(Instant::now() + Duration::from_secs(86_400)));
            let case = "ca".repeat(32);
            n.set_pool(&id(&key(90)), &[id(&key(91)), id(&key(92))]);
            n.keep_under(&case, &id(&key(90)), &id(&key(80)));
            Bench(n, case)
        }
        fn anchor(&mut self, root: &str, h: u32) {
            self.0.rpc.edit_ledger(|l| {
                l.anchors.push((root.into(), h));
                l.anchors.sort_by_key(|a| a.1);
                l.blocks.push((h, format!("{h}")));
                l.blocks.sort_by_key(|b| b.0);
            });
            self.0.settle();
        }
        /// What came from the links, then whatever was put back to be read again.
        fn read(&mut self, v: &[&Event]) {
            for e in v {
                self.0.decode(e);
            }
            self.0.deliver(200);
        }
        fn log(&self, by: u32) -> Vec<u8> {
            let seats = [id(&key(1)), id(&key(2))];
            crate::keeping::kept(&self.0.history, &self.1, &id(&key(80)), &[&seats[0], &seats[1]], &[], &[], by).bytes
        }
    }

    #[test]
    fn a_list_no_block_bears_out_displaces_none_that_one_does() {
        let mut b = Bench::new();
        let (m, o) = (part(&key(1), &b.1, 1), part(&key(2), &b.1, 2));
        for x in 0..40u8 {
            let fake = list(&key(7), &[&m.id, &format!("{x:02x}").repeat(32)]);
            b.read(&[&fake.0]);
        }
        let (real, root) = list(&key(91), &[&m.id, &o.id]);
        b.read(&[&real, &m, &o]);
        assert!(b.0.history.is_empty(), "nothing is anchored yet");
        b.anchor(&root, 50);
        assert!(!b.0.knows_log(1, 100), "two messages are listed and not read");
        b.read(&[&m, &o]);
        assert_eq!(b.0.history.iter().map(|e| e.height).collect::<Vec<_>>(), [50, 50]);
        assert!(b.0.knows_log(1, 100));
        // lists beyond the bound go oldest first, and what goes is a gap, never a thing known
        let mut b = Bench::new();
        b.read(&[&real]);
        let long: Vec<String> = (0..4_096u32).map(|i| hex::encode(bitaid_core::hashes::sha256(&i.to_le_bytes()))).collect();
        for x in 0..FRESH_LEAVES / 4_096 + 1 {
            let mut l = long.clone();
            l[0] = hex::encode([x as u8; 32]);
            b.0.note_checkpoint(&l);
        }
        assert!(b.0.fresh_leaves <= FRESH_LEAVES && !b.0.fresh.contains_key(&root));
        b.anchor(&root, 50);
        assert!(!b.0.knows_log(1, 100));
        b.read(&[&real, &m, &o]);
        assert!(b.0.knows_log(1, 100) && b.0.history.len() == 2, "read again, it counts");
    }

    #[test]
    fn a_message_anchored_twice_is_in_everybodys_record_or_nobodys() {
        let case = Bench::new().1;
        let early = part(&key(1), &case, 1_000);
        let flood: Vec<Event> = (0..70).map(|x| part(&key(1), &case, x)).collect();
        let ids: Vec<&str> = flood.iter().map(|e| e.id.as_str()).collect();
        let (first, second, after) = (list(&key(91), &[&early.id, &"01".repeat(32)]), list(&key(91), &[&early.id, &"02".repeat(32)]), list(&key(91), &ids));
        let all: Vec<&Event> = flood.iter().collect();
        let mut logs = vec![];
        // read in time; after the flood, so that it was refused; before it, so that it was pushed out
        for order in 0..3 {
            let mut b = Bench::new();
            if order == 0 {
                b.anchor(&first.1, 50);
                b.read(&[&first.0, &early]);
            }
            b.anchor(&after.1, 110);
            b.anchor(&second.1, 120);
            b.read(&[&after.0, &second.0]);
            if order == 2 {
                b.read(&[&early]);
                b.read(&all);
            } else {
                b.read(&all);
                b.read(&[&early]);
            }
            if order > 0 {
                b.anchor(&first.1, 50);
                b.read(&[&first.0]);
                if !b.0.is_here(&early.id) {
                    assert!(!b.0.knows_log(1, 100), "not held any more: the archivists are asked");
                    b.read(&[&early]);
                }
            }
            assert_eq!(b.0.history.iter().filter(|e| e.height == 50).count(), 1, "order {order}");
            logs.push(b.log(100));
        }
        assert!(logs[0].len() > 200 && logs.iter().all(|l| *l == logs[0]));
    }

    #[test]
    fn a_crowd_of_strangers_shuts_no_party_out() {
        let mut b = Bench::new();
        let case = b.1.clone();
        let k = b.0.kept.get_mut(&case).unwrap();
        k.open.extend((0..OPEN_SENDERS).map(|x| (format!("{x}"), 1)));
        let (seat, caller, pool, stranger) = (part(&key(1), &case, 1), part(&key(80), &case, 2), part(&key(91), &case, 3), part(&key(5), &case, 4));
        for e in [&seat, &caller, &pool, &stranger] {
            b.anchor(&e.id, 50);
            b.read(&[e]);
        }
        let on = |b: &Bench| b.0.history.iter().map(|e| e.seen.id.clone()).collect::<Vec<_>>();
        assert_eq!(on(&b), [caller.id.clone(), pool.id.clone()]);
        // named by a stranger, or by one member however often, a key is no party. Most of the pool makes it one, and
        // what was left out of its messages is read again
        for (by, n) in [(5, 2), (92, 3), (92, 4), (91, 6)] {
            let l = say(&key(by), &case, Msg::IntakeList { case_id: case.clone(), accepts: vec![(id(&key(1)), format!("{n:02x}").repeat(32))], raw: vec![] });
            b.anchor(&l.id, 60);
            b.read(&[&l]);
            assert_eq!(on(&b).len(), n);
        }
        assert!(on(&b).contains(&seat.id) && !on(&b).contains(&stranger.id));
    }

    #[test]
    fn an_anchorer_sends_its_list_again_once_a_block_holds_it() {
        let mut b = Bench::new();
        let (l, root) = list(&key(91), &["01".repeat(32).as_str(), &"02".repeat(32)]);
        let _ = l;
        b.0.own_lists.insert(root.clone(), (vec!["01".repeat(32), "02".repeat(32)], 40));
        // however many lists others write meanwhile
        for x in 0..120u8 {
            let mut v: Vec<String> = (0..4_096u32).map(|i| hex::encode(bitaid_core::hashes::sha256(&i.to_le_bytes()))).collect();
            v[0] = format!("{x:02x}").repeat(32);
            b.0.note_checkpoint(&v);
        }
        b.anchor(&root, 50);
        assert!(b.0.roots.contains_key(&root) && b.0.own_lists.is_empty() && b.0.listed.contains_key(&"01".repeat(32)));
    }

    #[test]
    fn a_node_finds_what_it_lacks_by_its_id_whatever_else_is_anchored() {
        let dir = std::env::temp_dir().join(format!("bitaid-gaps-{}", rand::random::<u32>()));
        let srv = crate::blossom::spawn("127.0.0.1:0", dir.clone(), Default::default()).unwrap();
        let mut ark = Bench::new();
        ark.0.log_dir = Some(dir.clone());
        let case = ark.1.clone();
        let (m, o) = (part(&key(1), &case, 1), part(&key(2), &case, 2));
        // sealed for others; without the tag of its kind; and nothing at all, a lot of it
        let tags = |x: &[(&str, &str)]| x.iter().map(|(a, b)| vec![a.to_string(), b.to_string()]).collect::<Vec<_>>();
        let sealed = Event::new(&key(1), kind::CASE, tags(&[("c", &case), ("enc", "1"), ("t", "ballot-commit")]), b64(b"sealed"));
        let bare = Event::new(&key(2), kind::CASE, tags(&[("c", &case)]), part(&key(2), &case, 3).content);
        let junk: Vec<Event> = (0..40u8).map(|x| Event::new(&key(5), kind::CASE, tags(&[("c", &case), ("t", "flag")]), b64(&vec![x; 400_000]))).collect();
        let all: Vec<&Event> = [&m, &o, &sealed, &bare].into_iter().chain(&junk).collect();
        let ids: Vec<&str> = all.iter().map(|e| e.id.as_str()).collect();
        let (l, root) = list(&key(91), &ids);
        ark.anchor(&root, 50);
        ark.read(&[&l]);
        ark.read(&all);
        assert!(ark.0.knows_log(1, 100));
        let mut late = Bench::new();
        late.0.archives = vec![srv.url.clone()];
        late.anchor(&root, 50);
        assert!(!late.0.knows_log(1, 100));
        // (what does not fit into one answer comes with the next ones)
        for h in 101..110 {
            late.0.rpc.edit_ledger(|l| l.blocks.push((h, format!("{h}"))));
            late.0.fill_gaps(1, 100);
        }
        assert!(late.0.knows_log(1, 100));
        assert_eq!(late.log(100), ark.log(100));
        assert_eq!(late.0.history.iter().filter(|e| e.msg.timed()).count(), 3);
        assert!(late.0.locked.iter().any(|e| e.id == sealed.id) && late.0.void.len() == 40);
        let _ = std::fs::remove_dir_all(dir);
    }

    #[test]
    fn only_what_nobody_can_read_counts_as_nothing() {
        let mut b = Bench::new();
        let case = b.1.clone();
        // a wrong key opens nothing: the message is kept until the right one comes
        let good = [9u8; 32];
        let m = Msg::BallotCommit { case_id: case.clone(), commitment: "00".repeat(32) };
        let tags = vec![vec!["c".into(), case.clone()], vec!["enc".into(), "1".into()], vec!["t".into(), m.name().into()]];
        let ballot = Event::new(&key(1), kind::CASE, tags, b64(&wire::encrypt(&good, case.as_bytes(), &wire::sign(&key(1), 1, m))));
        b.0.add_case_key(&case, [7u8; 32]);
        b.anchor(&ballot.id, 50);
        b.read(&[&ballot]);
        assert!(b.0.void.is_empty() && b.0.knows_log(1, 100) && b.0.history.is_empty());
        b.0.offer_case_key(&case, "s2", good);
        assert_eq!(b.0.history.len(), 1);
        // one that a block no longer holds waits for the next that does
        let p = part(&key(1), &case, 1);
        assert_eq!(b.0.take(&p), Err(Unread::Wait));
        // pushed out of what is sealed here: a gap if no block anchors it, known if one does
        let mut b = Bench::new();
        let seal = |x: usize| Event::new(&key(6), kind::CASE, vec![vec!["c".into(), format!("{x:064x}")], vec!["enc".into(), "1".into()], vec!["t".into(), "flag".into()]], b64(b"x"));
        let (held, loose) = (seal(1), seal(2));
        b.anchor(&held.id, 50);
        b.read(&[&held, &loose]);
        for x in 0..MAX_LOCKED {
            b.0.locked.push_back(Event { id: format!("{x}"), ..loose.clone() });
        }
        b.read(&[&seal(3)]);
        assert!(b.0.void.contains_key(&held.id) && b.0.void.len() == 1 && b.0.is_here(&held.id) && !b.0.is_here(&loose.id));
        b.0.offer_case_key(&format!("{:064x}", 1), "s", good);
        assert!(!b.0.is_here(&held.id), "another key: it is asked for again");
    }

    #[test]
    fn what_only_waits_for_its_block_is_no_garbage() {
        let mut b = Bench::new();
        let m = part(&key(1), &b.1, 1);
        b.read(&[&m]);
        assert!(!b.0.is_here(&m.id));
        b.anchor(&m.id, 50);
        assert!(!b.0.knows_log(1, 100));
        b.read(&[&m]);
        assert!(b.0.knows_log(1, 100) && b.0.void.is_empty() && b.0.history.len() == 1);
    }

    #[test]
    fn garbage_that_a_block_anchors_stops_nobody() {
        let mut b = Bench::new();
        let case = b.1.clone();
        let tags = |x: &[(&str, &str)]| x.iter().map(|(a, b)| vec![a.to_string(), b.to_string()]).collect::<Vec<_>>();
        let plain = Event::new(&key(5), kind::CASE, tags(&[("c", &case), ("t", "flag")]), b64(b"nothing"));
        let sealed = Event::new(&key(5), kind::CASE, tags(&[("c", &case), ("enc", "1"), ("t", "flag")]), b64(b"nothing"));
        b.0.add_case_key(&case, [9u8; 32]);
        for e in [&plain, &sealed] {
            b.anchor(&e.id, 50);
            assert!(!b.0.knows_log(1, 100), "not here yet");
            b.read(&[e]);
            assert!(b.0.knows_log(1, 100), "here, and nothing in it");
        }
        // (another key may open what this one did not, so that is still here)
        assert!(b.0.void.contains_key(&plain.id) && b.0.locked.iter().any(|e| e.id == sealed.id));
    }

    #[test]
    fn a_hidden_log_delays_and_never_stops() {
        let mut since = HashMap::new();
        let mut at = |missing: &[&str], tip: u32| still_waited_for(&mut since, missing.iter().map(|c| c.to_string()).collect(), tip);
        assert_eq!(at(&["a"], 100), ["a"]);
        assert_eq!(at(&["a", "b"], 100 + UNREAD_WAIT - 1), ["a", "b"]);
        assert_eq!(at(&["a", "b"], 100 + UNREAD_WAIT), ["b"], "a is nobody's by now, b still has time");
        assert_eq!(at(&["a"], 100 + 10 * UNREAD_WAIT), [""; 0], "given up on once, not waited for again");
        assert_eq!(at(&[], 5_000), [""; 0]);
        assert_eq!(at(&["b"], 5_001), ["b"], "one that was read and went missing again starts afresh");
    }

    #[test]
    fn a_long_review_never_silences_its_own_relayer() {
        assert_eq!(open_bound(false, 0, 1_000_000), PER_SENDER_OPEN, "a stranger's bound never grows");
        // a full review: 90 seats and as many replacements, with a key, a notice and a reseating each,
        // and three messages for every input of its seizure
        assert!(open_bound(true, 100, 100) > 180 * 3 + 200 * 3);
        assert!(OFFICE_ARCHIVISTS * PER_OFFICE < MAX_HISTORY / 3, "a case's whole roster cannot fill the record");
        assert_eq!((weight(500), weight(100_000)), (1, 13), "a long message counts for several");
        assert!(office_msg(&Msg::ReviewSeats { case_id: "c".into(), tier: 100, seats: vec![] }));
        assert!(open_bound(true, 100, 1_000) > open_bound(true, 100, 999), "an outage never uses it up");
    }

    #[test]
    fn a_wrong_key_displaces_no_right_one() {
        let (bad, good) = ([1u8; 32], [2u8; 32]);
        let msg = |k: &[u8; 32], m: &[u8]| wire::encrypt(k, b"case", m);
        // the caller and one seat give a wrong key, and plant a message that it opens; another seat gives the
        // right one, before or after
        let offered: HashMap<String, [u8; 32]> = [("caller", bad), ("s1", bad), ("s2", good)].map(|(w, k)| (w.into(), k)).into();
        for own in [None, Some(bad), Some(good)] {
            assert_eq!(open_with(own, Some(&offered), "case", &msg(&good, b"ballot")).unwrap(), (good, b"ballot".to_vec()));
            assert_eq!(open_with(own, Some(&offered), "case", &msg(&bad, b"planted")).unwrap().0, bad);
        }
        assert!(open_with(Some(bad), None, "case", &msg(&good, b"ballot")).is_none());
        assert!(open_with(None, Some(&offered), "other", &msg(&good, b"ballot")).is_none());
    }

    #[test]
    fn a_flood_never_pushes_out_kept_entries() {
        let mut v: VecDeque<(bool, usize)> = (0..100).map(|i| (true, i)).collect();
        for i in 0..50_000 {
            v.push_back((false, i));
            trim(&mut v, 1_000, |x| x.0);
            assert!(v.len() <= 1_000 + 1_000 / 10);
        }
        assert_eq!(v.iter().filter(|x| x.0).count(), 100, "every kept entry stays");
        assert_eq!(v.iter().take(100).map(|x| x.1).collect::<Vec<_>>(), (0..100).collect::<Vec<_>>());
    }

    #[test]
    fn own_paired_device_connects_without_stake_and_foreign_core_refuses() {
        let secp = Secp256k1::new();
        let phone_sk = SecretKey::from_slice(&[0x42u8; 32]).unwrap();
        let phone_kp = Keypair::from_secret_key(&secp, &phone_sk);
        let phone_pub = phone_kp.x_only_public_key().0.to_string();

        // Pick two free local TCP ports
        let p_own = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };
        let p_foreign = {
            let l = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
            l.local_addr().unwrap().to_string()
        };

        let phone_pub_own = phone_pub.clone();
        let own_verify: Verify = Arc::new(move |k: &XOnlyPublicKey, stake: &str| {
            if k.to_string().eq_ignore_ascii_case(&phone_pub_own) {
                return Ok(());
            }
            let _: bitcoin::OutPoint = stake.parse().map_err(|_| "not an outpoint".to_string())?;
            Ok(())
        });
        let foreign_verify: Verify = Arc::new(|_k: &XOnlyPublicKey, stake: &str| {
            let _: bitcoin::OutPoint = stake.parse().map_err(|_| "not an outpoint".to_string())?;
            Ok(())
        });

        let _own_core = Gossip::start_with(
            Some(&p_own),
            &[],
            None,
            Some(Demand { verify: own_verify, names: vec![p_own.clone()] }),
            None,
        )
        .expect("own core listen");
        let _foreign_core = Gossip::start_with(
            Some(&p_foreign),
            &[],
            None,
            Some(Demand { verify: foreign_verify, names: vec![p_foreign.clone()] }),
            None,
        )
        .expect("foreign core listen");

        let no_stake_cred = Credential { keys: phone_kp, stake: String::new() };

        // Dialling own Core with paired identity key and empty stake MUST succeed
        let d_own = Gossip::start_with(None, &[p_own.clone()], None, None, Some(no_stake_cred.clone()))
            .expect("dial own core");
        assert_eq!(d_own.wait_links(1, Duration::from_secs(3)), 1, "own Core must accept paired device without stake");

        // Dialling foreign Core with the exact same empty-stake credential MUST be refused
        let d_foreign = Gossip::start_with(None, &[p_foreign.clone()], None, None, Some(no_stake_cred))
            .expect("dial foreign core");
        assert_eq!(d_foreign.wait_links(1, Duration::from_millis(800)), 0, "foreign Core must refuse empty stake");

        // A phone dials its own Core AND foreign tip sources: only the own-Core dial may go without
        // a stake; the foreign one must get the staked credential, so both links come up.
        let staked = Credential {
            keys: Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[0x43u8; 32]).unwrap()),
            stake: format!("{}:0", "ab".repeat(32)),
        };
        let own = Credential { keys: phone_kp, stake: String::new() };
        let d_both = Gossip::start_with_own(
            None,
            &[p_own.clone(), p_foreign.clone()],
            None,
            None,
            Some(staked),
            Some((p_own.clone(), own)),
        )
        .expect("dial both");
        assert_eq!(d_both.wait_links(2, Duration::from_secs(3)), 2, "own Core without stake, foreign with stake");
    }
}

/// Opens a sealed exact location from `caller`, and returns it only if it is the one the alert
/// committed to and a real place on Earth.
pub fn open_place(keys: &bitcoin::secp256k1::Keypair, caller: &str, case_id: &str, sealed: &str, commit: &str) -> Option<(f64, f64)> {
    let pt = wire::unseal(keys, &wire::xonly(caller)?, format!("{case_id}/place").as_bytes(), &hex::decode(sealed).ok()?)?;
    let v: serde_json::Value = serde_json::from_slice(&pt).ok()?;
    let (lat, lon) = (v["lat"].as_str()?.parse::<f64>().ok()?, v["lon"].as_str()?.parse::<f64>().ok()?);
    let salt = v["salt"].as_str()?;
    let real = lat.is_finite() && lon.is_finite() && (-90.0..=90.0).contains(&lat) && (-180.0..=180.0).contains(&lon);
    (real && crate::case::place_commitment(case_id, lat, lon, salt) == commit).then_some((lat, lon))
}
