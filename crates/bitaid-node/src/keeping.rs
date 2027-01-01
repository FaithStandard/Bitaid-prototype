//! Who keeps the record of a case the caller's side never signed (Specification §3.6): twenty storage
//! slots, each paid only for a copy that one of its two candidates proved to hold.
//!
//! Every node finds the same answer from the anchored log and the chain alone. The record is fixed at the
//! signing deadline: the case's anchored messages up to it, and the footage that three archives of A's
//! committee had signed for. The block after it draws the candidates, a later block picks the slices each has
//! to show, and a proof counts by the block that anchors it.
//!
//! This version keeps whole uploads: the shards of §8.3 are not built. Nor is the second draw of a slot
//! nobody proved: its budget goes back to the wallet.

use crate::blossom;
use crate::chain::Rpc;
use crate::hosts::{Item, PROOF_SLICES};
use crate::stall_live::SLOTS;
use crate::wire::{Envelope, Msg};
use bitaid_core::hashes::sha256;
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::sync::Mutex;

/// Anchored messages one key can have in the kept record, or in its proofs. A node records the first of them
/// by block, and one more, whatever else that key sent and in whatever order it came (`node::Timed`), so every
/// node sees whether a key passed the bound: then all of that key's are left out, by everyone.
pub const PER_KEY: usize = 64;
/// Uploads of one party that are kept.
pub const PER_PARTY: usize = 4;
/// Uploads of a case that are kept: with the log, a node proves them all within `PER_KEY` messages.
pub const PER_CASE: usize = 60;
/// What names the log among the items a candidate proves.
const LOG: &str = "log";

/// Blocks from the deadline to the one that picks the slices, and from there in which a proof counts: 12
/// after the draw, and 72 (§10.3), or a third of a test's shorter wait: on a test chain ten blocks can come in
/// three seconds.
pub fn windows(sign_blocks: u32) -> (u32, u32) {
    (1 + (sign_blocks / 84).max(4), (sign_blocks / 14).max(sign_blocks.min(72) / 3))
}

/// The last block whose proofs count.
pub fn closes(deadline: u32, sign_blocks: u32) -> u32 {
    let (pick, prove) = windows(sign_blocks);
    deadline + pick + prove
}

/// What a slot keeps.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Kept {
    /// the case's log as one blob, listed like an upload so that it is proven like one
    pub log: Item,
    pub bytes: Vec<u8>,
    pub uploads: Vec<Item>,
}

/// A message as it goes into the record: without the height, which each node reads from the anchors it knows.
pub fn plain(e: &Envelope) -> Vec<u8> {
    let mut b = vec![];
    ciborium::into_writer(&Envelope { height: 0, ..e.clone() }, &mut b).expect("an envelope serializes");
    b
}

/// What tells one message from another: the same on every node, however it came.
pub fn digest(e: &Envelope) -> [u8; 32] {
    sha256(&plain(e))
}

/// The anchored messages of `case` that a block up to `by` timed, by each of `who`, without a key that has more
/// than `PER_KEY` of them. A sealed message is left out: who can read it depends on keys that were handed out.
fn anchored<'a>(hist: &'a [Envelope], case: &str, by: u32, who: &HashSet<&str>) -> BTreeMap<Vec<u8>, &'a Envelope> {
    let mut all: BTreeMap<Vec<u8>, &Envelope> = BTreeMap::new();
    for e in hist {
        if e.height > 0 && e.height <= by && !e.seen.sealed && e.msg.timed() && who.contains(e.sender.as_str()) && e.msg.case_id() == Some(case) {
            // (sent twice, it counts from its first block)
            all.entry(plain(e)).and_modify(|x| if e.height < x.height { *x = e }).or_insert(e);
        }
    }
    let mut n: HashMap<&str, usize> = HashMap::new();
    all.values().for_each(|e| *n.entry(e.sender.as_str()).or_default() += 1);
    all.retain(|_, e| n[e.sender.as_str()] <= PER_KEY);
    all
}

/// The record of `case` at `deadline`: what the caller's side, the seats and the pool said in time, in an order
/// that depends on nothing else, and the footage `committee` signed for.
pub fn kept(hist: &[Envelope], case: &str, caller: &str, seats: &[&str], pool: &[String], committee: &[String], deadline: u32) -> Kept {
    let parties: Vec<&str> = seats.iter().copied().chain([caller]).collect();
    let who: HashSet<&str> = parties.iter().copied().chain(pool.iter().map(|p| p.as_str())).collect();
    let said = anchored(hist, case, deadline, &who);
    // (each message behind its length, so that no two records read alike)
    let mut bytes = format!("Bitaid/case-log/v1/{case}").into_bytes();
    for m in said.keys() {
        bytes.extend_from_slice(&(m.len() as u32).to_le_bytes());
        bytes.extend_from_slice(m);
    }
    let log = Item {
        uploader: LOG.into(),
        blobs: vec![(hex::encode(sha256(&bytes)), bytes.len() as u64)],
        slice_roots: vec![hex::encode(blossom::slice_root(&bytes))],
    };
    let mut uploads: BTreeMap<&str, BTreeMap<String, Item>> = BTreeMap::new();
    for e in said.values().filter(|e| parties.contains(&e.sender.as_str())) {
        let Msg::Evidence { blobs, slice_roots, receipts, .. } = &e.msg else { continue };
        let i = Item { uploader: e.sender.clone(), blobs: blobs.clone(), slice_roots: slice_roots.clone() };
        // a listing alone may be of footage nobody ever had, or of other bytes than those the archives hold
        let safe = || blossom::receipts(case, &e.sender, blobs, slice_roots, receipts, committee) >= bitaid_core::stall::THRESHOLD;
        if i.well_formed() && blobs.iter().all(|b| b.1 <= blossom::RECEIPT_BLOB) && safe() {
            uploads.entry(e.sender.as_str()).or_default().insert(i.id(), i);
        }
    }
    // the first of every party before the second of any, so that nobody's many leave no room for another's one
    let of: Vec<Vec<Item>> = uploads.into_values().map(|m| m.into_values().take(PER_PARTY).collect()).collect();
    let uploads = (0..PER_PARTY).flat_map(|k| of.iter().filter_map(move |v| v.get(k).cloned())).take(PER_CASE).collect();
    Kept { log, bytes, uploads }
}

/// Which items each of `cands` proved, by the block that anchored the proof.
fn proven(hist: &[Envelope], case: &str, k: &Kept, cands: &[String], picked: u32, closes: u32, hash: &str) -> HashMap<String, BTreeSet<String>> {
    let items: HashMap<String, &Item> = k.uploads.iter().chain([&k.log]).map(|i| (i.id(), i)).collect();
    let who: HashSet<&str> = cands.iter().map(|c| c.as_str()).collect();
    let mut out: HashMap<String, BTreeSet<String>> = HashMap::new();
    for e in anchored(hist, case, closes, &who).values().filter(|e| e.height > picked) {
        let Msg::HostProof { item, shown, .. } = &e.msg else { continue };
        if shown.len() <= PROOF_SLICES && items.get(item).is_some_and(|i| i.proved(hash, &e.sender, shown)) {
            out.entry(e.sender.clone()).or_default().insert(item.clone());
        }
    }
    out
}

/// Which candidate each slot goes to, as places in `cands`, whose first twenty are the first candidates of the
/// slots and the next twenty the second; and the rest of those that hold everything asked. A slot answers if a
/// candidate of it proved the log. An upload is asked for if half of the slots that answered proved it, so
/// that listing one nobody has leaves nobody unpaid. The slot goes to its first candidate that proved the log
/// and all that is asked.
fn assign(cands: &[String], log: &str, proved: &HashMap<String, BTreeSet<String>>) -> (Vec<Option<usize>>, Vec<usize>) {
    let of = |s: usize| [s, s + SLOTS].into_iter().filter(|i| *i < cands.len());
    let has = |i: usize, item: &str| proved.get(&cands[i]).is_some_and(|p| p.contains(item));
    let answered: Vec<usize> = (0..SLOTS).filter(|s| of(*s).any(|i| has(i, log))).collect();
    let mut n: HashMap<&String, usize> = HashMap::new();
    for s in &answered {
        let items: BTreeSet<&String> = of(*s).filter(|i| has(*i, log)).flat_map(|i| &proved[&cands[i]]).collect();
        items.into_iter().for_each(|i| *n.entry(i).or_default() += 1);
    }
    let asked: Vec<&String> = n.into_iter().filter(|x| 2 * x.1 >= answered.len()).map(|x| x.0).collect();
    let holds = |i: &usize| has(*i, log) && asked.iter().all(|a| has(*i, a));
    let slots: Vec<Option<usize>> = (0..SLOTS).map(|s| of(s).find(holds)).collect();
    let more = (0..cands.len()).filter(|i| holds(i) && !slots.contains(&Some(*i))).collect();
    (slots, more)
}

/// The nodes that keep a case, each with the bond behind it.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Keepers {
    /// one for each slot that a node was drawn for, whether or not any proved
    pub slots: Vec<Option<(String, u64)>>,
    /// candidates that proved everything too, in the order drawn, whose slot went to another
    pub more: Vec<(String, u64)>,
}

/// Everything the answer rests on, as the case stands.
pub struct Case<'a> {
    pub id: &'a str,
    pub caller: &'a str,
    pub seats: Vec<&'a str>,
    pub committee: &'a [String],
    pub deadline: u32,
    pub sign_blocks: u32,
    /// drawn by the block after the deadline (`stall_live::candidates`)
    pub cands: Vec<(String, u64)>,
}

/// Who keeps the case. None before the last block whose proofs count is buried, or while a block cannot be read.
pub fn keepers(hist: &[Envelope], rpc: &Rpc, pool: &[String], c: &Case) -> Option<Keepers> {
    let (picked, last) = (c.deadline + windows(c.sign_blocks).0, closes(c.deadline, c.sign_blocks));
    if rpc.height() < last + crate::draw_depth() {
        return None;
    }
    let hash = rpc.block_hash(picked)?;
    // the replay asks at every step, and checking proofs is slow. Nothing anchored later counts, so the
    // answer changes only with a message of the case that this node had missed, or had read a later anchor of
    type Key = (String, String, String);
    static KNOWN: Mutex<Option<HashMap<Key, Keepers>>> = Mutex::new(None);
    let mut read: Vec<(&str, u32, &str)> = hist
        .iter()
        .filter(|e| e.height > 0 && e.height <= last && e.msg.timed() && e.msg.case_id() == Some(c.id))
        .map(|e| (e.seen.id.as_str(), e.height, e.sender.as_str()))
        .collect();
    read.sort();
    let n = hex::encode(sha256(&serde_json::to_vec(&read).ok()?));
    let of = hex::encode(sha256(&serde_json::to_vec(&(c.caller, &c.seats, pool, c.deadline, &c.cands)).ok()?));
    let key = (format!("{}{hash}", c.id), of, n);
    if let Some(k) = KNOWN.lock().unwrap().as_ref().and_then(|m| m.get(&key)) {
        return Some(k.clone());
    }
    let k = kept(hist, c.id, c.caller, &c.seats, pool, c.committee, c.deadline);
    let names: Vec<String> = c.cands.iter().map(|x| x.0.clone()).collect();
    let (slots, more) = assign(&names, &k.log.id(), &proven(hist, c.id, &k, &names, picked, last, &hash));
    let at = |i: usize| c.cands[i].clone();
    let out = Keepers { slots: slots.into_iter().take(names.len()).map(|s| s.map(at)).collect(), more: more.into_iter().map(at).collect() };
    let mut g = KNOWN.lock().unwrap();
    let m = g.get_or_insert_with(HashMap::new);
    if m.len() >= 256 {
        m.clear();
    }
    m.insert(key, out.clone());
    Some(out)
}

/// The members of each pool this process knows, by the pool's key: whose messages the record keeps.
static POOLS: Mutex<Option<HashMap<String, Vec<String>>>> = Mutex::new(None);

pub fn know_pool(key: &str, members: &[String]) {
    let mut m = members.to_vec();
    m.sort();
    POOLS.lock().unwrap().get_or_insert_with(HashMap::new).insert(key.into(), m);
}

pub fn pool_of(key: &str) -> Option<Vec<String>> {
    POOLS.lock().unwrap().as_ref()?.get(key).cloned()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn s(x: &[&str]) -> BTreeSet<String> {
        x.iter().map(|i| i.to_string()).collect()
    }
    fn cands(n: usize) -> Vec<String> {
        (0..n).map(|i| format!("n{i}")).collect()
    }
    fn msg(who: &str, h: u32, x: u8) -> Envelope {
        Envelope { v: 1, height: h, sender: who.into(), seen: Default::default(), msg: Msg::SeatPart { case_id: "c".into(), incident: format!("{x}"), nonces: vec![] } }
    }
    fn log(hist: &[Envelope]) -> Kept {
        kept(hist, "c", "caller", &["s1", "s2"], &["p1".into()], &[], 100)
    }

    #[test]
    fn every_node_reads_the_same_record() {
        let mut h = vec![msg("s1", 50, 1), msg("s2", 100, 2), msg("caller", 7, 3), msg("p1", 60, 4)];
        let k = log(&h);
        h.reverse();
        assert_eq!(log(&h), k, "in whatever order it came");
        h.push(h[0].clone());
        assert_eq!(log(&h), k, "or how often");
        h[0].height -= 1;
        h.pop();
        assert_eq!(log(&h), k, "and whichever of a message's anchors a node read first");
        // what is not of the record: too late, not anchored, a stranger's, another case's, sealed
        for e in [
            msg("s1", 101, 9),
            msg("s1", 0, 9),
            msg("x", 50, 9),
            Envelope { msg: Msg::SeatPart { case_id: "d".into(), incident: "9".into(), nonces: vec![] }, ..msg("s1", 50, 9) },
            Envelope { seen: crate::wire::Seen { sealed: true, ..Default::default() }, ..msg("s1", 50, 9) },
        ] {
            assert_eq!(log(&[&h[..], &[e]].concat()), k);
        }
        assert_ne!(log(&h[1..]), k);
        // nobody can make the nodes disagree by saying more than each of them records: with one more than
        // the bound all of that key's go, whichever of them a node holds
        let flood: Vec<Envelope> = (0..=PER_KEY as u8 + 9).map(|x| msg("s2", 50, 100 + x)).collect();
        let without: Vec<Envelope> = h.iter().filter(|e| e.sender != "s2").cloned().collect();
        for part in [&flood[..=PER_KEY], &flood[5..]] {
            assert_eq!(log(&[&h[..], part].concat()), log(&without));
        }
    }

    #[test]
    fn a_slot_is_paid_only_for_what_it_proved() {
        let c = cands(45);
        let p = |v: &[(usize, &[&str])]| -> HashMap<String, BTreeSet<String>> { v.iter().map(|(i, x)| (format!("n{i}"), s(x))).collect() };
        let (slots, more) = assign(&c, "log", &HashMap::new());
        assert!(slots.iter().all(|x| x.is_none()) && slots.len() == SLOTS && more.is_empty(), "nobody proved, nobody is paid");
        // slot 0: its first candidate. Slot 1: the second, since the first never proved. Slot 2: the first has
        // the footage and no log. Slot 3: the first lacks an upload most have
        let (slots, more) = assign(&c, "log", &p(&[
            (0, &["log", "a"]),
            (20, &["log", "a"]),
            (21, &["log", "a"]),
            (2, &["a"]),
            (3, &["log"]),
            (23, &["log", "a"]),
        ]));
        assert_eq!(slots[..5], [Some(0), Some(21), None, Some(23), None]);
        assert_eq!(more, [20], "it holds a copy, and its slot went to another");
        // an upload that one slot in three has is nobody's duty, and one that half have is everybody's
        assert_eq!(assign(&c, "log", &p(&[(0, &["log", "fake"]), (1, &["log"]), (2, &["log"])])).0[..3], [Some(0), Some(1), Some(2)]);
        assert_eq!(assign(&c, "log", &p(&[(0, &["log", "a"]), (1, &["log"])])).0[..2], [Some(0), None]);
        // two candidates of one slot count once: they cannot make their own upload a duty of the rest
        assert_eq!(assign(&c, "log", &p(&[(0, &["log", "fake"]), (20, &["log", "fake"]), (1, &["log"]), (2, &["log"])])).0[..3], [Some(0), Some(1), Some(2)]);
        // fewer nodes than slots
        assert_eq!(assign(&cands(2), "log", &p(&[(1, &["log"])])).0[..3], [None, Some(1), None]);
    }

    #[test]
    fn proofs_count_by_block_and_by_node() {
        // (a log of many slices, so that two nodes are asked for different ones)
        let h: Vec<Envelope> = ["s1", "s2", "caller"].iter().flat_map(|w| (0..20u8).map(|x| Envelope {
            msg: Msg::SeatPart { case_id: "c".into(), incident: "7".repeat(5_000), nonces: vec![] },
            ..msg(w, 50 + x as u32, x)
        }).enumerate().map(|(i, mut e)| {
            if let Msg::SeatPart { incident, .. } = &mut e.msg { incident.push_str(&i.to_string()); }
            e
        })).collect();
        let k = log(&h);
        assert!(k.bytes.len() > 50 * blossom::SLICE);
        let read = |b: &str| (b == k.log.blobs[0].0).then(|| k.bytes.clone());
        let proof = |who: &str, at: u32, hash: &str| Envelope {
            msg: Msg::HostProof { case_id: "c".into(), item: k.log.id(), shown: k.log.show(hash, who, read).unwrap() },
            ..msg(who, at, 0)
        };
        let c = cands(3);
        let of = |v: Vec<Envelope>| proven(&[h.clone(), v].concat(), "c", &k, &c, 105, 117, "aa");
        assert_eq!(of(vec![proof("n0", 106, "aa"), proof("n1", 117, "aa")]).len(), 2);
        assert!(of(vec![proof("n0", 105, "aa")]).is_empty(), "before the block that asks is known");
        assert!(of(vec![proof("n0", 118, "aa")]).is_empty(), "too late");
        assert!(of(vec![proof("n0", 110, "ab")]).is_empty(), "for another block");
        assert!(of(vec![proof("stranger", 110, "aa")]).is_empty());
        assert!(of(vec![Envelope { sender: "n1".into(), ..proof("n0", 110, "aa") }]).is_empty(), "another node's proof");
        // a node that floods the case is left out by everybody
        let mut many: Vec<Envelope> = (0..PER_KEY as u8).map(|x| msg("n0", 110, x)).collect();
        many.push(proof("n0", 110, "aa"));
        assert!(of(many).is_empty());
    }

    #[test]
    fn the_windows_are_those_of_a_review() {
        assert_eq!(windows(crate::stall_live::SIGN_BLOCKS), (1 + crate::hosts::HOST_COPY_BLOCKS, crate::hosts::HOST_PROOF_BLOCKS));
        // the shortest wait a test may ask for still closes the proofs before the claims
        assert!(closes(0, 30) < 30);
    }
}
