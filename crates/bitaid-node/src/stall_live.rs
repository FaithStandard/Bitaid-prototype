//! The unsigned-case exit in live nodes (§3.6 "Signing late", B.1 two doors). A caller whose phone was
//! jammed, broken or taken has about a week to sign; whoever answers the alert goes on the anchored
//! record. If nobody signs for the caller by the deadline, its funding output A is paid out without it.
//!
//! Everything here is read from the anchored log and the chain: which accepts came in time, where the
//! deadline lies, whether the caller's side signed before it. Pool members and the archivists of A's
//! committee run the same code, so there is nothing to vote on, and a node lacking a part of the record
//! waits. Off unless the caller asks for it at registration (`Template::stall`), on a two-door pool.
//!
//! A seat that claims takes its place in the arbitration queue with a certificate of the pool, which stands
//! in for the incident such a case never has (§10.7).
//!
//! From there the panel is the ordinary one: the certificate gives the roster, the seat that claims the
//! evidence key, and every node computes the payout from the ruling that stands.
//!
//! Not here yet: the proofs of storage and the second draw. Also a first A only (no
//! re-lock), no service packages or seat classes, and every archivist weighing the same in the draw.

use crate::case::{self, Alerted};
use crate::chain::Rpc;
use crate::ledger::UnsignedClaim;
use crate::wire::{self, Envelope, Msg};
use bitaid_core::payouts;
use bitaid_core::hashes::sha256;
use bitaid_core::outputs::funding_leaf;
use bitaid_core::stall::{self, ArchivistStatus, DrawRequest, Terminal, TerminalLog};
use bitaid_core::tree::ScriptTree;
use bitaid_core::txbuild;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bitcoin::{OutPoint, ScriptBuf, Transaction, Witness, XOnlyPublicKey};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

/// Blocks between a host's notices that it is there (§3.6: seen within `stall::ACTIVITY_WINDOW`).
pub const ALIVE_BLOCKS: u32 = 48;
/// Blocks after H0 in which intake lists and releases still count.
pub const INTAKE_BLOCKS: u32 = 12;
/// And at least this many after the first list, so that a few early lists cannot close the intake on
/// the rest of the pool.
pub const INTAKE_MIN_BLOCKS: u32 = 24;
/// Without a majority's lists this many blocks after the first one, the case has no exit.
pub const INTAKE_LAPSE_BLOCKS: u32 = 144;
/// Blocks from H0 for the caller's side to sign, and from there for a seat to open a panel.
pub const SIGN_BLOCKS: u32 = 1_008;
/// What one intake list may name.
pub const MAX_ACCEPTS: usize = 64;

/// `SIGN_BLOCKS`, or a test's shorter wait (every node of the test has to agree on it). Shorter only
/// where this process has seen that its chain is regtest.
pub fn sign_blocks() -> u32 {
    crate::config::var("BITAID_TEST_SIGN_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|b| (30..=SIGN_BLOCKS).contains(b) && crate::chain::on_regtest())
        .unwrap_or(SIGN_BLOCKS)
}

/// What a registration adds when its A has the stall exit: where the draw is anchored, and its result.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct StallReg {
    /// the confirmed coin A's transaction spends: one draw per coin, so no caller draws twice
    pub identity: String,
    pub output_index: u32,
    pub committee: Vec<String>,
}

/// How old a standing must be for the draw: about 90 days. Shorter only on regtest, for tests.
pub fn senior_lag(rpc: &Rpc) -> u32 {
    crate::config::var("BITAID_TEST_SENIOR_LAG")
        .ok()
        .and_then(|v| v.parse().ok())
        .filter(|_| rpc.is_regtest())
        .unwrap_or(stall::SENIOR_LAG)
}

/// Every bonded archive's standing at block `h`, from the anchored log.
pub fn statuses(hist: &[Envelope], rpc: &Rpc, oracle: &XOnlyPublicKey, h: u32) -> Vec<ArchivistStatus> {
    let mut seen: HashMap<&str, u32> = HashMap::new();
    for e in hist.iter().filter(|e| e.height <= h) {
        if matches!(e.msg, Msg::HostOffer { .. } | Msg::HostAlive { .. }) {
            let x = seen.entry(e.sender.as_str()).or_default();
            *x = (*x).max(e.height);
        }
    }
    crate::hosts::registered(hist, rpc, oracle, h, h)
        .into_iter()
        .map(|key| ArchivistStatus {
            last_available: seen.get(key.as_str()).copied(),
            key,
            registered: true,
            bonded: true,
            exited: false,
            suspended: false,
            labor: 1,
        })
        .collect()
}

/// The coin a draw is asked for: one only the caller's own case key can spend, so nobody else can ask in
/// its name.
pub fn identity_spk(caller: &str) -> Option<ScriptBuf> {
    Some(ScriptBuf::new_p2tr(&Secp256k1::verification_only(), wire::xonly(caller)?, None))
}

/// The eligible archivists at the finished snapshot `snap`, as every node reads them from the log.
pub fn eligible_at(hist: &[Envelope], rpc: &Rpc, oracle: &XOnlyPublicKey, pool: &[String], snap: u32) -> Option<Vec<stall::Eligible>> {
    let cohort = snap.checked_sub(senior_lag(rpc))?;
    let pool: HashSet<String> = pool.iter().cloned().collect();
    Some(stall::senior_eligible(&statuses(hist, rpc, oracle, cohort), cohort, &statuses(hist, rpc, oracle, snap), snap, &pool))
}

/// Where the pool's members say which committee they read for a coin's draw.
pub fn draw_topic(coin: &OutPoint) -> String {
    hex::encode(sha256(format!("Bitaid/draw-seen/{coin}").as_bytes()))
}

/// The committee drawn for the coin `identity` of `caller`, once its request is anchored and its seed
/// block buried. An error is a reason to wait or to refuse, never to sign: a root other than this node's
/// own may be a false request or history missing here.
pub fn committee_for(
    hist: &[Envelope],
    rpc: &Rpc,
    oracle: &XOnlyPublicKey,
    pool: &[String],
    caller: &str,
    identity: &OutPoint,
    output_index: u32,
) -> Result<(DrawRequest, Vec<String>), String> {
    let id = identity.to_string();
    let coin = rpc.output(identity).ok_or("the draw's coin is not on chain")?;
    if Some(coin.1) != identity_spk(caller) {
        return Err("the draw's coin is not locked to the caller's key".into());
    }
    let mut asked: Vec<(u32, u32, &str, u32, &str)> = hist
        .iter()
        .filter(|e| e.sender == caller)
        .filter_map(|e| match &e.msg {
            Msg::StallDraw { funding_identity, output_index, pool, snapshot_height, root, .. } if *funding_identity == id => {
                Some((e.height, *output_index, pool.as_str(), *snapshot_height, root.as_str()))
            }
            _ => None,
        })
        .collect();
    asked.sort();
    asked.dedup();
    let first = *asked.first().ok_or("no draw request is anchored for this coin")?;
    // two different requests in the first block would let a caller pick
    if asked.iter().filter(|x| x.0 == first.0).count() > 1 {
        return Err("two draw requests for this coin in one block".into());
    }
    let (h, index, key, snapshot_height, root) = first;
    if index != output_index || key != oracle.to_string() {
        return Err("the first draw request for this coin is another one".into());
    }
    if rpc.output_height(identity).is_none_or(|x| x > h) {
        return Err("the coin was not confirmed when its draw was requested".into());
    }
    if snapshot_height + crate::draw_depth() > h || snapshot_height + stall::ACTIVITY_WINDOW < h {
        return Err("the draw's snapshot is not a recent finished one".into());
    }
    let seed_height = h + 1;
    if rpc.height() < seed_height + crate::draw_depth() {
        return Err("the draw's seed block is not buried yet".into());
    }
    let eligible = eligible_at(hist, rpc, oracle, pool, snapshot_height).ok_or("the chain is too young for the draw")?;
    let eligibility_root = stall::eligibility_root(&eligible);
    if hex::encode(eligibility_root) != root {
        return Err("the eligible archivists differ from the request's: history is missing here, or it is false".into());
    }
    let req = DrawRequest {
        chain: rpc.chain(),
        funding_identity: *identity,
        version: 0,
        output_index,
        caller: caller.to_string(),
        pool: pool.to_vec(),
        snapshot_height,
        cohort_height: snapshot_height - senior_lag(rpc),
        eligibility_root,
        seed_height,
    };
    let seed: [u8; 32] = rpc
        .block_hash(seed_height)
        .and_then(|h| hex::decode(h).ok())
        .and_then(|b| b.try_into().ok())
        .ok_or("the draw's seed block cannot be read")?;
    let c = stall::draw_committee(&req, &seed, &eligible)?;
    Ok((req, c))
}

/// A's tree with both doors, from the registration's keys.
pub fn a_tree(
    wallet: &str,
    scoped: &str,
    oracle: &str,
    preferred: &str,
    fallback_height: u32,
    committee: &[String],
) -> Option<ScriptTree> {
    let keys = stall::committee_keys(committee, &HashSet::new()).ok()?;
    let (o, p) = (wire::xonly(oracle)?, wire::xonly(preferred)?);
    if o == p {
        return None;
    }
    Some(stall::funding_a(
        &Secp256k1::verification_only(),
        &wire::xonly(wallet)?,
        &bitaid_core::scripts::KeyPolicy::single(wire::xonly(scoped)?),
        &o,
        &p,
        fallback_height,
        &keys,
    ))
}

/// Whether A was made as it must be: its committee is the draw anchored for the coin it spends, and it
/// is where the request said. A caller that chose its committee gets an ordinary case and no exit.
pub fn check_a(hist: &[Envelope], rpc: &Rpc, a: &Alerted, pool: &[String]) -> Result<(), String> {
    let s = a.stall.as_ref().ok_or("no stall exit was registered")?;
    let oracle = wire::xonly(&a.oracle_key).ok_or("oracle key")?;
    let identity: OutPoint = s.identity.parse().map_err(|_| "funding coin")?;
    let (req, c) = committee_for(hist, rpc, &oracle, pool, &a.caller, &identity, s.output_index)?;
    if c != s.committee {
        return Err("its committee is not the one the chain drew".into());
    }
    let (raw, _, _) = rpc.raw_tx_and_block(&a.funding.txid.to_string()).ok_or("A is not confirmed")?;
    let tx: Transaction = bitcoin::consensus::deserialize(&raw).map_err(|e| e.to_string())?;
    if tx.input.len() != 1 {
        return Err("A's transaction must spend the draw's coin alone".into());
    }
    let at = stall::bind_output(&req, &tx, &a.funding_tree().script_pubkey(), a.funding_value)?;
    (at == a.funding).then_some(()).ok_or_else(|| "A is another output of its transaction".into())
}

/// How a followed case stands here. Nothing in it is final: every look reads the log and the chain again,
/// and what cannot be undone is kept in the terminal log alone.
#[derive(Default)]
struct CaseRecord {
    looked: Option<Instant>,
    ruling: Option<Ruling>,
    /// nobody signed for the caller by the final deadline, and there are seats to pay
    unsigned: Option<UnsignedClaim>,
    /// the nodes drawn to keep it, each with its bond, and the seats
    drawn: Vec<(String, u64)>,
    seats: Vec<String>,
    signed: bool,
    /// a part of the log is missing here
    gap: bool,
    why: String,
    /// bundles already checked, by hash: checking one verifies hundreds of signatures
    bundles: HashMap<[u8; 32], Option<Bundle>>,
}

/// Everything the caller's side has to sign (§3.6), checked: the roster and its incident transaction.
#[derive(Clone, Debug)]
pub struct Bundle {
    pub roster: case::Rostered,
    pub txid: bitcoin::Txid,
}

/// A seat the closed intake gives.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Seat {
    pub who: String,
    /// the hash of its accept
    pub accept: String,
    pub spk: String,
    pub musig: String,
}

/// Whether this node can account for everything anchored in blocks `from..=to`.
pub type Known<'a> = &'a dyn Fn(u32, u32) -> bool;

/// How long a claim of the caller's alone, without a verdict, keeps an unsigned case open after the claim
/// period, in signing periods: two weeks (§3.6, provisional).
pub const CALLER_CLAIM_PERIODS: u32 = 2;

/// Storage slots an unsigned case's record is kept in (§3.6): slot i keeps the log and shard i of each
/// upload, and any ten rebuild it.
pub const SLOTS: usize = 20;

/// How far down the draw's order a certificate tells which nodes are the pool's own members.
pub const COVERED: usize = 256;

/// The archival node a slot pays: where, and at most how much, which is the bond behind the slot.
pub type Slot = Option<(ScriptBuf, u64)>;

/// Where an unsigned case's deposit goes (§3.6): first the panel fees of the seats whose claim was upheld,
/// in order and as far as it reaches, then one equal budget for each slot, spare sats to the lowest. A
/// slot pays its own node and no other: what an empty one, or a node's cap, leaves over goes back to the
/// wallet. If a budget would be too small to relay, only the lowest slots are funded. Returns what the
/// parties get, and what each paid node gets.
#[allow(clippy::type_complexity)]
fn deposit_outs(deposit: u64, fees: &[(u64, ScriptBuf)], slots: &[Slot], wallet: &ScriptBuf) -> (Vec<(u64, ScriptBuf)>, Vec<(u64, ScriptBuf)>) {
    let mut left = deposit;
    let (mut outs, mut nodes) = (vec![], vec![]);
    for (fee, to) in fees {
        let x = left.min(*fee);
        left -= x;
        outs.push((x, to.clone()));
    }
    let caps: Vec<u64> = slots.iter().map(|s| s.as_ref().map_or(0, |x| x.1)).collect();
    let mut back = left;
    for (x, slot) in slot_budgets(left, &caps).into_iter().zip(slots) {
        if let Some((to, _)) = slot.as_ref().filter(|_| x > 0) {
            back -= x;
            nodes.push((x, to.clone()));
        }
    }
    outs.push((back, wallet.clone()));
    (outs, nodes)
}

/// The outputs of one payout: the parties' and the storage nodes'. A part too small to relay joins the
/// largest of the parties', never a node's, whose bond is the most it may be paid. If all the parties get
/// together is too small, the last node paid makes up the difference, or gives its part up if what it keeps
/// would not relay either. Returns how many nodes are paid.
fn join_outs(parties: Vec<(u64, ScriptBuf)>, mut nodes: Vec<(u64, ScriptBuf)>) -> (usize, Vec<(u64, ScriptBuf)>) {
    let mut outs = payouts::merge_outputs(parties);
    if let ([small], Some(last)) = (&mut outs[..], nodes.last_mut()) {
        let need = payouts::DUST.saturating_sub(small.0);
        let give = if last.0 >= payouts::DUST + need { need } else { last.0 };
        if need > 0 {
            small.0 += give;
            last.0 -= give;
        }
    }
    nodes.retain(|x| x.0 > 0);
    let n = nodes.len();
    outs.extend(nodes);
    (n, outs)
}

/// What the deposit pays each slot, given the bond behind it (0 for an empty one).
pub fn slot_budgets(left: u64, bonds: &[u64]) -> Vec<u64> {
    let n = (SLOTS as u64).min(left / payouts::DUST);
    // (a node whose bond could not back an output that relays is not paid)
    let pay = |(i, bond): (usize, &u64)| {
        let i = i as u64;
        let x = if i < n { (left / n + u64::from(i < left % n)).min(*bond) } else { 0 };
        if x >= payouts::DUST { x } else { 0 }
    };
    bonds.iter().enumerate().map(pay).collect()
}

/// How what is left of seized bonds is shared among the nodes that keep an unsigned case (§3.6, §12). `bonds`
/// are those of the nodes in the order drawn, less what the case's deposit paid each. The first twenty take
/// equal shares, none more than its own bond: what a node is paid for must never be worth more than what it has at stake. What that leaves over
/// pays for more copies, by the next nodes in the order, as much each as one of the first. Returns each
/// node's part, and what no bond is left to answer for.
pub fn keepers_shares(left: u64, bonds: &[u64]) -> (Vec<u64>, u64) {
    let n = ((left / payouts::DUST).clamp(1, SLOTS as u64) as usize).min(bonds.len());
    if n == 0 {
        return (vec![], left);
    }
    let mut rest = left;
    let mut out = vec![];
    for (i, bond) in bonds.iter().enumerate() {
        if i >= n && rest < payouts::DUST {
            break;
        }
        let share = left / n as u64 + u64::from((i as u64) < left % n as u64);
        let mut x = share.min(*bond).min(rest);
        // (a part too small to be paid by itself is not, unless it is all there is)
        if x < payouts::DUST && left >= payouts::DUST {
            x = 0;
        }
        rest -= x;
        out.push(x);
    }
    (out, rest)
}

/// The outputs of a seizure in a case nobody signed: `owed` to the parties first, and the rest, `left`, to the
/// `nodes` that keep the case, each up to the bond given with it. What no bond answers for goes back to `spk`,
/// to wait there. None is too small to relay, and none of what is too small lifts a node above its bond.
pub fn seizure_outs(left: u64, mut owed: Vec<(u64, ScriptBuf)>, nodes: Vec<(ScriptBuf, u64)>, spk: &ScriptBuf) -> Vec<(u64, ScriptBuf)> {
    let (shares, rest) = keepers_shares(left, &nodes.iter().map(|x| x.1).collect::<Vec<_>>());
    owed.push((rest, spk.clone()));
    join_outs(owed, shares.into_iter().zip(nodes).filter(|(x, _)| *x > 0).map(|(x, n)| (x, n.0)).collect()).1
}

/// What a panel's final ruling pays in a case the caller's side never signed (§3.6). Bounty and reward go
/// by the very rules of a signed case, with two differences: an outcome not achieved pays no good-faith
/// share, and the deposit never goes to a responder, a misuse ruling included, so that none gains by
/// cutting the caller off. `fees` are the panel fees of the seats whose claim was upheld. The outputs add up
/// to the escrow, or there is no payout. Returns how many storage slots are paid, too.
pub fn panel_outs(
    pots: [u64; 3],
    template: &wire::Template,
    seats: &[ScriptBuf],
    wallet: &ScriptBuf,
    verdict: &wire::Ballot,
    fees: &[(u64, ScriptBuf)],
    slots: &[Slot],
) -> Result<(usize, Vec<(u64, ScriptBuf)>), String> {
    if template.service_offer.is_some() {
        return Err("service packages do not have this exit yet".into());
    }
    if seats.is_empty() || fees.iter().any(|f| !seats.contains(&f.1)) {
        return Err("only a seat's fee can come back".into());
    }
    let [deposit, reward, bounty] = pots;
    let parties = payouts::Parties {
        caller: wallet.clone(),
        responders: seats.to_vec(),
        merit: vec![1; seats.len()],
        good_faith_pct: 0,
        // (never used: only exact amounts are asked for)
        protected: ScriptBuf::new(),
    };
    let x = crate::settle::exact_panel_outputs(seats.len(), [0, reward, bounty], template, &parties, verdict).ok_or("the ruling gives no payout")?;
    let (d, nodes) = deposit_outs(deposit, fees, slots, wallet);
    let (n, outs) = join_outs(x.reward.into_iter().chain(x.bounty).chain(d).collect(), nodes);
    let sum: u64 = outs.iter().map(|o| o.0).sum();
    (sum == pots.iter().sum::<u64>()).then_some((n, outs)).ok_or_else(|| "the payout does not add up to the escrow".into())
}

/// How a case without the caller's side stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Row {
    /// every accept was released or lacked a majority
    NobodyToPay,
    /// no seat opened a panel in time
    NoClaim,
    /// a panel ruled
    Panel,
}

/// Everything an unsigned case's payout rests on. Its digest is what a node commits to before it signs:
/// two records that happen to pay the same are still two records.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Record {
    pub case: String,
    pub funding: String,
    pub h0: u32,
    pub deadline: u32,
    /// the pool members whose lists counted, each with its list's digest
    pub lists: Vec<(String, String)>,
    /// derived seats in order: responder, its accept's hash, its payout script
    pub seats: Vec<(String, String, String)>,
    pub released: Vec<String>,
    /// what the ranking read of each candidate: responder, labor, clean record, stated ETA, bond
    pub ranking: Vec<(String, u32, bool, u32, u64)>,
    pub row: Row,
    pub hosts: Vec<String>,
    /// the tier whose ruling stands, and that ruling's identity
    pub ruling: Option<(u32, String)>,
    pub outs: Vec<(u64, String)>,
}

impl Record {
    pub fn digest(&self) -> String {
        hex::encode(sha256(&serde_json::to_vec(self).expect("a record serializes")))
    }
}

#[derive(Clone, Debug)]
pub struct Ruling {
    pub record: Record,
    pub tx: Transaction,
}

/// The intake as the log closed it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Intake {
    /// the block of the first list
    pub first: u32,
    /// the block by which a majority of the pool had anchored its lists
    pub h0: u32,
    /// the last block whose lists and releases count
    pub close: u32,
    pub lists: Vec<(String, String)>,
    /// (responder, hash of its accept) with a majority of the whole pool behind it
    pub came: Vec<(String, String)>,
    pub released: BTreeSet<String>,
}

/// Reads the intake from the anchored lists. None before a majority of the pool anchored one, and for
/// good if none did in time. The same whatever order the messages came in, and nothing anchored after
/// its close changes it. A member's first anchored list is its list: a second one neither moves H0 nor
/// takes the first back.
pub fn intake(hist: &[Envelope], case: &str, pool: &[String]) -> Option<Intake> {
    let majority = pool.len() / 2 + 1;
    let mut all: BTreeMap<&str, BTreeMap<u32, BTreeSet<Vec<(String, String)>>>> = BTreeMap::new();
    for e in hist.iter().filter(|e| pool.contains(&e.sender)) {
        if let Msg::IntakeList { case_id, accepts, .. } = &e.msg {
            if case_id == case {
                let mut l = accepts.clone();
                l.sort();
                all.entry(&e.sender).or_default().entry(e.height).or_default().insert(l);
            }
        }
    }
    // (two lists in its first block, or one responder named twice: that member has said nothing)
    let lists: BTreeMap<&str, (u32, Vec<(String, String)>)> = all
        .into_iter()
        .filter_map(|(w, v)| {
            let (h, ls) = v.into_iter().next()?;
            let l = (ls.len() == 1).then(|| ls.into_iter().next()).flatten()?;
            let once = l.iter().map(|x| &x.0).collect::<HashSet<_>>().len() == l.len();
            (once && l.len() <= MAX_ACCEPTS).then_some((w, (h, l)))
        })
        .collect();
    let mut hs: Vec<u32> = lists.values().map(|x| x.0).collect();
    hs.sort();
    let (first, h0) = (*hs.first()?, *hs.get(majority - 1)?);
    if h0 > first + INTAKE_LAPSE_BLOCKS {
        return None;
    }
    let close = (h0 + INTAKE_BLOCKS).max(first + INTAKE_MIN_BLOCKS);
    let mut votes: BTreeMap<(String, String), usize> = BTreeMap::new();
    let mut counted = vec![];
    for (w, (_, l)) in lists.iter().filter(|x| x.1 .0 <= close) {
        counted.push((w.to_string(), hex::encode(sha256(&serde_json::to_vec(l).expect("a list serializes")))));
        for x in l {
            *votes.entry(x.clone()).or_default() += 1;
        }
    }
    let came: Vec<(String, String)> = votes.into_iter().filter(|x| x.1 >= majority).map(|x| x.0).collect();
    let released = hist
        .iter()
        .filter(|e| e.height <= close && matches!(&e.msg, Msg::IntakeRelease { case_id } if case_id == case))
        .map(|e| e.sender.clone())
        .filter(|w| came.iter().any(|c| c.0 == *w))
        .collect();
    Some(Intake { first, h0, close, lists: counted, came, released })
}

/// The signed accept of this hash, from any list that carries it: what a node needs of the intake is in
/// the log, so a restart loses nothing.
pub fn listed_accept<'a>(hist: impl IntoIterator<Item = &'a Envelope>, a: &Alerted, who: &str, hash: &str) -> Option<case::AcceptInfo> {
    hist.into_iter()
        .filter_map(|e| match &e.msg {
            Msg::IntakeList { case_id, accepts, raw } if *case_id == a.case_hex && raw.len() == accepts.len() => {
                raw.get(accepts.iter().position(|x| x.0 == who && x.1 == hash)?)
            }
            _ => None,
        })
        .filter_map(|b| wire::unb64(b))
        .find(|b| case::signed_accept_hash(b) == hash)
        .and_then(|b| case::open_signed_accept(a, who, &b))
}

/// Whether an accept's bond is as large as the case asks, and cannot go back to its owner while the case may
/// still need it. Whoever listed it, each reader asks this again.
fn backed(a: &Alerted, i: &case::AcceptInfo, sats: u64, listed: u32) -> bool {
    sats >= case::exposure_bond(a, crate::sats(crate::roles::BOND_FLOOR)) && i.bond_fallback >= listed.saturating_add(crate::roles::fallback_blocks() / 2)
}

type Ranking = Vec<(String, u32, bool, u32, u64)>;

/// The seats the closed intake gives, in order, by the ordinary ranking read at H0. An error is a reason
/// to wait.
fn derive(a: &Alerted, hist: &[Envelope], rpc: &Rpc, i: &Intake) -> Result<(Vec<Seat>, Ranking), String> {
    let past: Vec<Envelope> = hist.iter().filter(|e| e.height <= i.h0).cloned().collect();
    let standings = crate::seat_rank::replay_responder_standings(&past);
    let mut bonds: HashMap<String, String> = HashMap::new();
    let mut of: HashMap<String, Seat> = HashMap::new();
    let mut cands = vec![];
    let mut ranking: Ranking = vec![];
    for (w, hash) in i.came.iter().filter(|x| !i.released.contains(&x.0)) {
        let info = listed_accept(hist, a, w, hash).ok_or("no list here carries an accept the pool counted")?;
        let bond: OutPoint = info.bond.parse().map_err(|_| "a bond")?;
        let bond_sats = rpc.output(&bond).ok_or("a bond's transaction is not read yet")?.0;
        // an accept that does not put a sufficient bond at stake gives no seat, whoever listed it
        if !backed(a, &info, bond_sats, i.first) || crate::arb::accept_stake(a, &info, |op| rpc.output(op)).is_none() {
            continue;
        }
        let (labor_score, clean_no_show) = standings.get(w).map_or((0, true), |(l, st)| (*l, st.is_clean_at(i.h0)));
        ranking.push((w.clone(), labor_score, clean_no_show, info.claimed_eta_secs, bond_sats));
        bonds.insert(w.clone(), info.bond.clone());
        of.insert(w.clone(), Seat { who: w.clone(), accept: hash.clone(), spk: info.payout_spk.clone(), musig: info.musig_key.clone() });
        cands.push(crate::seat_rank::SeatCandidate {
            pubkey: w.clone(),
            labor_score,
            clean_no_show,
            claimed_eta_secs: info.claimed_eta_secs,
            bond_sats,
            accept_hash: hash.clone(),
        });
    }
    let cands = case::dedup_bond_candidates(cands, &bonds, &HashSet::new());
    let seats = case::select_ordinary_seats(&cands, a.template.max_signers as usize, &[], &HashSet::new())
        .into_iter()
        .map(|w| of.get(&w).cloned().ok_or_else(|| "a seat".to_string()))
        .collect::<Result<_, _>>()?;
    Ok((seats, ranking))
}

/// The one roster a case with the exit may ever have, once its intake is closed and buried and this node
/// knows all that was anchored in it. The caller signs for it, the pool co-signs for it, and the deadline
/// is read against it: all three through this.
pub fn canonical(a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String], known: Known) -> Result<(Intake, Vec<Seat>), String> {
    let i = intake(hist, &a.case_hex, pool).ok_or("the pool's lists have not closed the intake")?;
    if i.close + crate::draw_depth() > rpc.height() {
        return Err(format!("the intake closes at block {}", i.close));
    }
    if !known(since(a, rpc)?, i.close) {
        return Err("a part of the log is missing here".into());
    }
    let seats = derive(a, hist, rpc, &i)?.0;
    Ok((i, seats))
}

/// Whether a roster seats exactly `seats`, in order, each for the accept the pool counted and with the key
/// and destination of it.
fn seats_match(r: &case::Rostered, seats: &[Seat]) -> bool {
    r.seats.len() == seats.len()
        && r.payout_spks.len() == seats.len()
        && r.musig_keys.len() == seats.len()
        && r.accepts.iter().eq(seats.iter().map(|s| &s.accept))
        && r.seats.iter().zip(&r.payout_spks).zip(&r.musig_keys).zip(seats).all(|(((w, spk), k), s)| {
            *w == s.who && spk.to_hex_string() == s.spk && crate::node::point_hex(k) == s.musig
        })
}

/// The caller's own signed roster out of a message that carries it, nothing dropped from it.
fn roster_of(a: &Alerted, roster: &str) -> Option<case::Rostered> {
    let e = wire::verify(&wire::unb64(roster)?).ok()?;
    let Msg::Roster { case_id, seats, musig_keys, payout_spks, .. } = &e.msg else { return None };
    let (k, m, p) = (seats.len(), musig_keys.len(), payout_spks.len());
    if e.sender != a.caller || *case_id != a.case_hex || k == 0 || m != k || p != k {
        return None;
    }
    let r = case::Rostered::from_msg(&e.msg)?;
    let once = r.seats.iter().collect::<HashSet<_>>().len() == k;
    (once && r.musig_keys.len() == k && r.payout_spks.len() == k && r.caller_musig.is_some()).then_some(r)
}

/// The exit stays on regtest until it is whole: a claimed or a half-signed case has no way out yet.
pub fn allowed(regtest: bool) -> Result<(), String> {
    regtest.then_some(()).ok_or_else(|| "the unsigned-case exit runs on regtest only for now".into())
}

/// Seats that kept the caller's side from finishing: it opened the one roster by `by`, and these had not
/// anchored their part `span` blocks after that. Empty if the caller never opened it in time, or if every
/// seat did its part and only the caller's is missing.
fn silent_seats(a: &Alerted, hist: &[Envelope], seats: &[Seat], by: u32, span: u32) -> Vec<String> {
    let first = hist
        .iter()
        .filter(|e| e.height <= by && e.sender == a.caller)
        .filter_map(|e| match &e.msg {
            Msg::CallerOpened { case_id, roster } if *case_id == a.case_hex => Some((e.height, roster_of(a, roster).filter(|r| seats_match(r, seats))?)),
            _ => None,
        })
        .min_by_key(|x| (x.0, x.1.incident_txid));
    let Some((at, r)) = first else { return vec![] };
    if r.incident_txid != case::incident_tx(a, &r).compute_txid() {
        return vec![];
    }
    let want = case::build_set(a, &r).messages().len();
    let id = r.incident_txid.to_string();
    let did = |w: &str| {
        hist.iter().any(|e| {
            e.sender == w
                && e.height <= at + span
                && matches!(&e.msg, Msg::SeatPart { case_id, incident, nonces } if *case_id == a.case_hex && *incident == id && nonces.len() == want
                    && nonces.iter().all(|h| hex::decode(h).ok().is_some_and(|b| musig2::PubNonce::from_bytes(&b).is_ok())))
        })
    };
    seats.iter().filter(|s| !did(&s.who)).map(|s| s.who.clone()).collect()
}

/// The block that confirmed A: every node reads the case's log from there.
pub fn since(a: &Alerted, rpc: &Rpc) -> Result<u32, String> {
    let n = rpc.confirmations(&a.funding.txid);
    (n > 0).then(|| rpc.height().saturating_sub(n - 1)).ok_or_else(|| "the escrow is not confirmed".into())
}

/// The caller's side has signed: its roster, its valid partial signature for every payout and refund of
/// that roster's set, over nonces every signer signed for, and its scoped key's signature over the
/// incident transaction. Anything less has not signed: it would lock the pots and pay nobody.
pub fn bundle(a: &Alerted, env: &Envelope) -> Option<Bundle> {
    let Msg::CallerSigned { case_id, roster, nonces, partials, sig } = &env.msg else { return None };
    if *case_id != a.case_hex || env.sender != a.caller {
        return None;
    }
    let r = roster_of(a, roster)?;
    let tx = case::incident_tx(a, &r);
    let t = a.funding_tree();
    let d = txbuild::scriptspend_digest(&tx, 0, &[txbuild::txout(a.funding_value, t.script_pubkey())], &t.scripts[funding_leaf::ACCEPT]);
    let g = schnorr::Signature::from_slice(&hex::decode(sig).ok()?).ok()?;
    Secp256k1::verification_only().verify_schnorr(&g, &Message::from_digest(d), &wire::xonly(&a.scoped_key)?).ok()?;
    let txid = tx.compute_txid();
    if r.incident_txid != txid {
        return None;
    }
    case::verify_partials(a, &r, 0, nonces, partials).ok()?;
    Some(Bundle { roster: r, txid })
}

#[derive(Default)]
pub struct Tracker {
    cases: HashMap<String, CaseRecord>,
}

impl Tracker {
    /// Follows a case whose A has the exit.
    pub fn open(&mut self, a: &Alerted) {
        if a.stall.is_some() {
            self.cases.entry(a.case_hex.clone()).or_default();
        }
    }

    pub fn follows(&self, case: &str) -> bool {
        self.cases.contains_key(case)
    }

    pub fn ruling(&self, case: &str) -> Option<&Ruling> {
        self.cases.get(case)?.ruling.as_ref()
    }

    /// What the pool may certify of the case (§10.7), as this node's own replay finds it.
    pub fn unsigned(&self, case: &str) -> Option<&UnsignedClaim> {
        self.cases.get(case)?.unsigned.as_ref()
    }

    /// What `me` has to keep of the case, if it is one of the nodes drawn for it, the block that picks the
    /// slices to show, and the last whose proofs count.
    pub fn to_keep(&self, a: &Alerted, hist: &[Envelope], pool: &[String], me: &str) -> Option<(crate::keeping::Kept, (u32, u32))> {
        let c = self.cases.get(&a.case_hex)?;
        let u = c.unsigned.as_ref()?;
        let slot = c.drawn.iter().position(|x| x.0 == me)?;
        // (tests) BITAID_TEST_SKIP_SLOT: this many of the first nodes drawn keep nothing
        if crate::config::var("BITAID_TEST_SKIP_SLOT").ok().and_then(|x| x.parse().ok()).is_some_and(|n: usize| slot < n) {
            return None;
        }
        let k = keeping_case(a, &c.seats, u.deadline, c.drawn.clone())?;
        let kept = crate::keeping::kept(hist, k.id, k.caller, &k.seats, pool, k.committee, k.deadline);
        Some((kept, (u.deadline + crate::keeping::windows(k.sign_blocks).0, crate::keeping::closes(u.deadline, k.sign_blocks))))
    }

    pub fn ruled(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_some()).map(|x| x.0.clone()).collect()
    }

    pub fn open_cases(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_none() && !x.1.signed).map(|x| x.0.clone()).collect()
    }

    /// The case waits for messages that the chain says exist: the archive may have them.
    pub fn wants_log(&self, case: &str) -> bool {
        self.cases.get(case).is_some_and(|c| c.gap)
    }

    /// Whether a pool member may co-sign the incident `txid`. It is the same question the deadline asks,
    /// answered by the same code: the first complete bundle for the one roster, anchored in time and
    /// buried. So no member commits to an incident that another could later call unsigned.
    pub fn may_sign(&mut self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String], known: Known, txid: &bitcoin::Txid) -> Result<(), String> {
        let blocks = a.template.stall.as_ref().ok_or("no exit")?.sign_blocks;
        let c = self.cases.get_mut(&a.case_hex).ok_or("this case is not followed here")?;
        let (i, seats) = canonical(a, hist, rpc, pool, known)?;
        let buried = rpc.height().saturating_sub(crate::draw_depth());
        let (h, first) = c.first_bundle(a, hist, &seats, buried.min(i.h0 + blocks)).ok_or("the caller's side has no complete signature anchored and buried")?;
        if !known(since(a, rpc)?, h) {
            return Err("a part of the log is missing here".into());
        }
        (first == *txid).then_some(()).ok_or_else(|| "the caller's side signed another incident first".into())
    }

    /// One look at a case, at most every few seconds. Returns a line for the log when what it comes to, or
    /// waits for, changes.
    pub fn look(&mut self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String], known: Known) -> Option<String> {
        let c = self.cases.get_mut(&a.case_hex)?;
        let every = if c.ruling.is_some() || c.signed { 30 } else { 5 };
        if c.looked.is_some_and(|t| t.elapsed().as_secs() < every) {
            return None;
        }
        c.looked = Some(Instant::now());
        c.gap = false;
        c.unsigned = None;
        let found = c.decide(a, hist, rpc, pool, known);
        c.signed = matches!(found, Ok(None));
        let why = match &found {
            Ok(Some(r)) => format!("nobody signed for the caller by block {}: {:?}", r.record.deadline, r.record.row),
            Ok(None) => "the caller's side signed in time".into(),
            Err(w) => w.clone(),
        };
        c.ruling = found.ok().flatten();
        (!why.is_empty() && why != c.why).then(|| {
            c.why = why.clone();
            why
        })
    }
}

impl CaseRecord {
    /// The first complete bundle for exactly `seats` anchored by block `by`: its block and incident. Two in
    /// one block: the lower txid.
    fn first_bundle(&mut self, a: &Alerted, hist: &[Envelope], seats: &[Seat], by: u32) -> Option<(u32, bitcoin::Txid)> {
        if seats.is_empty() {
            return None;
        }
        hist.iter()
            .filter(|e| e.height <= by && e.sender == a.caller && matches!(&e.msg, Msg::CallerSigned { case_id, .. } if *case_id == a.case_hex))
            .filter_map(|e| {
                let k = sha256(&serde_json::to_vec(&e.msg).ok()?);
                if self.bundles.len() >= 64 {
                    self.bundles.clear();
                }
                let b = self.bundles.entry(k).or_insert_with(|| bundle(a, e)).as_ref()?;
                seats_match(&b.roster, seats).then_some((e.height, b.txid))
            })
            .min()
    }

    /// What the log makes of the case: Ok(None) if the caller's side signed in time, an error while there
    /// is something to wait for.
    fn decide(&mut self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String], known: Known) -> Result<Option<Ruling>, String> {
        let blocks = a.template.stall.as_ref().ok_or("no exit")?.sign_blocks;
        let buried = rpc.height().saturating_sub(crate::draw_depth());
        // nobody came, or it is too early: nothing to say
        let Some(i) = intake(hist, &a.case_hex, pool) else { return Err(String::new()) };
        let deadline = i.h0 + blocks;
        if buried <= deadline {
            return Err(String::new());
        }
        check_a(hist, rpc, a, pool).map_err(|e| format!("no exit yet: {e}"))?;
        let gap = |c: &mut Self| {
            c.gap = true;
            Err("a part of the log is missing here".to_string())
        };
        let from = since(a, rpc)?;
        if !known(from, deadline) {
            return gap(self);
        }
        let (seats, ranking) = derive(a, hist, rpc, &i)?;
        if self.first_bundle(a, hist, &seats, deadline).is_some() {
            return Ok(None);
        }
        let wallet = crate::arb::caller_restitution_spk(a).ok_or("the caller's destination")?;
        let [deposit, reward, bounty] = a.template.pots;
        let mut outs: Vec<(u64, ScriptBuf)> = vec![];
        let mut hosts: Vec<String> = vec![];
        let mut ruling = None;
        let row = if seats.is_empty() {
            outs.push((a.funding_value, wallet));
            Row::NobodyToPay
        } else {
            // a seat that withheld its part: the deposit is not the caller's to lose (§3.6). An opening
            // alone excuses nobody: if every seat did its part, the caller's side is what is missing
            let silent = silent_seats(a, hist, &seats, deadline - blocks / 7, blocks / 7);
            if !silent.is_empty() {
                return Err(format!("{} seat(s) did not do their part in the roster the caller opened; replacing them by the record is not built yet, so it stays pending", silent.len()));
            }
            let oracle = wire::xonly(&a.oracle_key).ok_or("pool key")?;
            let whos: Vec<&str> = seats.iter().map(|s| s.who.as_str()).collect();
            // the deposit pays archival nodes that the block after the deadline draws, none of them a
            // party, a member of the pool or one of those who sign this
            let order = storage_order(hist, rpc, a, &whos, deadline).ok_or("the draw of the archival nodes")?;
            let mut passed = [0u8; 32];
            for (i, _) in order.iter().enumerate().take(COVERED).filter(|x| pool.contains(&x.1 .0)) {
                passed[i / 8] |= 1 << (i % 8);
            }
            self.drawn = candidates(order, &passed);
            self.seats = whos.iter().map(|s| s.to_string()).collect();
            // from here on the case is unsigned for good, whatever becomes of its money
            let k = |s: &str| wire::xonly(s).ok_or("a key of the escrow");
            let committee = a.stall.iter().flat_map(|s| &s.committee).map(|x| k(x)).collect::<Result<Vec<_>, _>>()?;
            self.unsigned = Some(UnsignedClaim {
                case: a.case_hex.clone(),
                funding: a.funding,
                pool: oracle,
                caller: k(&a.caller)?,
                wallet: k(&a.wallet_key)?,
                scoped: k(&a.scoped_key)?,
                preferred: k(&a.preferred_key)?,
                fallback_height: a.fallback_height,
                committee: committee.try_into().map_err(|_| "a committee of five")?,
                passed,
                deadline,
                deadline_hash: rpc.block_hash(deadline).ok_or("a block hash")?,
                claim_by: deadline + blocks,
                record: sha256(&serde_json::to_vec(&(&a.case_hex, a.funding.to_string(), i.h0, deadline, &i.lists, seats.iter().map(|s| (&s.who, &s.accept, &s.spk)).collect::<Vec<_>>(), &i.released, &ranking)).expect("a finding serializes")),
                seats: seats
                    .iter()
                    .map(|s| Some((wire::xonly(&s.who)?, wire::h32(&s.accept)?)))
                    .collect::<Option<_>>()
                    .ok_or("a seat's key")?,
            });
            if !known(from, buried.min(deadline + blocks)) {
                return gap(self);
            }
            let claim_by = deadline + blocks;
            let by = |who: &[&str]| crate::arb::claimed_unsigned(rpc, &oracle, &a.case_hex, who, deadline, claim_by);
            let (by_seat, by_caller) = (by(&whos), by(&[a.caller.as_str()]));
            if !by_seat && buried <= claim_by {
                return Err(format!("nobody signed for the caller by block {deadline}; a seat or the caller may open a panel until block {claim_by}"));
            }
            // a claim of the caller's alone holds the case for a set time. If it could hold it for good, a caller
            // would open a panel, let it come to nothing, and take the deposit back at its wallet's fallback
            let hold = claim_by + CALLER_CLAIM_PERIODS * blocks;
            let (verdict, unread) = if by_caller && !by_seat { verdict_by(a, hist, rpc, hold, buried)? } else { (false, false) };
            let claimed = by_seat || verdict;
            if by_caller && !claimed {
                if buried <= hold {
                    return Err(format!("only the caller claims; without a verdict by block {hold} it is as if nobody did"));
                }
                if !known(from, hold) || buried <= hold + blocks && unread {
                    return gap(self);
                }
            }
            // only a node that proved it holds the case is paid for its slot
            let case = keeping_case(a, &self.seats, deadline, self.drawn.clone()).ok_or("no exit")?;
            let last = crate::keeping::closes(deadline, blocks);
            let Some(kept_by) = crate::keeping::keepers(hist, rpc, pool, &case) else {
                return Err(format!("its archival nodes may prove until block {last} that they hold the case"));
            };
            let to = |w: &str| Some(ScriptBuf::new_p2tr(&Secp256k1::verification_only(), wire::xonly(w)?, None));
            let slots: Vec<Slot> = kept_by.slots.iter().map(|s| s.as_ref().and_then(|(w, bond)| Some((to(w)?, *bond)))).collect();
            // (the nodes are the last outputs of a payout)
            let paid = |n: usize, outs: &[(u64, ScriptBuf)]| -> Vec<String> {
                let tail: HashSet<&ScriptBuf> = outs[outs.len() - n..].iter().map(|o| &o.1).collect();
                kept_by.slots.iter().flatten().filter(|s| to(&s.0).is_some_and(|x| tail.contains(&x))).map(|s| s.0.clone()).collect()
            };
            if claimed {
                let (r, rp, tier, v, end) = ruled_by_panel(a, hist, rpc)?;
                if buried <= end {
                    return Err(format!("tier {tier} ruled; its ruling can be appealed until block {end}"));
                }
                // (what is missing here may be all that another node's ruling rests on)
                if !known(from, end) || buried <= end + blocks.div_ceil(7) && unread_tiers(rpc, &a.case_hex, &rp, end) {
                    return gap(self);
                }
                let fees: Vec<(u64, ScriptBuf)> = fees_from_deposit(&rp).into_iter().map(|(_, seat, x)| (x, r.payout_spks[seat].clone())).collect();
                let (n, o) = panel_outs(a.template.pots, &a.template, &r.payout_spks, &wallet, &v, &fees, &slots)?;
                hosts = paid(n, &o);
                outs = o;
                ruling = Some((tier, hex::encode(sha256(&crate::arb::verdict_key(&v)))));
                Row::Panel
            } else {
                let (d, nodes) = deposit_outs(deposit, &[], &slots, &wallet);
                let (n, o) = join_outs(d.into_iter().chain([(reward + bounty, wallet)]).collect(), nodes);
                hosts = paid(n, &o);
                outs = o;
                Row::NoClaim
            }
        };
        if outs.iter().map(|o| o.0).sum::<u64>() != a.funding_value {
            return Err("the payout does not add up to the escrow".into());
        }
        let record = Record {
            case: a.case_hex.clone(),
            funding: a.funding.to_string(),
            h0: i.h0,
            deadline,
            lists: i.lists,
            seats: seats.into_iter().map(|s| (s.who, s.accept, s.spk)).collect(),
            released: i.released.into_iter().collect(),
            ranking,
            row,
            hosts,
            ruling,
            outs: outs.iter().map(|(x, s)| (*x, s.to_hex_string())).collect(),
        };
        Ok(Some(Ruling { record, tx: txbuild::payout(a.funding, &outs) }))
    }
}

/// Whether a panel of an unsigned case had reached a verdict by block `hold`, as the chain stood then:
/// nothing that came later counts, a fuller commitment or a late fee included, so the answer is the same
/// whenever it is asked. And whether the chain shows a tier commitment that this node could not check, for
/// lack of the reveals it counts or of anything else: then "no" may be only its own. An error is a reason to
/// wait: what the chain shows by the last buried block, or by `hold`, is not read here yet.
fn verdict_by(a: &Alerted, hist: &[Envelope], rpc: &Rpc, hold: u32, buried: u32) -> Result<(bool, bool), String> {
    let oracle = wire::xonly(&a.oracle_key).ok_or("pool key")?;
    let (cert, unread) = rpc.ledger(|l| {
        let unread = l.unsigned.iter().any(|u| u.claim.case == a.case_hex && u.claim.pool == oracle && u.real.is_none());
        (l.unsigned(&a.case_hex, &oracle).map(|u| u.height), unread || l.tip().is_none_or(|t| t < hold.min(buried)))
    });
    if unread {
        return Err("a certificate of the case is not checked here yet".into());
    }
    let Some(cert) = cert else { return Ok((false, false)) };
    let r = crate::arb::unsigned_roster(hist, a, rpc).ok_or("the certificate's seats")?;
    // (a commitment is where the blocks read here show it. A fee whose transaction cannot be read is no
    // unpaid fee: that is asked again)
    let tiers: HashMap<String, u32> = rpc.ledger(|l| l.tiers.iter().filter(|t| t.case == a.case_hex).map(|t| (t.txid.to_string(), t.height)).collect());
    let fee = |t: &str| fee_height(rpc, t, cert);
    let tier = |t: &str| match (tiers.get(t), t.parse::<bitcoin::Txid>()) {
        (Some(h), Ok(id)) => rpc.output(&OutPoint::new(id, 0)).map(|_| Some(*h)).ok_or_else(|| "a tier's commitment cannot be read".to_string()),
        _ => Ok(None),
    };
    let then = as_of(hist, &a.case_hex, hold, &tier, &fee)?;
    let rp = crate::arb::Replay::build(&then, a, &r, rpc).ok_or("the panel's record")?;
    Ok((rp.tiers.values().any(|t| t.committed && t.verdict().is_some()), unread_tiers(rpc, &a.case_hex, &rp, hold)))
}

/// The block of a panel's fee, if one has it. Anyone may name any transaction as a fee, and the panel of an
/// unsigned case is paid only after its certificate, in block `cert`: what no block from there on has is not
/// paid, on every kind of chain node. An error is a transaction that is there and cannot be read.
pub fn fee_height(rpc: &Rpc, txid: &str, cert: u32) -> Result<Option<u32>, String> {
    let Ok(id) = txid.parse::<bitcoin::Txid>() else { return Ok(None) };
    let unread = || "a panel's fee cannot be read".to_string();
    match rpc.tx_height(txid) {
        Some(h) => rpc.output(&OutPoint::new(id, 0)).map(|_| Some(h)).ok_or_else(unread),
        None if rpc.tx_confirmed_since(&id, Some(cert))? => Err(unread()),
        None => Ok(None),
    }
}

/// Where the chain has a transaction, if it has it: an error if it cannot be told.
type Found<'a> = &'a dyn Fn(&str) -> Result<Option<u32>, String>;

/// The log as block `hold` left it, for one case: no message a later block anchored, and no fee or tier
/// commitment whose transaction a later block confirmed, or none yet.
fn as_of(hist: &[Envelope], case: &str, hold: u32, tier: Found, fee: Found) -> Result<Vec<Envelope>, String> {
    let mut out = vec![];
    for e in hist {
        let in_time = e.msg.case_id() != Some(case)
            || match &e.msg {
                Msg::TierCommitted { txid, .. } => tier(txid)?.is_some_and(|h| h <= hold),
                Msg::FeePaid { txid, .. } => fee(txid)?.is_some_and(|h| h <= hold),
                m => !m.timed() || e.height <= hold,
            };
        if in_time {
            out.push(e.clone());
        }
    }
    Ok(out)
}

/// Whether the chain shows, by block `by`, a commitment of one of the case's panels that this node's replay
/// did not check. Holding the message that names it is not enough: a reveal it counts may be missing, and
/// another node may have it. Anyone can write one that no panel made, so it is waited for, but not for good.
fn unread_tiers(rpc: &Rpc, case: &str, rp: &crate::arb::Replay, by: u32) -> bool {
    let shown: Vec<(u32, String, u32)> = rpc.ledger(|l| l.tiers.iter().filter(|t| t.case == case).map(|t| (t.tier, t.txid.to_string(), t.height)).collect());
    let checked: HashSet<&String> = rp.tiers.values().flat_map(|t| &t.verified).collect();
    unchecked(&shown, &checked, by)
}

fn unchecked(shown: &[(u32, String, u32)], checked: &HashSet<&String>, by: u32) -> bool {
    shown.iter().any(|(tier, txid, h)| !crate::arb::is_review(*tier) && *h <= by && !checked.contains(txid))
}

/// The panel's standing ruling in a claimed case, and the last block in which it can still be appealed. An
/// error is a reason to wait: no certificate yet, a tier still open, or no panel that reached a verdict.
fn ruled_by_panel(a: &Alerted, hist: &[Envelope], rpc: &Rpc) -> Result<(case::Rostered, crate::arb::Replay, u32, wire::Ballot, u32), String> {
    let r = crate::arb::unsigned_roster(hist, a, rpc).ok_or("a seat claims; the pool's certificate is not on the chain yet")?;
    let rp = crate::arb::Replay::build(hist, a, &r, rpc).ok_or("the panel's record")?;
    let (k, t) = rp.tiers.last_key_value().ok_or("a seat claims; no panel is drawn yet")?;
    let closed = match (t.committed, t.commit_txid.as_ref().and_then(|x| rpc.tx_height(x)), t.lapsed_at) {
        (true, Some(h), _) => h,
        (_, _, Some(l)) => l,
        _ => return Err(format!("a panel is hearing it (tier {k})")),
    };
    let end = closed + a.template.dispute_blocks;
    let (tier, v) = rp.final_ruling().ok_or("no panel reached a verdict; it stays pending")?;
    Ok((r, rp, tier, v, end))
}

/// The panel fees the deposit gives back (§3.6), lowest tier first and as far as it reaches: the tier, the
/// seat that paid for it, and how much.
pub fn fees_from_deposit(rp: &crate::arb::Replay) -> Vec<(u32, usize, u64)> {
    let Some((_, v)) = rp.final_ruling() else { return vec![] };
    let seats = rp.parties.len() - 1;
    let Ok(earns) = earners(rp.pots, &rp.template, seats, &v) else { return vec![] };
    let tiers: Vec<Paid> = rp
        .tiers
        .iter()
        .map(|(k, t)| Paid {
            tier: *k,
            by: rp.parties[1..].iter().position(|p| p.0 == t.escalator).filter(|_| t.fee_paid),
            verdict: t.verdict().map(|x| sha256(&crate::arb::verdict_key(&x))),
        })
        .collect();
    let mut left = rp.pots[0];
    let fee = |k: u32| crate::arb::panel_size(k) as u64 * crate::arb::seat_fee(rp.base_fee, k);
    reimbursed(&tiers, &earns)
        .into_iter()
        .map(|(k, seat)| {
            let x = fee(k).min(left);
            left -= x;
            (k, seat, x)
        })
        .collect()
}

/// Which seats a ruling gives a part of the bounty or the reward, each by itself: two seats may be paid
/// at one address, and one of them may have earned nothing.
fn earners(pots: [u64; 3], template: &wire::Template, seats: usize, v: &wire::Ballot) -> Result<Vec<bool>, String> {
    let own = |i: usize| ScriptBuf::from_bytes([vec![0x51, 0x20], sha256(&(i as u64).to_le_bytes()).to_vec()].concat());
    let spks: Vec<ScriptBuf> = (0..seats).map(own).collect();
    let (_, outs) = panel_outs([0, pots[1], pots[2]], template, &spks, &own(seats), v, &[], &[])?;
    Ok(spks.iter().map(|s| outs.iter().any(|o| o.1 == *s && o.0 > 0)).collect())
}

/// A tier as its reimbursement sees it: the seat that paid for it, if a seat did and its panel was paid,
/// and what it ruled, if it reached a verdict.
struct Paid {
    tier: u32,
    by: Option<usize>,
    verdict: Option<[u8; 32]>,
}

/// Tier 1 comes back to a seat that the final ruling pays, whatever tier 1 itself had ruled. An appeal
/// comes back if it changed the ruling that stood, or gave the first one, and that change is what stands
/// at the end. An appeal that confirmed, was reversed or reached no verdict does not.
fn reimbursed(tiers: &[Paid], earns: &[bool]) -> Vec<(u32, usize)> {
    let last = tiers.iter().rev().find_map(|t| t.verdict);
    let mut standing = None;
    let mut back = vec![];
    for t in tiers {
        let changed = t.verdict.is_some() && t.verdict != standing;
        standing = t.verdict.or(standing);
        let upheld = |seat: usize| if t.tier == 1 { earns[seat] } else { changed && t.verdict == last };
        back.extend(t.by.filter(|s| upheld(*s)).map(|s| (t.tier, s)));
    }
    back
}

/// The archival nodes eligible at the deadline, in the order the block after it puts them, without the
/// parties and A's committee, each with its bond. The pool's members are still in it. None until all of it
/// can be read.
fn storage_order(hist: &[Envelope], rpc: &Rpc, a: &Alerted, seats: &[&str], deadline: u32) -> Option<Vec<(String, u64)>> {
    let oracle = wire::xonly(&a.oracle_key)?;
    let hash = rpc.block_hash(deadline + 1)?;
    let mut out: HashSet<String> = seats.iter().map(|p| p.to_string()).collect();
    out.insert(a.caller.clone());
    out.extend(a.stall.as_ref()?.committee.iter().cloned());
    let bonds: HashMap<String, u64> = crate::hosts::bonded(hist, rpc, &oracle, deadline, deadline).into_iter().collect();
    let from: Vec<String> = bonds.keys().cloned().collect();
    Some(crate::hosts::order(&from, &out, &a.case_hex, &hash).into_iter().map(|w| (w.clone(), bonds[&w])).collect())
}

/// The candidates of the slots: the first twenty in the order are the first of each, the next twenty the
/// second, the pool's members passed over. Only those the certificate speaks of: of one further down nobody
/// could tell whether the pool's members are among them.
fn candidates<T>(order: Vec<T>, passed: &[u8; 32]) -> Vec<T> {
    let skip = |i: usize| passed[i / 8] >> (i % 8) & 1 == 1;
    order.into_iter().take(COVERED).enumerate().filter(|(i, _)| !skip(*i)).map(|x| x.1).take(2 * SLOTS).collect()
}

/// The archival nodes that may not sit on a panel of an unsigned case: the candidates of its slots, each with
/// its bond. None while they cannot be read: then there is no panel to replay yet, rather than one that bars
/// nobody.
pub fn barred(hist: &[Envelope], a: &Alerted, r: &case::Rostered, rpc: &Rpc) -> Option<Vec<(String, u64)>> {
    let oracle = wire::xonly(&a.oracle_key)?;
    let (d, passed) = rpc.ledger(|l| l.unsigned(&a.case_hex, &oracle).map(|u| (u.claim.deadline, u.claim.passed)))?;
    let seats: Vec<&str> = r.seats.iter().map(|s| s.as_str()).collect();
    Some(candidates(storage_order(hist, rpc, a, &seats, d)?, &passed))
}

/// Everything the answer to who keeps the case rests on.
fn keeping_case<'a>(a: &'a Alerted, seats: &'a [String], deadline: u32, cands: Vec<(String, u64)>) -> Option<crate::keeping::Case<'a>> {
    Some(crate::keeping::Case {
        id: &a.case_hex,
        caller: &a.caller,
        seats: seats.iter().map(|s| s.as_str()).collect(),
        committee: &a.stall.as_ref()?.committee,
        deadline,
        sign_blocks: a.template.stall.as_ref()?.sign_blocks,
        cands,
    })
}

/// The nodes that proved to keep an unsigned case, of those `drawn` for it. None until the blocks for it are
/// over, and where this process never learned who the pool is.
pub fn keepers(hist: &[Envelope], a: &Alerted, r: &case::Rostered, rpc: &Rpc, drawn: &[(String, u64)]) -> Option<crate::keeping::Keepers> {
    let oracle = wire::xonly(&a.oracle_key)?;
    let d = rpc.ledger(|l| l.unsigned(&a.case_hex, &oracle).map(|u| u.claim.deadline))?;
    crate::keeping::keepers(hist, rpc, &crate::keeping::pool_of(&a.oracle_key)?, &keeping_case(a, &r.seats, d, drawn.to_vec())?)
}

/// What a door's signatures sign.
pub fn door_digest(a: &Alerted, tx: &Transaction, preferred: bool) -> [u8; 32] {
    let t = a.funding_tree();
    let leaf = if preferred { stall::PREFERRED_LEAF } else { stall::STALL_LEAF };
    txbuild::scriptspend_digest(tx, 0, &[txbuild::txout(a.funding_value, t.script_pubkey())], &t.scripts[leaf])
}

/// The signed spend: through the pool's preferred key alone, or its ordinary key with exactly three of
/// the committee's five.
pub fn witness(a: &Alerted, tx: &mut Transaction, pool_sig: &[u8; 64], committee: Option<&HashMap<XOnlyPublicKey, Vec<u8>>>) -> Option<()> {
    let t = a.funding_tree();
    let mut w = vec![pool_sig.to_vec()];
    let leaf = match committee {
        None => stall::PREFERRED_LEAF,
        Some(sigs) => {
            let keys = stall::committee_keys(&a.stall.as_ref()?.committee, &HashSet::new()).ok()?;
            let use_: HashSet<&XOnlyPublicKey> = keys.iter().filter(|k| sigs.contains_key(k)).take(stall::THRESHOLD).collect();
            if use_.len() < stall::THRESHOLD {
                return None;
            }
            // the first key's signature is on top of the stack
            w.extend(keys.iter().rev().map(|k| if use_.contains(k) { sigs[k].clone() } else { vec![] }));
            stall::STALL_LEAF
        }
    };
    w.push(t.scripts.get(leaf)?.to_bytes());
    w.push(t.control(leaf).serialize());
    tx.input[0].witness = Witness::from_slice(&w);
    Some(())
}

/// What this node commits to before it signs an unsigned case's payout: the whole record, not only what
/// it pays.
pub fn terminal_of(r: &Ruling) -> Terminal {
    Terminal::Stall {
        plan: r.record.digest(),
        unsigned_txid: r.tx.compute_txid().to_string(),
        insurer_children: Default::default(),
    }
}

/// Records, before any signature leaves, the one transaction this node will ever sign for A. Another
/// one, of either kind, is refused, after a restart too.
pub fn authorize(log: &TerminalLog, a: &Alerted, t: Terminal) -> Result<(), String> {
    authorize_for(log, &a.funding, t)
}

fn authorize_for(log: &TerminalLog, escrow: &OutPoint, t: Terminal) -> Result<(), String> {
    let incident = matches!(t, Terminal::Incident { .. });
    log.authorize_unless(escrow, 0, t, FOUND_UNSIGNED, |_| incident.then_some("this node has certified that the case ended unsigned"))
}

/// Where the terminal log keeps, apart from any transaction, that this node found a case unsigned.
const FOUND_UNSIGNED: u32 = u32::MAX;

/// Records, before this node's share of the certificate leaves, what it certifies. It never certifies
/// anything else of this escrow, nor after it signed an incident for it, nor signs one afterwards.
pub fn certify(log: &TerminalLog, c: &UnsignedClaim) -> Result<[u8; 32], String> {
    let d = c.digest().ok_or("the finding does not fit a certificate")?;
    let t = Terminal::Stall { plan: hex::encode(d), unsigned_txid: String::new(), insurer_children: Default::default() };
    log.authorize_unless(&c.funding, FOUND_UNSIGNED, t, 0, |t| matches!(t, Terminal::Incident { .. }).then_some("this node has signed the incident of this escrow"))?;
    Ok(d)
}

#[cfg(test)]
mod tests {
    include!("replay_checks.rs");
    use super::*;
    use bitcoin::hashes::Hash;

    fn env(who: &str, h: u32, msg: Msg) -> Envelope {
        Envelope { v: 1, height: h, sender: who.into(), msg, seen: Default::default() }
    }
    fn list(who: &str, h: u32, l: &[(&str, &str)]) -> Envelope {
        env(who, h, Msg::IntakeList { case_id: "c".into(), accepts: l.iter().map(|x| (x.0.into(), x.1.into())).collect(), raw: vec![] })
    }
    fn pool() -> Vec<String> {
        ["p1", "p2", "p3", "p4", "p5"].iter().map(|x| x.to_string()).collect()
    }
    fn came(i: &Intake) -> Vec<(&str, &str)> {
        i.came.iter().map(|x| (x.0.as_str(), x.1.as_str())).collect()
    }

    #[test]
    fn the_intake_closes_by_the_chain_in_any_order() {
        let mut v = vec![
            list("p1", 100, &[("a", "1"), ("b", "2")]),
            list("p2", 101, &[("a", "1"), ("b", "2")]),
            // the third of five fixes H0 = 103; 24 blocks after the first list is later than H0 + 12
            list("p3", 103, &[("a", "1")]),
            list("p4", 124, &[("b", "2")]),
            // one block after the intake closed
            list("p5", 125, &[("d", "4")]),
            list("stranger", 90, &[("x", "9")]),
            env("a", 125, Msg::IntakeRelease { case_id: "c".into() }),
        ];
        let i = intake(&v, "c", &pool()).unwrap();
        assert_eq!((i.first, i.h0, i.close, came(&i)), (100, 103, 124, vec![("a", "1"), ("b", "2")]));
        assert!(i.released.is_empty(), "a release after the close changes nothing");
        v.reverse();
        assert_eq!(intake(&v, "c", &pool()).unwrap(), i);
        v.push(env("a", 124, Msg::IntakeRelease { case_id: "c".into() }));
        assert!(intake(&v, "c", &pool()).unwrap().released.contains("a"));
        assert!(intake(&v[..2], "c", &pool()).is_none(), "no majority, no intake");
    }

    #[test]
    fn a_minority_cannot_close_the_intake_on_the_rest() {
        // two members name nobody at once; the honest three, up to 20 blocks later, all count
        let v = vec![
            list("p1", 100, &[]),
            list("p2", 100, &[]),
            list("p3", 100, &[("a", "1")]),
            list("p4", 110, &[("a", "1")]),
            list("p5", 120, &[("a", "1")]),
        ];
        let i = intake(&v, "c", &pool()).unwrap();
        assert_eq!((i.h0, came(&i)), (100, vec![("a", "1")]));
        // a majority that comes a day late: no exit
        let late = vec![list("p1", 100, &[]), list("p2", 101, &[]), list("p3", 245, &[])];
        assert!(intake(&late, "c", &pool()).is_none());
        let late = vec![list("p1", 100, &[]), list("p2", 101, &[]), list("p3", 244, &[])];
        assert_eq!(intake(&late, "c", &pool()).unwrap().h0, 244);
    }

    #[test]
    fn a_members_first_list_is_its_list() {
        let v = vec![list("p1", 100, &[("a", "1")]), list("p2", 100, &[("a", "1")]), list("p3", 100, &[("a", "1")])];
        let i = intake(&v, "c", &pool()).unwrap();
        // saying something else afterwards neither takes the vote back nor moves anything
        let mut w = v.clone();
        w.push(list("p3", 101, &[("a", "7")]));
        assert_eq!(intake(&w, "c", &pool()).unwrap(), i);
        // two at once, or one responder under two accepts, is nothing said: no vote and no H0
        let mut w = v.clone();
        w.push(list("p3", 100, &[("a", "7")]));
        assert!(intake(&w, "c", &pool()).is_none());
        w.push(list("p4", 100, &[("a", "1"), ("a", "7")]));
        assert!(intake(&w, "c", &pool()).is_none());
        // two versions of one accept: neither inherits the other's votes
        let split = vec![list("p1", 1, &[("a", "1")]), list("p2", 1, &[("a", "1")]), list("p3", 1, &[("a", "7")]), list("p4", 1, &[("a", "7")])];
        assert!(intake(&split, "c", &pool()).unwrap().came.is_empty());
    }

    fn spk(b: u8) -> ScriptBuf {
        ScriptBuf::from_bytes([vec![0x51, 0x20], vec![b; 32]].concat())
    }

    fn template() -> wire::Template {
        wire::Template {
            pots: [1, 1, 1],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 5,
            joining_window: 10,
            dispute_blocks: 2,
            arb_fee: 20_000,
            refund_delay: 100,
            refund_xpub: String::new(),
            commit_blocks: 3,
            reveal_blocks: 2,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        }
    }

    fn verdict(classes: &[wire::Class], achieved: bool) -> wire::Ballot {
        wire::Ballot {
            acts: classes.iter().enumerate().map(|(i, c)| wire::Act { seat: i as u8, class: c.clone(), footage: None }).collect(),
            outcome_achieved: achieved,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        }
    }

    /// (seat 1, seat 2, seat 3, wallet, slot 1's node, slot 2's node) for pots of 100,000 / 600,000 / 300,000 sats
    fn pays(v: &wire::Ballot, fees: &[(u64, u8)], hosts: &[u8]) -> [u64; 6] {
        let seats = [spk(1), spk(2), spk(3)];
        let fees: Vec<_> = fees.iter().map(|f| (f.0, spk(f.1))).collect();
        let hosts: Vec<Slot> = hosts.iter().map(|h| (*h != 0).then(|| (spk(*h), 500_000))).collect();
        // a template that promises half the reward to an honest attempt: not in an unsigned case
        let t = template();
        let (n, o) = panel_outs([100_000, 600_000, 300_000], &t, &seats, &spk(9), v, &fees, &hosts).unwrap();
        assert!(n <= hosts.len());
        assert_eq!(o.iter().map(|x| x.0).sum::<u64>(), 1_000_000);
        [1, 2, 3, 9, 21, 22].map(|b| o.iter().filter(|x| x.1 == spk(b)).map(|x| x.0).sum())
    }

    #[test]
    fn a_panel_pays_an_unsigned_case_by_the_ordinary_rules() {
        use wire::Class::*;
        let v = verdict(&[Intervention, Documentation, Present], true);
        // 70/30 of bounty and reward; two of twenty budgets of 5,000 are earned, the rest goes home
        assert_eq!(pays(&v, &[], &[21, 22]), [630_000, 270_000, 0, 90_000, 5_000, 5_000]);
        // not achieved: the reward goes home, with no good-faith share
        assert_eq!(pays(&verdict(&[Intervention, Documentation, Present], false), &[], &[21, 22]), [210_000, 90_000, 0, 690_000, 5_000, 5_000]);
        // nobody arrived: both go home
        assert_eq!(pays(&verdict(&[None, None, None], false), &[], &[21, 22]), [0, 0, 0, 990_000, 5_000, 5_000]);
        // the fee of an upheld claim comes out of the deposit first (the example of §3.6)
        assert_eq!(pays(&v, &[(20_000, 1)], &[21]), [650_000, 270_000, 0, 76_000, 4_000, 0]);
        assert_eq!(pays(&v, &[(20_000, 1)], &[]), [650_000, 270_000, 0, 80_000, 0, 0]);
        // fees beyond the deposit stay with whoever paid them, in order
        assert_eq!(pays(&v, &[(70_000, 1), (70_000, 2)], &[21]), [700_000, 300_000, 0, 0, 0, 0]);
    }

    #[test]
    fn an_empty_slot_never_enlarges_another() {
        let pay = |deposit: u64, slots: &[Slot]| {
            let (mut o, nodes) = deposit_outs(deposit, &[], slots, &spk(9));
            let n = nodes.len();
            o.extend(nodes);
            assert_eq!(o.iter().map(|x| x.0).sum::<u64>(), deposit);
            let to = |b: u8| o.iter().filter(|x| x.1 == spk(b)).map(|x| x.0).sum::<u64>();
            (n, to(9), to(31), to(50))
        };
        let node = |i: usize| Some((spk(31 + i as u8), 500_000));
        let filled = |k: usize| (0..SLOTS).map(|i| (i < k).then(|| node(i)).flatten()).collect::<Vec<Slot>>();
        for (k, home) in [(0, 80_000), (1, 76_000), (9, 44_000), (10, 40_000), (20, 0)] {
            assert_eq!(pay(80_000, &filled(k)), (k, home, if k > 0 { 4_000 } else { 0 }, if k == 20 { 4_000 } else { 0 }));
        }
        // spare sats go to the lowest slots, whether or not they are filled
        assert_eq!(pay(80_001, &filled(20)), (20, 0, 4_001, 4_000));
        let last: Vec<Slot> = (0..SLOTS).map(|i| (i == 19).then(|| node(i)).flatten()).collect();
        assert_eq!(pay(80_001, &last), (1, 76_001, 0, 4_000));
        // budgets too small to relay: fewer slots, the lowest first
        assert_eq!(pay(3 * payouts::DUST + 1, &filled(20)), (3, 0, payouts::DUST + 1, 0));
        assert_eq!(pay(payouts::DUST - 1, &filled(20)), (0, payouts::DUST - 1, 0, 0));
        // no node is paid more than the bond that backs its slot
        assert_eq!(pay(80_000, &[Some((spk(31), 1_000))]), (1, 79_000, 1_000, 0));
    }

    /// Neon's note, from Astra's proofs: a refund too small to relay joined the largest output, which could be a
    /// storage node's and lift it above its bond.
    #[test]
    fn a_part_too_small_to_relay_never_lifts_a_node_above_its_bond() {
        const D: u64 = payouts::DUST;
        let nodes = |bonds: &[u64]| bonds.iter().enumerate().map(|(i, b)| Some((spk(31 + i as u8), *b))).collect::<Vec<Slot>>();
        let pay = |deposit: u64, rest: &[(u64, u8)], bonds: &[u64]| {
            let slots = nodes(bonds);
            let (d, paid) = deposit_outs(deposit, &[], &slots, &spk(9));
            let (n, outs) = join_outs(rest.iter().map(|(x, to)| (*x, spk(*to))).chain(d).collect(), paid);
            assert_eq!(outs.iter().map(|x| x.0).sum::<u64>(), deposit + rest.iter().map(|x| x.0).sum::<u64>());
            assert!(outs.iter().all(|x| x.0 >= D), "every output relays: {outs:?}");
            for (to, bond) in slots.iter().flatten() {
                assert!(outs.iter().filter(|x| x.1 == *to).map(|x| x.0).sum::<u64>() <= *bond);
            }
            (n, outs.iter().map(|x| x.0).collect::<Vec<_>>())
        };
        // twenty budgets of 5,000, one capped 100 short: the caller's 100 is made up to what relays
        let mut bonds = [5_000; SLOTS];
        bonds[0] = 4_900;
        let (n, outs) = pay(100_000, &[], &bonds);
        assert_eq!((n, outs[0], outs[1], outs[20]), (20, D, 4_900, 5_000 - (D - 100)));
        // with a responder to pay, it joins that output however small, and no node's changes
        let (n, outs) = pay(100_000, &[(2_000, 1)], &bonds);
        assert_eq!((n, outs[0], outs[1], outs[20]), (20, 2_100, 4_900, 5_000));
        // a last node left with too little to relay gives up its part
        let mut bonds = [600; SLOTS];
        bonds[0] = 590;
        let (n, outs) = pay(600 * 20, &[], &bonds);
        assert_eq!((n, outs[0], outs.len()), (19, 610, 20));
        // whatever the amounts are
        for deposit in (0..60_000).step_by(37).filter(|d| *d >= D) {
            for cap in [D, 600, 1_091, 1_500, 2_999] {
                pay(deposit, &[], &[cap; SLOTS]);
                pay(deposit, &[(D, 1), (3, 2)], &[cap; SLOTS]);
            }
        }
    }

    /// The same in the seizure (Neon): what was left to wait, too small to relay, went to the largest output.
    #[test]
    fn a_seizure_never_lifts_a_node_above_its_bond_either() {
        const D: u64 = payouts::DUST;
        let nodes = |n: usize, bond: u64| (0..n).map(|i| (spk(31 + i as u8), bond)).collect::<Vec<_>>();
        let split = |left: u64, owed: &[(u64, u8)], n: usize, bond: u64| {
            let outs = seizure_outs(left, owed.iter().map(|(x, to)| (*x, spk(*to))).collect(), nodes(n, bond), &spk(9));
            assert_eq!(outs.iter().map(|x| x.0).sum::<u64>(), left + owed.iter().map(|x| x.0).sum::<u64>());
            if left >= D {
                assert!(outs.iter().all(|x| x.0 >= D), "{left} {owed:?} {n} {bond}: {outs:?}");
                for (to, bond) in nodes(n, bond) {
                    assert!(outs.iter().filter(|x| x.1 == to).map(|x| x.0).sum::<u64>() <= bond, "{left} {owed:?}: {outs:?}");
                }
            }
            outs
        };
        // Neon's figures: two nodes at stake for 5,000 each, and 10,100 to share
        assert_eq!(split(10_100, &[], 2, 5_000), vec![(D, spk(9)), (5_000, spk(31)), (5_100 - D, spk(32))]);
        // an exact split leaves nothing waiting, and takes nothing from the nodes
        assert_eq!(split(10_000, &[], 2, 5_000), vec![(5_000, spk(31)), (5_000, spk(32))]);
        for left in (D..40_000).step_by(13) {
            for (n, bond) in [(0, 0), (1, 600), (2, 5_000), (25, 700), (40, 1_500)] {
                split(left, &[], n, bond);
                split(left, &[(3, 1)], n, bond);
                split(left, &[(9_000, 1), (2, 2)], n, bond);
            }
        }
    }

    #[test]
    fn fees_come_back_to_those_the_final_ruling_upholds() {
        let t = |tier: u32, by: usize, verdict: u8| Paid { tier, by: Some(by), verdict: (verdict != 0).then_some([verdict; 32]) };
        // seat 0 is denied by tier 1, appeals and wins: both fees come back
        assert_eq!(reimbursed(&[t(1, 0, 1), t(2, 0, 2)], &[true, false]), [(1, 0), (2, 0)]);
        // tier 1 changed from one split to another, both paying its claimant: tier 1 comes back all the same
        assert_eq!(reimbursed(&[t(1, 0, 1), t(2, 1, 2)], &[true, true]), [(1, 0), (2, 1)]);
        // confirmed on appeal: the appellant's fee is lost
        assert_eq!(reimbursed(&[t(1, 0, 1), t(2, 1, 1)], &[true, true]), [(1, 0)]);
        // a change that a later appeal undid does not come back; the one that undid it does
        assert_eq!(reimbursed(&[t(1, 0, 1), t(2, 1, 2), t(3, 0, 1)], &[true, true]), [(1, 0), (3, 0)]);
        // a later appeal without a verdict changes nothing for the others
        assert_eq!(reimbursed(&[t(1, 0, 1), t(2, 0, 2), t(3, 1, 0)], &[true, true]), [(1, 0), (2, 0)]);
        // no verdict in tier 1: the first ruling counts as a change
        assert_eq!(reimbursed(&[t(1, 0, 0), t(2, 0, 1)], &[true]), [(1, 0), (2, 0)]);
        // whoever earns nothing gets no tier 1 back; a tier nobody of the seats paid for goes to nobody
        assert_eq!(reimbursed(&[t(1, 0, 1)], &[false]), []);
        assert_eq!(reimbursed(&[t(1, 0, 1), Paid { tier: 2, by: None, verdict: Some([2; 32]) }], &[true]), [(1, 0)]);
    }

    #[test]
    fn a_seat_earns_by_itself_even_at_a_shared_address() {
        use wire::Class::*;
        let (t, pots) = (template(), [100_000, 600_000, 300_000]);
        assert_eq!(earners(pots, &t, 3, &verdict(&[Intervention, None, Documentation], true)).unwrap(), [true, false, true]);
        assert_eq!(earners(pots, &t, 3, &verdict(&[None, None, None], false)).unwrap(), [false; 3]);
    }

    #[test]
    fn the_draw_passes_over_the_pool_and_nobody_else() {
        let order: Vec<String> = (0..60).map(|i| format!("n{i}")).collect();
        let mut passed = [0u8; 32];
        for i in [0usize, 9, 41] {
            passed[i / 8] |= 1 << (i % 8);
        }
        let c = candidates(order.clone(), &passed);
        assert_eq!((c.len(), c[0].as_str(), c[8].as_str(), c[39].as_str()), (40, "n1", "n10", "n42"));
        assert!(!c.contains(&"n0".to_string()) && !c.contains(&"n41".to_string()));
        assert_eq!(candidates(order[..5].to_vec(), &[0; 32]), order[..5]);
    }

    #[test]
    fn a_certificate_says_one_thing_and_rules_out_the_incident() {
        use bitcoin::secp256k1::{Keypair, SecretKey};
        let s = Secp256k1::new();
        let k = |b: u8| Keypair::from_secret_key(&s, &SecretKey::from_slice(&[b; 32]).unwrap());
        fn x(b: u8) -> XOnlyPublicKey {
            Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap()).x_only_public_key().0
        }
        let c = |op: u8, r: u8| UnsignedClaim {
            case: "ab".repeat(32),
            funding: format!("{}:1", hex::encode([op; 32])).parse().unwrap(),
            pool: x(9),
            caller: x(20),
            wallet: x(21),
            scoped: x(22),
            preferred: x(23),
            fallback_height: 9_000,
            committee: [31, 32, 33, 34, 35].map(x),
            passed: [3; 32],
            deadline: 2_000,
            deadline_hash: "cd".repeat(32),
            claim_by: 3_008,
            record: [r; 32],
            seats: vec![(x(1), [1; 32]), (x(2), [2; 32]), (x(3), [3; 32])],
        };
        let sign = |c: &UnsignedClaim, b: u8| c.record(&s.sign_schnorr_no_aux_rand(&Message::from_digest(c.digest().unwrap()), &k(b)).serialize()).unwrap();
        let rec = sign(&c(1, 1), 9);
        assert_eq!(UnsignedClaim::read(&rec), Some(c(1, 1)));
        // the escrow's script follows from it, and another key, committee or fallback gives another
        let script = c(1, 1).escrow_script().unwrap();
        for f in [
            (|c: &mut UnsignedClaim| c.wallet = x(20)) as fn(&mut UnsignedClaim),
            |c| c.pool = x(8),
            |c| c.preferred = x(24),
            |c| c.committee[4] = x(36),
            |c| c.fallback_height += 1,
        ] {
            let mut o = c(1, 1);
            f(&mut o);
            assert!(o.escrow_script().is_some_and(|s| s != script));
        }
        // no byte of it can change, nor its length, and nobody else can sign it
        assert!((0..rec.len()).all(|i| { let mut r = rec.clone(); r[i] ^= 1; UnsignedClaim::read(&r).is_none() }));
        assert!((0..rec.len()).all(|n| UnsignedClaim::read(&rec[..n]).is_none()));
        assert!(UnsignedClaim::read(&sign(&c(1, 1), 8)).is_none());
        // nor does the pool's signature make a finding of one that contradicts itself
        for f in [
            (|c: &mut UnsignedClaim| c.claim_by = c.deadline) as fn(&mut UnsignedClaim),
            |c| c.claim_by = 1,
            |c| c.seats[2].0 = c.seats[0].0,
        ] {
            let mut o = c(1, 1);
            f(&mut o);
            assert!(UnsignedClaim::read(&sign(&o, 9)).is_none());
        }

        let path = std::env::temp_dir().join(format!("bitaid-certify-{}.json", std::process::id()));
        let _ = std::fs::remove_file(&path);
        let l = TerminalLog::open(&path).unwrap();
        certify(&l, &c(1, 1)).unwrap();
        certify(&l, &c(1, 1)).unwrap();
        assert!(certify(&l, &c(1, 2)).is_err(), "another finding on the same escrow");
        l.authorize(&c(2, 1).funding, 0, Terminal::Incident { txid: "i".into() }).unwrap();
        assert!(certify(&TerminalLog::open(&path).unwrap(), &c(2, 1)).is_err(), "it signed the incident before");
        // two processes of one node, one asked for the incident and one for the certificate at the same moment:
        // exactly one of them signs
        for n in 10..60 {
            let (found, gate) = (c(n, 1), std::sync::Barrier::new(2));
            let open = || TerminalLog::open(&path).unwrap();
            let (a, b) = std::thread::scope(|s| {
                let a = s.spawn(|| { let l = open(); gate.wait(); authorize_for(&l, &found.funding, Terminal::Incident { txid: "i".into() }).is_ok() });
                let b = s.spawn(|| { let l = open(); gate.wait(); certify(&l, &found).is_ok() });
                (a.join().unwrap(), b.join().unwrap())
            });
            assert!(a != b, "escrow {n}: incident {a}, certificate {b}");
        }
    }

    fn kp(n: u8) -> (musig2::secp::Scalar, XOnlyPublicKey) {
        let k = musig2::secp::Scalar::from_slice(&[n; 32]).unwrap();
        let p = k * musig2::secp::G;
        (k, XOnlyPublicKey::from_slice(&p.serialize_xonly()).unwrap())
    }
    fn hx(n: u8) -> String {
        hex::encode(kp(n).1.serialize())
    }
    const BOND: u64 = 2_000_000;

    /// An alert with the exit for pots of 100,000 / 600,000 / 300,000 sats.
    fn alert() -> Alerted {
        let mut t = template();
        t.pots = [100_000, 600_000, 300_000];
        let master = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &[7; 32]).unwrap();
        t.refund_xpub = bitcoin::bip32::Xpub::from_priv(&Secp256k1::new(), &master).to_string();
        Alerted {
            case_hex: "ab".repeat(32),
            case_id: [0xab; 32],
            caller: hx(1),
            cell: String::new(),
            place: String::new(),
            template: t,
            funding: OutPoint::new(bitcoin::Txid::from_byte_array([1; 32]), 0),
            funding_value: 1_000_000,
            wallet_key: hx(2),
            scoped_key: hx(3),
            oracle_key: hx(4),
            attest_key: hx(5),
            preferred_key: hx(6),
            fallback_height: 50_000,
            stall: Some(StallReg { identity: String::new(), output_index: 0, committee: (11..16).map(hx).collect() }),
        }
    }
    /// Responder `n`'s bond, and its accept with the forfeitures signed.
    fn staked(a: &Alerted, n: u8) -> (crate::arb::Bond, case::AcceptInfo) {
        let mut i = case::AcceptInfo {
            musig_key: crate::node::point_hex(&(kp(n).0 * musig2::secp::G)),
            payout_spk: spk(n).to_hex_string(),
            bond: OutPoint::new(bitcoin::Txid::from_byte_array([n; 32]), 0).to_string(),
            bond_scoped: hx(n),
            bond_cold: hx(n + 100),
            bond_fallback: 60_000,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: vec![],
            claimed_eta_secs: 60,
            accept_hash: String::new(),
            forfeits: vec![],
            twofa_sig: None,
            twofa_digest: None,
        };
        let b = crate::arb::accept_bond(&i, BOND).unwrap();
        i.forfeits = crate::arb::accept_forfeit_digests(a, &b).unwrap().iter().map(|d| hex::encode(bitaid_core::oracle::sign_bip340(&kp(n).0, d))).collect();
        (b, i)
    }

    #[test]
    fn an_accept_gives_a_seat_only_with_its_whole_bond_at_stake() {
        let a = alert();
        let (b, i) = staked(&a, 21);
        let real = b.tree(&kp(4).1).script_pubkey();
        let seen = |_: &OutPoint| Some((BOND, real.clone()));
        let ok = |a: &Alerted, i: &case::AcceptInfo| crate::arb::accept_stake(a, i, seen).is_some();
        assert!(ok(&a, &i));
        assert_eq!(i.forfeits.len(), 4, "fee, lapse, whole bond, never came");
        // one missing, two swapped, or another key's
        for f in [i.forfeits[..3].to_vec(), vec![], [1, 0, 2, 3].map(|k| i.forfeits[k].clone()).to_vec(), staked(&a, 22).1.forfeits] {
            assert!(!ok(&a, &case::AcceptInfo { forfeits: f, ..i.clone() }));
        }
        // signed for another alert: another committee, or another case of the same caller
        let mut other = alert();
        other.stall.as_mut().unwrap().committee[4] = hx(17);
        assert!(!ok(&other, &i));
        let mut other = alert();
        other.case_id = [0xac; 32];
        assert!(!ok(&other, &i));
        // a bond of another value, or that is not the output the accept describes
        assert!(crate::arb::accept_stake(&a, &i, |_| Some((BOND - 1, real.clone()))).is_none());
        assert!(crate::arb::accept_stake(&a, &i, |_| Some((BOND, spk(9)))).is_none());
        assert!(crate::arb::accept_stake(&a, &i, |_| None).is_none());
    }

    #[test]
    fn a_bond_too_small_or_too_near_its_end_gives_no_seat() {
        let a = alert();
        let need = case::exposure_bond(&a, crate::sats(crate::roles::BOND_FLOOR));
        assert_eq!(need, crate::sats(crate::roles::BOND_FLOOR).max(2 * 900_000), "twice what it could cost the others");
        let i = staked(&a, 21).1;
        let last = i.bond_fallback - crate::roles::fallback_blocks() / 2;
        assert!(backed(&a, &i, need, last));
        assert!(!backed(&a, &i, need - 1, last) && !backed(&a, &i, need, last + 1));
    }

    #[test]
    fn a_roster_names_the_accept_each_seat_was_given_for() {
        let a = alert();
        let seats: Vec<Seat> = [21u8, 22]
            .iter()
            .map(|n| Seat { who: hx(*n), accept: format!("{n:064x}"), spk: spk(*n).to_hex_string(), musig: crate::node::point_hex(&(kp(*n).0 * musig2::secp::G)) })
            .collect();
        let mut r = roster(&a, &[21, 22], true);
        assert!(!seats_match(&r, &seats), "it names none");
        r.accepts = seats.iter().map(|s| s.accept.clone()).collect();
        assert!(seats_match(&r, &seats));
        // another accept of the same responder, with the same key and destination
        r.accepts[1] = "ff".repeat(32);
        assert!(!seats_match(&r, &seats));
    }

    #[test]
    fn a_verdict_counts_as_the_chain_stood_at_the_hold() {
        let tier = |txid: &str| env("arb", 1, Msg::TierCommitted { case_id: "c".into(), tier: 1, txid: txid.into(), revealed: vec![], committed: vec![] });
        let fee = |txid: &str| env("s", 1, Msg::FeePaid { case_id: "c".into(), tier: 1, txid: txid.into() });
        let at = |t: &str| {
            Ok(match t {
                "early" => Some(900),
                "last" => Some(1_000),
                "late" => Some(1_001),
                _ => None,
            })
        };
        let release = |case: &str, h: u32| env("s", h, Msg::IntakeRelease { case_id: case.into() });
        let hist = vec![tier("early"), tier("last"), tier("late"), tier("unconfirmed"), fee("last"), fee("late"), release("c", 1_000), release("c", 1_001), release("other", 5_000)];
        assert!(as_of(&hist, "c", 1_000, &at, &|_| Err("the chain cannot be asked".into())).is_err());
        let then = as_of(&hist, "c", 1_000, &at, &at).unwrap();
        let ids: Vec<String> = then
            .iter()
            .map(|e| match &e.msg {
                Msg::TierCommitted { txid, .. } => format!("tier {txid}"),
                Msg::FeePaid { txid, .. } => format!("fee {txid}"),
                m => format!("{} {}", m.case_id().unwrap(), e.height),
            })
            .collect();
        assert_eq!(ids, ["tier early", "tier last", "fee last", "c 1000", "other 5000"]);
    }

    #[test]
    fn no_node_is_paid_more_than_it_has_at_stake() {
        let b = 500_000u64;
        let sum = |x: &(Vec<u64>, u64)| x.0.iter().sum::<u64>() + x.1;
        // twenty nodes or more, and money for all: equal shares, and none for the next in the order
        let x = keepers_shares(2_000_010, &[b; 30]);
        assert_eq!((x.0.len(), x.0[0], x.0[9], x.0[10], x.1), (20, 100_001, 100_001, 100_000, 0));
        // more than their bonds: the next nodes keep more copies, up to their own bonds
        let x = keepers_shares(12_000_000, &[b; 40]);
        assert_eq!((x.0.len(), x.0.iter().all(|s| *s == b), x.1), (24, true, 0));
        // a node that staked more can answer for more, and splitting a stake gains nothing
        let x = keepers_shares(1_940_000, &[4 * b, b]);
        assert_eq!(x, (vec![970_000, b], 470_000));
        assert_eq!(keepers_shares(1_940_000, &[b; 2]), (vec![b, b], 940_000));
        assert_eq!(keepers_shares(1_940_000, &[b; 4]).0.iter().sum::<u64>(), 1_940_000);
        // too little for twenty shares that relay
        assert_eq!(keepers_shares(3 * payouts::DUST + 10, &[b; 30]).0.len(), 3);
        assert_eq!(keepers_shares(5, &[b; 30]), (vec![5], 0));
        assert_eq!(keepers_shares(900, &[]), (vec![], 900));
        // what the deposit paid counts against the same bond: a case never pays a node more than its stake
        let bonds = [b, b, 300_000];
        for (deposit, left) in [(9_000_000, 2_000_000), (100_000, 1_600_000), (10_000_000, 5_000_000), (0, 90_000)] {
            let first = slot_budgets(deposit, &bonds);
            let free: Vec<u64> = bonds.iter().zip(&first).map(|(b, x)| b - x).collect();
            let (then, rest) = keepers_shares(left, &free);
            assert!(first.iter().zip(&then).zip(&bonds).all(|((x, y), b)| x + y <= *b), "{first:?} {then:?}");
            assert_eq!(then.iter().sum::<u64>() + rest, left);
        }
        assert_eq!(keepers_shares(1_000_000, &[0, b, 100]), (vec![0, 333_333, 0], 666_667));
        for left in [1, 545, 10_919, 999_999, 30_000_000] {
            for n in [1, 7, 20, 21, 40] {
                let x = keepers_shares(left, &vec![b; n]);
                assert_eq!(sum(&x), left);
                assert!(x.0.iter().all(|s| *s <= b));
            }
        }
    }

    #[test]
    fn a_commitment_that_cannot_be_checked_here_is_no_answer() {
        let shown = [(1, "a".to_string(), 90), (1, "b".to_string(), 100), (2, "c".to_string(), 101), (crate::arb::REVIEW_BASE, "r".to_string(), 50)];
        let (a, b, c) = ("a".to_string(), "b".to_string(), "c".to_string());
        assert!(!unchecked(&shown, &HashSet::from([&a, &b]), 100), "a later one, and one of a review, say nothing here");
        assert!(unchecked(&shown, &HashSet::from([&a]), 100), "another commitment of the same tier may count more reveals");
        assert!(unchecked(&shown, &HashSet::from([&a, &b]), 101) && !unchecked(&shown, &HashSet::from([&a, &b, &c]), 101));
    }

    #[test]
    fn a_bond_already_spent_keeps_no_other_from_being_taken() {
        use wire::{Class::*, Severity};
        let a = alert();
        let mut v = verdict(&[Intervention, Documentation, Documentation], true);
        v.faults = [0, 1].map(|seat| wire::Fault { seat, severity: Severity::Misconduct, harmed: Option::None }).into();
        let rp = replayed(&a, false, &[(23, v)]);
        let all = rp.penalties();
        assert_eq!(all.len(), 2);
        let (first, taken) = (all[0].bond.op, all[1].tx.compute_txid());
        let left = |by: Option<bitcoin::Txid>| crate::arb::keep_live(rp.penalties(), |op, t| Ok((*op == first || by.is_some()) && Some(*t) != by)).unwrap();
        // the first bond is gone: the second is taken and distributed by itself
        assert_eq!(left(Option::None).iter().map(|p| p.bond.op).collect::<Vec<_>>(), [all[1].bond.op]);
        assert_eq!(rp.distribution(&left(Option::None)).unwrap().0.input.len(), 1);
        // spent by its own forfeiture is not gone
        assert_eq!(left(Some(taken)).iter().map(|p| p.bond.op).collect::<Vec<_>>(), [all[1].bond.op]);
        // a chain that cannot be asked is no answer
        assert!(crate::arb::keep_live(all, |_, _| Err("down".into())).is_err());
    }

    fn roster(a: &Alerted, n: &[u8], signed: bool) -> case::Rostered {
        let point = |n: u8| kp(n).0 * musig2::secp::G;
        case::Rostered {
            set_version: 0,
            seats: n.iter().map(|x| hx(*x)).collect(),
            musig_keys: n.iter().map(|x| point(*x)).collect(),
            payout_spks: n.iter().map(|x| spk(*x)).collect(),
            oracle_nonces: [point(1); 3],
            refund_height: 0,
            incident_txid: bitcoin::Txid::from_byte_array([u8::from(signed); 32]),
            sealed_keys: vec![],
            archivists: if signed { vec![hx(31), hx(32)] } else { a.stall.as_ref().unwrap().committee.clone() },
            caller_musig: Some(point(1)),
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: vec![],
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
            accepts: vec![],
        }
    }
    /// The case replayed with tiers of `(who paid, what it ruled)`, each unanimous.
    fn replayed(a: &Alerted, signed: bool, tiers: &[(u8, wire::Ballot)]) -> crate::arb::Replay {
        let seats = [21, 22, 23];
        let mut rp = crate::arb::Replay::blank(a, &roster(a, &seats, signed), Default::default()).unwrap();
        rp.keepers = Some(Default::default());
        for n in seats {
            let (b, i) = staked(a, n);
            rp.loser_pays.insert(hx(n), (b, i.forfeits));
            rp.seat_accepts.insert(hx(n), (100, 60));
        }
        for (k, (by, v)) in tiers.iter().enumerate() {
            let tier = k as u32 + 1;
            let whos: Vec<String> = (0..crate::arb::panel_size(tier)).map(|x| format!("arb{tier}-{x}")).collect();
            let reveals = whos.iter().map(|w| (w.clone(), v.clone())).collect();
            rp.tiers.insert(tier, crate::arb::Tier { escalator: hx(*by), seats: whos.clone(), fee_paid: true, committers: whos, reveals, committed: true, ..Default::default() });
        }
        rp
    }

    #[test]
    fn a_fault_costs_the_same_bond_whether_or_not_the_caller_signed() {
        use wire::{Class::*, Severity};
        let a = alert();
        let found = |classes: &[wire::Class], f: Option<Severity>| {
            let mut v = verdict(classes, true);
            v.faults = f.map(|severity| wire::Fault { seat: 1, severity, harmed: Some(2) }).into_iter().collect();
            v
        };
        let taken = |signed: bool, v: wire::Ballot| -> Vec<(String, u64, bitcoin::Txid)> {
            let mut rp = replayed(&a, signed, &[(21, v.clone())]);
            if signed {
                // (the attending vote was held, and went as the panel ruled)
                rp.ballots = [21, 22, 23].iter().map(|n| (hx(*n), v.clone())).collect();
            }
            for p in rp.penalties() {
                assert!(p.bond.verify_forfeit_sig(&p.digest, &p.pre), "signed with the accept");
            }
            rp.penalties().into_iter().map(|p| (p.arbitrator, p.amount, p.tx.compute_txid())).collect()
        };
        let all = [Intervention, Documentation, Documentation];
        for (v, sats) in [
            (found(&all, Some(Severity::Lapse)), BOND / 4),
            (found(&all, Some(Severity::Misconduct)), BOND),
            (found(&all, Some(Severity::GrossNegligence)), BOND),
            (found(&all, Some(Severity::Bannable)), BOND),
            // never came: the caller gets one tier-1 panel fee of it, and the rest is seized
            (found(&[Intervention, None, Documentation], Option::None), BOND - 60_000),
        ] {
            let unsigned = taken(false, v.clone());
            assert_eq!(unsigned.iter().map(|x| (x.0.clone(), x.1)).collect::<Vec<_>>(), vec![(hx(22), sats)]);
            assert_eq!(unsigned, taken(true, v), "the same transactions");
        }
        // nobody at fault: nobody pays, though no seat could vote in a case nobody signed
        assert!(taken(false, found(&all, Option::None)).is_empty());
        // there, and nothing of it could be read: no pay and no penalty
        assert!(taken(false, found(&[Intervention, Present, Documentation], Option::None)).is_empty());
        // a claimant at fault does not escape by being the one that claimed
        let mut v = verdict(&[None, Documentation, Documentation], true);
        assert_eq!(taken(false, v.clone()).iter().map(|x| x.0.clone()).collect::<Vec<_>>(), vec![hx(21)]);
        v.misuse = true;
        assert!(taken(false, v).is_empty(), "a caller that lied is owed no show");
    }

    #[test]
    fn seized_money_repays_the_harmed_and_no_fee_twice() {
        use wire::Class::*;
        let a = alert();
        let paid = |rp: &crate::arb::Replay| -> Vec<(u64, u8)> {
            let (tx, prev) = rp.distribution(&rp.penalties()).expect("something was seized");
            let sum: u64 = prev.iter().map(|o| o.value.to_sat()).sum();
            assert_eq!(sum, tx.output.iter().map(|o| o.value.to_sat()).sum::<u64>(), "every sat is paid out");
            // each input is an output one of the forfeitures really has
            for (i, o) in tx.input.iter().zip(&prev) {
                let made = rp.penalties().into_iter().find(|p| p.tx.compute_txid() == i.previous_output.txid).unwrap().tx;
                assert_eq!(made.output[i.previous_output.vout as usize], *o);
            }
            let who = |s: &ScriptBuf| (21..24u8).find(|n| spk(*n) == *s).unwrap_or(0);
            tx.output.iter().filter(|o| o.value.to_sat() > 0).map(|o| (o.value.to_sat(), who(&o.script_pubkey))).collect()
        };
        // seat 1 harmed seat 2, which is repaid its share of the pots first
        let mut v = verdict(&[Intervention, Documentation, Documentation], true);
        v.faults = vec![wire::Fault { seat: 1, severity: wire::Severity::Misconduct, harmed: Some(2) }];
        let rp = replayed(&a, false, &[(21, v)]);
        let outs = paid(&rp);
        let share = rp.pot_share(&rp.final_ruling().unwrap().1, 2);
        assert!(share > 0 && outs.contains(&(share, 23)), "{outs:?}");
        // the deposit repaid the claimant's panel: the culprit's bond does not repay it again
        assert_eq!(fees_from_deposit(&rp), vec![(1, 0, 60_000)]);
        assert!(!outs.iter().any(|o| o.1 == 21), "{outs:?}");
        // one that never came: the caller's share is the first output, and what is distributed is the second
        for signed in [false, true] {
            let v = verdict(&[Intervention, None, Documentation], true);
            let mut rp = replayed(&a, signed, &[(21, v.clone())]);
            rp.ballots = if signed { [21, 22, 23].iter().map(|n| (hx(*n), v.clone())).collect() } else { Default::default() };
            // two nodes keep the case and take equal shares, neither more than its own bond, of which the
            // deposit paid 2,000 already, and there is none for those that sign, who hold the footage. What
            // no bond answers for waits in the output
            let keep = |v: Vec<(String, u64)>| Some(crate::keeping::Keepers { slots: v.into_iter().map(Some).collect(), more: vec![] });
            rp.keepers = Option::None;
            assert_eq!(rp.distribution(&rp.penalties()).is_none(), !signed, "nothing before the proofs are in");
            rp.keepers = keep(vec![(hx(41), 2 * BOND), (hx(42), 500_000)]);
            assert_eq!(paid(&rp).iter().map(|o| o.0).sum::<u64>(), BOND - 60_000);
            let to = |k: &str| ScriptBuf::new_p2tr(&Secp256k1::verification_only(), wire::xonly(k).unwrap(), Option::None);
            let tx = rp.distribution(&rp.penalties()).unwrap().0;
            let got = |s: ScriptBuf| tx.output.iter().filter(|o| o.script_pubkey == s).map(|o| o.value.to_sat()).sum::<u64>();
            let (node, kept) = ((BOND - 60_000) / 2, rp.seizure_spk().unwrap());
            let committee: u64 = a.stall.as_ref().unwrap().committee.iter().map(|k| got(to(k))).sum();
            assert_eq!(committee, 0);
            assert_eq!((got(to(&hx(41))), got(to(&hx(42))), got(kept)), if signed { (0, 0, 0) } else { (node, 498_000, node - 498_000) });
            if !signed {
                // what is left is less than twenty shares that relay: the first nodes drawn get one each
                rp.keepers = keep((41..61).map(|n| (hx(n), 500_000)).collect());
                // a slot nobody proved makes no other slot's share larger: it goes on to the next that proved,
                // and what is left after them waits
                let full = rp.clone();
                let k = rp.keepers.clone().unwrap();
                let mut few = k.clone();
                few.slots.iter_mut().skip(1).for_each(|s| *s = Option::None);
                rp.keepers = Some(few.clone());
                let to = |rp: &crate::arb::Replay, n: u8| {
                    let k = ScriptBuf::new_p2tr(&Secp256k1::verification_only(), kp(n).1, Option::None);
                    rp.distribution(&rp.penalties()).unwrap().0.output.iter().find(|o| o.script_pubkey == k).map(|o| o.value.to_sat())
                };
                assert!(to(&full, 41).is_some());
                assert_eq!(to(&rp, 41), to(&full, 41), "the only node that proved");
                assert_eq!((to(&rp, 42), paid(&rp).len()), (Option::None, 2), "the rest waits where it is");
                few.more = vec![(hx(42), 500_000)];
                rp.keepers = Some(few);
                assert_eq!((to(&rp, 41), to(&rp, 42)), (to(&full, 41), to(&full, 42)), "a further copy is paid like a slot");
                rp.keepers = Some(k);
                let mut p = rp.penalties();
                p.truncate(1);
                p[0].amount = 60_000 + 3 * payouts::DUST + 10;
                let tx = rp.distribution(&p).unwrap().0;
                let out: Vec<u64> = tx.output.iter().map(|o| o.value.to_sat()).filter(|x| *x > 0).collect();
                assert_eq!(out.iter().sum::<u64>(), p[0].amount, "nothing goes to the miners: {out:?}");
                assert!(out.iter().all(|x| *x >= payouts::DUST));
            }
        }
        // in a signed case, where no deposit repays it, the bond does
        let mut signed = replayed(&a, true, &[(21, rp.final_ruling().unwrap().1)]);
        signed.ballots = [21, 22, 23].iter().map(|n| (hx(*n), rp.final_ruling().unwrap().1)).collect();
        assert!(paid(&signed).contains(&(60_000, 21)));
        // the caller opened the panel, in its time, and was right: the culprit's bond repays it, and the
        // deposit, which the caller has lost, never does. If the ruling finds nobody at fault nothing does
        let mut v = verdict(&[Intervention, Documentation, Documentation], true);
        assert!(replayed(&a, false, &[(1, v.clone())]).penalties().is_empty());
        v.faults = vec![wire::Fault { seat: 0, severity: wire::Severity::Misconduct, harmed: Option::None }];
        let rp = replayed(&a, false, &[(1, v)]);
        assert!(fees_from_deposit(&rp).is_empty());
        let mine = crate::arb::caller_restitution_spk(&a).unwrap();
        let tx = rp.distribution(&rp.penalties()).unwrap().0;
        assert_eq!(tx.output.iter().filter(|o| o.script_pubkey == mine).map(|o| o.value.to_sat()).sum::<u64>(), 60_000);
        // a deposit too small for two tiers leaves the rest of the appeal to what was seized
        let wrong = verdict(&[Documentation, Documentation, None], true);
        let right = verdict(&[Intervention, Documentation, None], true);
        let rp = replayed(&a, false, &[(21, wrong), (21, right)]);
        let fees = fees_from_deposit(&rp);
        assert_eq!(fees.iter().map(|x| x.2).sum::<u64>(), 100_000, "the whole deposit");
        let cost = 60_000 + crate::arb::panel_size(2) as u64 * crate::arb::seat_fee(20_000, 2);
        let got: u64 = paid(&rp).iter().filter(|o| o.1 == 21).map(|o| o.0).sum();
        assert!(got >= cost - 100_000, "{got} of {}", cost - 100_000);
    }

    #[test]
    fn one_seizure_output_for_every_ending_of_an_alert() {
        let mut a = alert();
        let out = |a: &Alerted, r: Option<&case::Rostered>| crate::arb::case_seizure(a, r).map(|t| t.0.script_pubkey());
        let (signed, not) = (roster(&a, &[21, 22], true), roster(&a, &[21, 22, 23], false));
        let before = out(&a, None);
        assert!(before.is_some(), "known before anyone is seated");
        assert_eq!(before, out(&a, Some(&signed)));
        assert_eq!(before, out(&a, Some(&not)));
        assert_eq!(crate::arb::seizure_holders(&a, &signed), a.stall.clone().unwrap().committee);
        assert_eq!(crate::arb::case_seizure(&a, None).unwrap().1.threshold, 3, "a majority of the five, with the pool");
        // without the exit it stays with the roster's archivists, and there is none before a roster
        a.stall = None;
        assert!(out(&a, None).is_none());
        assert_eq!(crate::arb::seizure_holders(&a, &signed), signed.archivists);
    }

    #[test]
    fn no_responder_gains_the_deposit() {
        use wire::Class::*;
        // not even when the panel calls the alert a misuse
        let mut v = verdict(&[Intervention, Intervention, Intervention], false);
        v.misuse = true;
        let p = pays(&v, &[], &[21, 22]);
        assert_eq!((p[0] + p[1] + p[2], p[3], p[4] + p[5]), (900_000, 90_000, 10_000));
        // a fee that is not a seat's, or a case with packages, pays nothing
        let t = template();
        let v = verdict(&[Intervention], true);
        assert!(panel_outs([1_000; 3], &t, &[spk(1)], &spk(9), &v, &[(10, spk(7))], &[]).is_err());
        assert!(panel_outs([1_000; 3], &t, &[], &spk(9), &v, &[], &[]).is_err());
    }

    #[test]
    fn a_node_signs_one_transaction_ever() {
        let dir = std::env::temp_dir().join(format!("bitaid-terminal-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        let path = dir.join("t.json");
        let _ = std::fs::remove_file(&path);
        let op: OutPoint = format!("{}:0", "11".repeat(32)).parse().unwrap();
        let inc = |t: &str| Terminal::Incident { txid: t.into() };
        let un = |p: &str| Terminal::Stall { plan: p.into(), unsigned_txid: "u".into(), insurer_children: Default::default() };
        {
            let l = TerminalLog::open(&path).unwrap();
            l.authorize(&op, 0, inc("i1")).unwrap();
            l.authorize(&op, 0, inc("i1")).unwrap();
            assert!(l.authorize(&op, 0, inc("i2")).is_err(), "another roster's incident");
            assert!(l.authorize(&op, 0, un("r1")).is_err());
        }
        let l = TerminalLog::open(&path).unwrap();
        assert!(l.authorize(&op, 0, un("r1")).is_err(), "nor after a restart");
        let op2: OutPoint = format!("{}:1", "11".repeat(32)).parse().unwrap();
        l.authorize(&op2, 0, un("r1")).unwrap();
        assert!(l.authorize(&op2, 0, un("r2")).is_err(), "the same payout from another record");
        assert!(l.authorize(&op2, 0, inc("i1")).is_err());
    }
}
