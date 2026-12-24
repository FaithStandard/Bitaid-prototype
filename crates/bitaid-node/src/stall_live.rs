//! The unsigned-case exit in live nodes (§3.6 "Signing late", B.1 two doors). A caller whose phone was
//! jammed, broken or taken has about a week to sign; whoever answers the alert goes on the anchored
//! record. If nobody signs for the caller by the deadline, its funding output A is paid out without it.
//!
//! Everything here is read from the anchored log and the chain: which accepts came in time, where the
//! deadline lies, whether the caller's side signed before it. Pool members and the archivists of A's
//! committee run the same code, so there is nothing to vote on, and a node lacking a part of the record
//! waits. Off unless the caller asks for it at registration (`Template::stall`), on a two-door pool.
//!
//! Not here yet: the panel that rules on an unsigned case. A case whose seat opens one stays pending; so
//! far only a case with nobody to pay, or that nobody claims, pays out. Also a first A only (no
//! re-lock), no service packages or seat classes, and every archivist weighing the same in the draw.

use crate::case::{self, Alerted};
use crate::chain::Rpc;
use crate::wire::{self, Envelope, Msg};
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
/// Blocks from H0 for the caller's side to sign, and from there for a seat to open a panel.
pub const SIGN_BLOCKS: u32 = 1_008;
/// Before the deadline: blocks in which only a signature already anchored is co-signed.
pub const LAST_BLOCKS: u32 = 144;
/// What one case may hold here, whoever sends it.
const MAX_ACCEPTS: usize = 256;

/// `SIGN_BLOCKS`, or a test's shorter wait (every node of the test has to agree on it).
pub fn sign_blocks() -> u32 {
    crate::config::var("BITAID_TEST_SIGN_BLOCKS").ok().and_then(|v| v.parse().ok()).unwrap_or(SIGN_BLOCKS)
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
    if rpc.tx_height(&identity.txid.to_string()).is_none_or(|x| x > h) {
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

/// The signed accepts of the cases followed here, by hash. Which of them count is read from the log.
#[derive(Default)]
struct CaseRecord {
    accepts: HashMap<String, (String, Vec<u8>)>,
    looked: Option<Instant>,
    /// incident transactions the caller's side has signed, as its early copies say
    early: HashSet<bitcoin::Txid>,
    ruling: Option<Ruling>,
    signed: bool,
    why: String,
}

/// How a case without the caller's side stands.
#[derive(Clone, Copy, Debug, PartialEq, Eq, serde::Serialize)]
pub enum Row {
    /// every accept was released or lacked a majority
    NobodyToPay,
    /// no seat opened a panel in time
    NoClaim,
}

/// Everything an unsigned case's payout rests on. Its digest is what a node commits to before it signs:
/// two records that happen to pay the same are still two records.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct Record {
    pub case: String,
    pub funding: String,
    pub h0: u32,
    pub deadline: u32,
    /// the pool members whose lists counted
    pub lists: Vec<String>,
    /// derived seats in order: responder, its accept's hash, its payout script
    pub seats: Vec<(String, String, String)>,
    pub released: Vec<String>,
    pub row: Row,
    pub hosts: Vec<String>,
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
    /// the block by which a majority of the pool had anchored its lists
    pub h0: u32,
    pub lists: Vec<String>,
    /// (responder, hash of its accept) with a majority of the whole pool behind it
    pub came: Vec<(String, String)>,
    pub released: BTreeSet<String>,
}

/// Reads the intake from the anchored lists. None before a majority of the pool anchored one. The same
/// whatever order the messages came in, and nothing anchored after H0 + `INTAKE_BLOCKS` changes it.
pub fn intake(hist: &[Envelope], case: &str, pool: &[String]) -> Option<Intake> {
    let majority = pool.len() / 2 + 1;
    let mut first: BTreeMap<&str, u32> = BTreeMap::new();
    let mut lists: BTreeMap<&str, BTreeSet<Vec<(String, String)>>> = BTreeMap::new();
    let all: Vec<(&Envelope, &Vec<(String, String)>)> = hist
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::IntakeList { case_id, accepts } if case_id == case && pool.contains(&e.sender) => Some((e, accepts)),
            _ => None,
        })
        .collect();
    for (e, _) in &all {
        let h = first.entry(&e.sender).or_insert(e.height);
        *h = (*h).min(e.height);
    }
    let mut hs: Vec<u32> = first.values().copied().collect();
    hs.sort();
    let h0 = *hs.get(majority - 1)?;
    for (e, l) in all.into_iter().filter(|(e, _)| e.height <= h0 + INTAKE_BLOCKS) {
        let mut l = l.clone();
        l.sort();
        lists.entry(&e.sender).or_default().insert(l);
    }
    // a member with two different lists, or naming one responder twice, has said nothing
    lists.retain(|_, v| {
        v.len() == 1 && v.iter().all(|l| l.iter().map(|x| &x.0).collect::<HashSet<_>>().len() == l.len())
    });
    let mut votes: BTreeMap<(String, String), usize> = BTreeMap::new();
    for l in lists.values().flatten().flatten() {
        *votes.entry(l.clone()).or_default() += 1;
    }
    let came: Vec<(String, String)> = votes.into_iter().filter(|x| x.1 >= majority).map(|x| x.0).collect();
    let released = hist
        .iter()
        .filter(|e| e.height <= h0 + INTAKE_BLOCKS && matches!(&e.msg, Msg::IntakeRelease { case_id } if case_id == case))
        .map(|e| e.sender.clone())
        .filter(|w| came.iter().any(|c| c.0 == *w))
        .collect();
    Some(Intake { h0, lists: lists.keys().map(|k| k.to_string()).collect(), came, released })
}

/// A caller's side signature over one roster's incident transaction: the roster and the transaction, if
/// the signature is the scoped key's over exactly that transaction.
pub fn caller_signed(a: &Alerted, env: &Envelope) -> Option<(case::Rostered, Transaction)> {
    let Msg::CallerSigned { case_id, roster, sig, .. } = &env.msg else { return None };
    if *case_id != a.case_hex || env.sender != a.caller {
        return None;
    }
    let e = wire::verify(&wire::unb64(roster)?).ok()?;
    if e.sender != a.caller || e.msg.case_id() != Some(a.case_hex.as_str()) {
        return None;
    }
    let r = case::Rostered::from_msg(&e.msg)?;
    let tx = case::incident_tx(a, &r);
    let t = a.funding_tree();
    let d = txbuild::scriptspend_digest(&tx, 0, &[txbuild::txout(a.funding_value, t.script_pubkey())], &t.scripts[funding_leaf::ACCEPT]);
    let g = schnorr::Signature::from_slice(&hex::decode(sig).ok()?).ok()?;
    Secp256k1::verification_only().verify_schnorr(&g, &Message::from_digest(d), &wire::xonly(&a.scoped_key)?).ok()?;
    Some((r, tx))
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

    pub fn ruled(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_some()).map(|x| x.0.clone()).collect()
    }

    pub fn open_cases(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_none() && !x.1.signed).map(|x| x.0.clone()).collect()
    }

    /// Keeps a responder's accept exactly as it was signed. Several of one responder may be kept: the
    /// pool's lists say which.
    pub fn read(&mut self, a: Option<&Alerted>, env: &Envelope, raw: &[u8]) {
        let Some(a) = a else { return };
        let Some(c) = self.cases.get_mut(&a.case_hex) else { return };
        if let (true, Some((_, tx))) = (c.early.len() < 16, caller_signed(a, env)) {
            c.early.insert(tx.compute_txid());
            return;
        }
        if !matches!(env.msg, Msg::Accept { .. })
            || raw.is_empty()
            || c.accepts.len() >= MAX_ACCEPTS
            || c.accepts.values().filter(|x| x.0 == env.sender).count() >= 4
            || case::open_signed_accept(a, &env.sender, raw).is_none()
        {
            return;
        }
        c.accepts.insert(case::signed_accept_hash(raw), (env.sender.clone(), raw.to_vec()));
    }

    /// Whether a pool member may co-sign the incident `txid`: the caller's side has signed exactly it,
    /// and, near the deadline or after it, that signature is anchored in time. Says why not.
    pub fn may_sign(&self, a: &Alerted, hist: &[Envelope], pool: &[String], txid: &bitcoin::Txid, tip: u32) -> Result<(), String> {
        let blocks = a.template.stall.as_ref().ok_or("no exit")?.sign_blocks;
        let deadline = intake(hist, &a.case_hex, pool).map(|i| i.h0 + blocks);
        let last = LAST_BLOCKS.min(blocks / 7);
        let hs: Vec<u32> = hist
            .iter()
            .filter(|e| e.msg.timed() && caller_signed(a, e).is_some_and(|x| x.1.compute_txid() == *txid))
            .map(|e| e.height)
            .collect();
        if hs.is_empty() && !self.cases.get(&a.case_hex).is_some_and(|c| c.early.contains(txid)) {
            return Err("the caller's side has not published its signature".into());
        }
        match deadline {
            Some(d) if tip + last >= d => hs
                .iter()
                .any(|h| *h <= d && h + crate::draw_depth() <= tip)
                .then_some(())
                .ok_or_else(|| format!("so near the deadline (block {d}) its signature must be anchored first")),
            _ => Ok(()),
        }
    }

    /// One look at a case, at most every few seconds. What it comes to is kept once found. Returns a line
    /// for the log when what it waits for changes.
    pub fn look(&mut self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String]) -> Option<String> {
        let c = self.cases.get_mut(&a.case_hex)?;
        if c.ruling.is_some() || c.signed || c.looked.is_some_and(|t| t.elapsed().as_secs() < 5) {
            return None;
        }
        c.looked = Some(Instant::now());
        let why = match c.decide(a, hist, rpc, pool) {
            Ok(Some(r)) => {
                let w = format!("nobody signed for the caller by block {}: {:?}", r.record.deadline, r.record.row);
                c.ruling = Some(r);
                w
            }
            Ok(None) => {
                c.signed = true;
                "the caller's side signed in time".into()
            }
            Err(w) => w,
        };
        (!why.is_empty() && why != c.why).then(|| {
            c.why = why.clone();
            why
        })
    }
}

impl CaseRecord {
    /// What the log makes of the case: Ok(None) if the caller's side signed in time, an error while there
    /// is something to wait for.
    fn decide(&self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String]) -> Result<Option<Ruling>, String> {
        let blocks = a.template.stall.as_ref().ok_or("no exit")?.sign_blocks;
        let buried = rpc.height().saturating_sub(crate::draw_depth());
        // nobody came, or it is too early: nothing to say
        let Some(i) = intake(hist, &a.case_hex, pool) else { return Err(String::new()) };
        let deadline = i.h0 + blocks;
        if buried <= deadline {
            return Err(String::new());
        }
        check_a(hist, rpc, a, pool).map_err(|e| format!("no exit yet: {e}"))?;
        let seats = self.seats(a, hist, rpc, &i)?;
        let seated: HashSet<&String> = seats.iter().map(|s| &s.0).collect();
        let signed = hist.iter().filter(|e| e.height <= deadline && e.msg.timed()).filter_map(|e| caller_signed(a, e)).any(|(r, _)| {
            r.seats.len() == seats.len()
                && r.seats.iter().zip(&r.payout_spks).all(|(w, spk)| {
                    seated.contains(w) && seats.iter().any(|s| s.0 == *w && s.2 == spk.to_hex_string())
                })
        });
        if signed && !seats.is_empty() {
            return Ok(None);
        }
        let wallet = crate::arb::caller_restitution_spk(a).ok_or("the caller's destination")?;
        let [deposit, reward, bounty] = a.template.pots;
        let mut outs: Vec<(u64, ScriptBuf)> = vec![];
        let mut hosts: Vec<String> = vec![];
        let row = if seats.is_empty() {
            outs.push((a.funding_value, wallet));
            Row::NobodyToPay
        } else {
            let oracle = wire::xonly(&a.oracle_key).ok_or("pool key")?;
            let parties: Vec<&str> = std::iter::once(a.caller.as_str()).chain(seats.iter().map(|s| s.0.as_str())).collect();
            if crate::arb::tier1_posted(rpc, &oracle, &a.case_hex, &parties).is_some_and(|h| h <= deadline + blocks) {
                return Err("a panel was opened on it; paying by a panel's ruling is not built yet, so it stays pending".into());
            }
            if buried <= deadline + blocks {
                return Err(format!("nobody signed for the caller by block {deadline}; a seat may open a panel until block {}", deadline + blocks));
            }
            // the deposit is lost to hosts the block after the deadline draws, none of them a party, a
            // member of the pool or one of those who sign this
            let hash = rpc.block_hash(deadline + 1).ok_or("a block hash")?;
            let mut out: HashSet<String> = parties.iter().map(|p| p.to_string()).collect();
            out.extend(pool.iter().cloned());
            out.extend(a.stall.iter().flat_map(|s| s.committee.iter().cloned()));
            hosts = crate::hosts::draw(&crate::hosts::registered(hist, rpc, &oracle, i.h0, deadline), &out, &a.case_hex, &hash);
            hosts.truncate((deposit / bitaid_core::payouts::DUST) as usize);
            let back = if hosts.is_empty() { a.funding_value } else { reward + bounty };
            if !hosts.is_empty() {
                let n = hosts.len() as u64;
                for (k, w) in hosts.iter().enumerate() {
                    let x = deposit / n + if k == 0 { deposit % n } else { 0 };
                    outs.push((x, ScriptBuf::new_p2tr(&Secp256k1::verification_only(), wire::xonly(w).ok_or("a host's key")?, None)));
                }
            }
            if back > 0 {
                outs.push((back, wallet));
            }
            Row::NoClaim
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
            seats,
            released: i.released.into_iter().collect(),
            row,
            hosts,
            outs: outs.iter().map(|(x, s)| (*x, s.to_hex_string())).collect(),
        };
        Ok(Some(Ruling { record, tx: txbuild::payout(a.funding, &outs) }))
    }

    /// The seats the closed intake gives, by the ordinary ranking read at H0.
    fn seats(&self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, i: &Intake) -> Result<Vec<(String, String, String)>, String> {
        let past: Vec<Envelope> = hist.iter().filter(|e| e.height <= i.h0).cloned().collect();
        let standings = crate::seat_rank::replay_responder_standings(&past);
        let mut bonds: HashMap<String, String> = HashMap::new();
        let mut of: HashMap<String, (String, String)> = HashMap::new();
        let mut cands = vec![];
        for (w, hash) in i.came.iter().filter(|x| !i.released.contains(&x.0)) {
            let raw = &self.accepts.get(hash).filter(|x| x.0 == *w).ok_or("an accept the pool listed has not reached this node")?.1;
            let info = case::open_signed_accept(a, w, raw).ok_or("an accept the pool listed does not read")?;
            let bond: OutPoint = info.bond.parse().map_err(|_| "a bond")?;
            let (labor_score, clean_no_show) = standings.get(w).map_or((0, true), |(l, st)| (*l, st.is_clean_at(i.h0)));
            bonds.insert(w.clone(), info.bond.clone());
            of.insert(w.clone(), (hash.clone(), info.payout_spk.clone()));
            cands.push(crate::seat_rank::SeatCandidate {
                pubkey: w.clone(),
                labor_score,
                clean_no_show,
                claimed_eta_secs: info.claimed_eta_secs,
                bond_sats: rpc.output(&bond).ok_or("a bond's transaction is not read yet")?.0,
                accept_hash: hash.clone(),
            });
        }
        let cands = case::dedup_bond_candidates(cands, &bonds, &HashSet::new());
        case::select_ordinary_seats(&cands, a.template.max_signers as usize, &[], &HashSet::new())
            .into_iter()
            .map(|w| of.get(&w).map(|x| (w.clone(), x.0.clone(), x.1.clone())).ok_or_else(|| "a seat".to_string()))
            .collect()
    }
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
    log.authorize(&a.funding, 0, t)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn env(who: &str, h: u32, msg: Msg) -> Envelope {
        Envelope { v: 1, height: h, sender: who.into(), msg }
    }
    fn list(who: &str, h: u32, l: &[(&str, &str)]) -> Envelope {
        env(who, h, Msg::IntakeList { case_id: "c".into(), accepts: l.iter().map(|x| (x.0.into(), x.1.into())).collect() })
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
            // the third of five closes it: H0 = 103
            list("p3", 103, &[("a", "1")]),
            list("p4", 115, &[("b", "2")]),
            // one block after the intake closed
            list("p5", 116, &[("d", "4")]),
            list("stranger", 90, &[("x", "9")]),
            env("a", 116, Msg::IntakeRelease { case_id: "c".into() }),
        ];
        let i = intake(&v, "c", &pool()).unwrap();
        assert_eq!((i.h0, came(&i)), (103, vec![("a", "1"), ("b", "2")]));
        assert!(i.released.is_empty(), "a release after the close changes nothing");
        v.reverse();
        assert_eq!(intake(&v, "c", &pool()).unwrap(), i);
        v.push(env("a", 115, Msg::IntakeRelease { case_id: "c".into() }));
        assert!(intake(&v, "c", &pool()).unwrap().released.contains("a"));
        assert!(intake(&v[..2], "c", &pool()).is_none(), "no majority, no intake");
    }

    #[test]
    fn a_member_that_says_two_things_has_said_nothing() {
        let v = vec![
            list("p1", 100, &[("a", "1")]),
            list("p2", 100, &[("a", "1")]),
            list("p3", 100, &[("a", "1")]),
            list("p3", 101, &[("a", "7")]),
            // the same responder under two accepts, to two destinations
            list("p4", 100, &[("a", "1"), ("a", "7")]),
        ];
        let i = intake(&v, "c", &pool()).unwrap();
        assert!(i.came.is_empty(), "two good lists of five are no majority: {:?}", i.came);
        // a second list after the close cannot take a vote back
        let mut w = v[..3].to_vec();
        w.push(list("p3", 113, &[("a", "7")]));
        assert_eq!(came(&intake(&w, "c", &pool()).unwrap()), vec![("a", "1")]);
        // two versions of one accept: neither inherits the other's votes
        let split = vec![list("p1", 1, &[("a", "1")]), list("p2", 1, &[("a", "1")]), list("p3", 1, &[("a", "7")]), list("p4", 1, &[("a", "7")])];
        assert!(intake(&split, "c", &pool()).unwrap().came.is_empty());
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
