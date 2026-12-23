//! The pre-incident stall exit in live nodes (§3.6 "Stall before incident signing", B.1 two doors). A
//! caller that raises an alert and then goes silent, or keeps leaving out a responder it was told of,
//! cannot leave whoever came unpaid: its funding output A pays them without it.
//!
//! The pool's members and the archivists of A's committee run this same code over the same signed
//! messages, so each reaches the same decision and the same transaction by itself. Off unless the
//! caller asks for it at registration (`Template::stall`), on a pool with the preferred key.
//!
//! Prototype limits: a first A only (no re-lock of one), ordinary offers without service packages or
//! seat classes, no signing commission, every archivist weighing the same in the draw.

use crate::case::{self, Alerted, ExpiryTimer, StallDecision, StallReplay};
use crate::chain::Rpc;
use crate::wire::{self, Envelope, Msg};
use bitaid_core::hashes::sha256;
use bitaid_core::stall::{self, ArchivistStatus, DrawRequest, StallFacts, StallPlan, Terminal, TerminalLog};
use bitaid_core::tree::ScriptTree;
use bitaid_core::txbuild;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Witness, XOnlyPublicKey};
use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::time::Instant;

/// Blocks between a host's notices that it is there (§3.6: seen within `stall::ACTIVITY_WINDOW`).
pub const ALIVE_BLOCKS: u32 = 48;
/// What one case may hold here, whoever sends it.
const MAX_ACCEPTS: usize = 256;
const MAX_ROSTERS: usize = 16;
const MAX_NOTICES: usize = 256;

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

/// The committee drawn for the coin `identity` of `caller`, once its request is anchored and its seed
/// block buried. The request states no height or root: both follow from the block that anchors it.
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
    let asked: Vec<(u32, &str, u32)> = hist
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::StallDraw { funding_identity, output_index, .. } if *funding_identity == id => {
                Some((e.height, e.sender.as_str(), *output_index))
            }
            _ => None,
        })
        .collect();
    let first = asked.iter().map(|x| x.0).min().ok_or("no draw request is anchored for this coin")?;
    // two different requests in the first block would let a caller pick
    if asked.iter().filter(|x| x.0 == first).any(|x| (x.1, x.2) != (caller, output_index)) {
        return Err("the first draw request for this coin is another one".into());
    }
    if rpc.tx_height(&identity.txid.to_string()).is_none_or(|h| h > first) {
        return Err("the coin was not confirmed when its draw was requested".into());
    }
    let lag = senior_lag(rpc);
    let cohort_height = first.checked_sub(lag).ok_or("the chain is too young for the draw")?;
    let seed_height = first + 1;
    if rpc.height() < seed_height + crate::draw_depth() {
        return Err("the draw's seed block is not buried yet".into());
    }
    let pool_set: HashSet<String> = pool.iter().cloned().collect();
    let eligible = stall::senior_eligible(
        &statuses(hist, rpc, oracle, cohort_height),
        cohort_height,
        &statuses(hist, rpc, oracle, first),
        first,
        &pool_set,
    );
    let req = DrawRequest {
        chain: rpc.chain(),
        funding_identity: *identity,
        version: 0,
        output_index,
        caller: caller.to_string(),
        pool: pool.to_vec(),
        snapshot_height: first,
        cohort_height,
        eligibility_root: stall::eligibility_root(&eligible),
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
    let at = stall::bind_output(&req, &tx, &a.funding_tree().script_pubkey(), a.funding_value)?;
    (at == a.funding).then_some(()).ok_or_else(|| "A is another output of its transaction".into())
}

/// The signed messages of one case that decide its stall exit, exactly as they were signed.
#[derive(Default)]
pub struct CaseRecord {
    alert_height: u32,
    /// responder → (its signed accept, its hash, when this node read it)
    accepts: HashMap<String, (Vec<u8>, String, Instant)>,
    /// pool member → its signed witness lists for the first roster; two different ones count as none
    witnesses: BTreeMap<String, BTreeSet<Vec<u8>>>,
    releases: HashSet<String>,
    rosters: BTreeMap<u8, Vec<u8>>,
    notices: BTreeMap<String, Vec<u8>>,
    /// roster → the pool members that confirmed it
    acks: HashMap<String, HashSet<String>>,
    votes: Vec<Vec<u8>>,
    /// A checked once: a wrong committee never becomes right
    exit: Option<Result<(), String>>,
    /// every decision this node reached, by its digest
    reached: HashMap<String, Ruling>,
    voted: HashSet<String>,
    looked: Option<Instant>,
    ruling: Option<Ruling>,
}

/// What the case comes to: the record it rests on, who is paid, and the one transaction that pays.
#[derive(Clone, Debug)]
pub struct Ruling {
    pub decision: StallDecision,
    pub plan: StallPlan,
    pub tx: Transaction,
}

#[derive(Default)]
pub struct Tracker {
    cases: HashMap<String, CaseRecord>,
}

impl Tracker {
    /// Follows a case whose A has the exit.
    pub fn open(&mut self, a: &Alerted, alert_height: u32) {
        if a.stall.is_some() {
            self.cases.entry(a.case_hex.clone()).or_default().alert_height = alert_height;
        }
    }

    pub fn follows(&self, case: &str) -> bool {
        self.cases.contains_key(case)
    }

    /// The pool's majority said the deadline passed on a record this node reached too.
    pub fn ruling(&self, case: &str) -> Option<&Ruling> {
        self.cases.get(case)?.ruling.as_ref()
    }

    pub fn ruled(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_some()).map(|x| x.0.clone()).collect()
    }

    pub fn open_cases(&self) -> Vec<String> {
        self.cases.iter().filter(|x| x.1.ruling.is_none() && !x.1.accepts.is_empty()).map(|x| x.0.clone()).collect()
    }

    /// Records a message as it was signed. `raw` empty (sealed to others) is nothing to record.
    pub fn read(&mut self, a: Option<&Alerted>, env: &Envelope, raw: &[u8], pool: &[String]) {
        let Some(a) = a else { return };
        let Some(c) = self.cases.get_mut(&a.case_hex) else { return };
        if raw.is_empty() {
            return;
        }
        let member = pool.contains(&env.sender);
        match &env.msg {
            Msg::Accept { .. } if c.accepts.len() < MAX_ACCEPTS => {
                if case::open_signed_accept(a, &env.sender, raw).is_some() {
                    c.accepts
                        .entry(env.sender.clone())
                        .or_insert_with(|| (raw.to_vec(), case::signed_accept_hash(raw), Instant::now()));
                }
            }
            Msg::AcceptWitness { set_version: 0, .. } if member => {
                let v = c.witnesses.entry(env.sender.clone()).or_default();
                if v.len() < 3 {
                    v.insert(raw.to_vec());
                }
            }
            Msg::Release { .. } if c.accepts.contains_key(&env.sender) => {
                c.releases.insert(env.sender.clone());
            }
            Msg::Roster { set_version: 0, reissue, .. } if env.sender == a.caller && c.rosters.len() < MAX_ROSTERS => {
                c.rosters.entry(*reissue).or_insert_with(|| raw.to_vec());
            }
            Msg::RosterOmission { set_version: 0, .. } if member && c.notices.len() < MAX_NOTICES => {
                c.notices.insert(hex::encode(case::roster_omission_digest(raw)), raw.to_vec());
            }
            Msg::RosterAck { bound, .. } if member && c.acks.len() < MAX_ROSTERS => {
                c.acks.entry(bound.clone()).or_default().insert(env.sender.clone());
            }
            Msg::StallExpiry { .. } if member && c.votes.len() < 32 * pool.len().max(1) => {
                if !c.votes.iter().any(|v| v == raw) {
                    c.votes.push(raw.to_vec());
                }
            }
            _ => {}
        }
    }

    /// One look at a case, at most every few seconds. Returns the vote a pool member may cast now: that
    /// its own clock has run the whole deadline since a responder accepted, and the case comes to this
    /// record. `confirmed`: this node holds a roster it confirmed, or knows the incident was signed.
    #[allow(clippy::too_many_arguments)]
    pub fn look(
        &mut self,
        a: &Alerted,
        hist: &[Envelope],
        rpc: &Rpc,
        pool: &[String],
        confirmed: bool,
        min_bond: u64,
        fallback_margin: u32,
    ) -> Option<Msg> {
        let c = self.cases.get_mut(&a.case_hex)?;
        if c.ruling.is_some() || c.looked.is_some_and(|t| t.elapsed().as_secs() < 5) {
            return None;
        }
        c.looked = Some(Instant::now());
        let terms = a.template.stall.as_ref()?;
        // a roster the pool accepted is a case on its way, not a stall
        if confirmed || c.acks.values().any(|m| m.len() > pool.len() / 2) {
            return None;
        }
        // nothing to decide before the deadline has run here, or others say it has run for them
        let now = Instant::now();
        let first = c.accepts.values().map(|x| x.2).min()?;
        let due = now.saturating_duration_since(first).as_secs() > terms.stall_deadline_secs as u64;
        if !due && c.votes.is_empty() {
            return None;
        }
        if c.exit.is_none() {
            // an answer that waits on the chain or the log is asked for again
            match check_a(hist, rpc, a, pool) {
                Err(e) if e.contains("not buried") || e.contains("not confirmed") || e.contains("no draw request") => return None,
                x => c.exit = Some(x),
            }
        }
        if !matches!(c.exit, Some(Ok(()))) {
            return None;
        }
        let r = c.decide(a, hist, rpc, pool, min_bond, fallback_margin)?;
        let digest = hex::encode(r.decision.digest());
        c.reached.insert(digest.clone(), r.clone());
        let by_hash: HashMap<String, Vec<u8>> = c.accepts.values().map(|x| (x.1.clone(), x.0.clone())).collect();
        // a majority on any record this node reached settles it, even if a late message changed its own
        // view since: the record names everything it rests on
        let won = c.reached.values().find(|x| case::verify_stall_expiry(a, &x.decision, &c.votes, pool, &by_hash).is_ok()).cloned();
        if won.is_some() {
            c.ruling = won;
        }
        if c.voted.contains(&digest) {
            return None;
        }
        let start = c.accepts.values().filter(|x| r.decision.accept_hashes.contains(&x.1)).min_by_key(|x| x.2)?;
        let vote = ExpiryTimer::start(&start.1, start.2).vote(now, &r.decision)?;
        c.voted.insert(digest);
        Some(vote)
    }

    /// Why a case followed here has no exit, once known.
    pub fn refused(&self, case: &str) -> Option<&str> {
        self.cases.get(case)?.exit.as_ref()?.as_ref().err().map(|e| e.as_str())
    }
}

impl CaseRecord {
    /// The decision this record comes to once the deadline has passed.
    fn decide(&self, a: &Alerted, hist: &[Envelope], rpc: &Rpc, pool: &[String], min_bond: u64, fallback_margin: u32) -> Option<Ruling> {
        // who came in time: accepts a majority of the pool saw in its window, each member's own list
        // having checked the bond, the standing and the second factor
        let lists: Vec<(&Vec<u8>, HashSet<String>)> = self
            .witnesses
            .values()
            .filter(|v| v.len() == 1)
            .filter_map(|v| {
                let raw = v.iter().next()?;
                match wire::verify(raw).ok()?.msg {
                    Msg::AcceptWitness { witnessed, .. } => Some((raw, witnessed.into_iter().collect())),
                    _ => None,
                }
            })
            .collect();
        let majority = pool.len() / 2 + 1;
        let mut came: Vec<(&String, &(Vec<u8>, String, Instant))> = self
            .accepts
            .iter()
            .filter(|(w, _)| lists.iter().filter(|l| l.1.contains(*w)).count() >= majority)
            .collect();
        came.sort_by_key(|x| x.0);
        if came.is_empty() {
            return None;
        }
        // the same standings and heights for everyone: the alert's own block
        let standings = crate::seat_rank::replay_responder_standings(hist);
        let mut bonds: HashMap<String, String> = HashMap::new();
        let mut payouts: HashMap<String, ScriptBuf> = HashMap::new();
        let mut cands = vec![];
        for (w, (raw, hash, _)) in &came {
            if self.releases.contains(*w) {
                continue;
            }
            let i = case::open_signed_accept(a, w, raw)?;
            let (labor_score, clean_no_show) = match standings.get(*w) {
                Some((l, st)) => (*l, st.is_clean_at(self.alert_height)),
                None => (0, true),
            };
            bonds.insert(w.to_string(), i.bond.clone());
            payouts.insert(w.to_string(), ScriptBuf::from_hex(&i.payout_spk).ok()?);
            cands.push(crate::seat_rank::SeatCandidate {
                pubkey: w.to_string(),
                labor_score,
                clean_no_show,
                claimed_eta_secs: i.claimed_eta_secs,
                bond_sats: i.bond.parse().ok().and_then(|o| rpc.output(&o)).map_or(0, |x| x.0),
                accept_hash: hash.clone(),
            });
        }
        let ranking = hex::encode(sha256(
            cands
                .iter()
                .map(|c| format!("{}:{}:{}:{}:{}:{};", c.pubkey, c.labor_score, c.clean_no_show, c.claimed_eta_secs, c.bond_sats, c.accept_hash))
                .collect::<String>()
                .as_bytes(),
        ));
        let cands = case::dedup_bond_candidates(cands, &bonds, &HashSet::new());
        let seats = a.template.max_signers as usize;
        let winners = case::select_ordinary_seats(&cands, seats, &[], &HashSet::new());

        // a caller told of a responder by a majority, that signed another roster without it
        let raws: HashMap<String, Vec<u8>> = self.accepts.iter().map(|(w, x)| (w.clone(), x.0.clone())).collect();
        let witnesses: Vec<Vec<u8>> = self.witnesses.values().flatten().cloned().collect();
        let notices: Vec<Vec<u8>> = self.notices.values().cloned().collect();
        let twofa = crate::twofa::active_keys_at(hist, self.alert_height);
        let env = StallReplay {
            accepts_raw: &raws,
            standings: &standings,
            released: &self.releases,
            twofa_keys: &twofa,
            utxo: &|op| rpc.utxo(op),
            is_bond_busy: &|_| false,
            check_height: self.alert_height,
            min_bond,
            fallback_margin,
            test_labor_pk: None,
            witnesses_raw: &witnesses,
            pool_members: pool,
        };
        let proven = self.rosters.iter().any(|(k, succ)| {
            *k > 0
                && self.rosters.get(&(k - 1)).is_some_and(|prev| {
                    case::verify_active_stall(a, prev, succ, &notices, &env)
                        .is_ok_and(|w| w.iter().any(|x| winners.contains(x)))
                })
        });
        let [deposit, reward, bounty] = a.template.pots;
        let plan = stall::resolve(&StallFacts {
            deadline_passed: true,
            active_stall_proven: proven,
            winners: winners.clone(),
            max_seats: seats,
            funding_value: a.funding_value,
            deposit,
            bounty,
            reward,
            ..Default::default()
        })
        .ok()??;
        if plan.from_funding() != a.funding_value {
            return None;
        }
        let mut outs: Vec<(u64, ScriptBuf)> =
            plan.from_a.iter().map(|(w, x)| Some((*x, payouts.get(w)?.clone()))).collect::<Option<_>>()?;
        if plan.to_wallet > 0 {
            outs.push((plan.to_wallet, crate::arb::caller_restitution_spk(a)?));
        }
        let hashes = |v: Vec<&Vec<u8>>| v.into_iter().map(|r| hex::encode(sha256(r))).collect::<Vec<_>>();
        let terms = a.template.stall.as_ref()?;
        let decision = StallDecision {
            case_hex: a.case_hex.clone(),
            funding_a: a.funding.to_string(),
            version: 0,
            deadline_secs: terms.stall_deadline_secs,
            corrections: terms.stall_corrections,
            commission_sats: 0,
            funding_value: a.funding_value,
            reward_sats: reward,
            accept_hashes: came.iter().map(|x| x.1 .1.clone()).collect(),
            witness_records: hashes(lists.iter().map(|l| l.0).collect()),
            releases: self.releases.iter().cloned().collect(),
            roster_chain: hashes(self.rosters.values().collect()),
            corrections_bound: self.notices.keys().cloned().collect(),
            ranking_snapshot: ranking,
            winners: winners.iter().map(|w| Some((w.clone(), payouts.get(w)?.to_hex_string()))).collect::<Option<_>>()?,
            plan: hex::encode(plan.digest()),
            insurer_sources: vec![],
        };
        Some(Ruling { decision, plan, tx: txbuild::payout(a.funding, &outs) })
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

/// Records, before any signature leaves, the one thing this node will sign for A: the incident or the
/// stall. A replaced roster changes the incident's transaction, never into a stall.
pub fn authorize(log: &TerminalLog, a: &Alerted, t: Terminal) -> Result<(), String> {
    if let (Terminal::Incident { .. }, Some(Terminal::Incident { .. })) = (&t, log.get(&a.funding, 0)?) {
        return Ok(());
    }
    log.authorize(&a.funding, 0, t)
}

pub fn terminal_of(r: &Ruling) -> Terminal {
    Terminal::Stall {
        plan: hex::encode(r.plan.digest()),
        unsigned_txid: r.tx.compute_txid().to_string(),
        insurer_children: Default::default(),
    }
}
