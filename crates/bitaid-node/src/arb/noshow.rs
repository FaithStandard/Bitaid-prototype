//! No-show bills (§10.3): what each review seat reserves against its entry bond, what a missed vote
//! owes the replacement, and how it is paid.
//!
//! Everything is rebuilt from valid panel draws and the chain, never from a relayer's memory. A no-show
//! pays into the case's seizure script, not to its replacement. In time, the pool and half the case's
//! archivists forward it; late, short or twice, they send it back whole. So the forced collection from
//! the entry bond, which starts only once no payment in time can still appear, never pays a bill again.
use super::*;
use std::collections::hash_map::DefaultHasher;
use std::hash::{Hash, Hasher};

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Book {
    slots: Vec<Slot>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
struct Slot {
    case: String,
    who: String,
    op: OutPoint,
    start: u32,
    tier: u32,
    face: u64,
    /// the block it stopped weighing on the bond: served, not needed, or paid
    release: Option<u32>,
    bill: Option<NoShowBill>,
}

impl Slot {
    fn outstanding(&self, h: u32) -> u64 {
        if self.release.is_some_and(|end| end <= h) { 0 } else { self.face }
    }

    fn end(&self) -> Option<u32> {
        self.release.or(self.bill.as_ref().map(|b| b.due))
    }

    /// Nothing later can change it: released, or unpaid past its deadline, and buried.
    fn settled(&self, tip: u32) -> bool {
        self.end().is_some_and(|h| h + SETTLED_DEPTH <= tip)
    }
}

/// Blocks after which a case's reservations are kept instead of being replayed each time.
const SETTLED_DEPTH: u32 = 6;

impl NoShowBill {
    pub fn tag(&self, case: &str) -> String {
        format!("bitaid-noshow:{case}:{}:{}:{}", self.tier, self.debtor, self.payee)
    }

    /// What the payment's transaction records on chain.
    pub fn record(&self, case: &str) -> Option<Vec<u8>> {
        Some(crate::ledger::noshow_record(&wire::h32(case)?, &self.tag(case)))
    }

    /// The entry bond answers from here on: past the deadline, and buried deep enough that every node
    /// sees the same payments in time.
    fn overdue(&self, h: u32) -> bool {
        !self.paid && h > self.due + crate::draw_depth()
    }
}

/// A no-show's payment held by the case, and what becomes of it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Deposit {
    pub op: OutPoint,
    pub sats: u64,
    pub outs: Vec<(u64, ScriptBuf)>,
    pub what: String,
}

fn face(f: u64, flagged: bool) -> u64 {
    f.saturating_mul(NO_SHOW_MULTIPLE).saturating_mul(if flagged { FLAGGED_SEAT_FEES } else { 1 })
}

/// Replays already done. Reading one case's reservations means replaying every other reviewed case, so
/// the book of one history at one block is kept, and so is a settled case's part of it.
#[derive(Default)]
pub struct Cache {
    books: Vec<(u64, Book)>,
    cases: HashMap<String, (u32, u64, Vec<Slot>)>,
}

fn hash_of(x: impl Hash) -> u64 {
    let mut h = DefaultHasher::new();
    x.hash(&mut h);
    h.finish()
}

/// What a case's reservations up to block `last` can depend on: its own messages, every message no
/// later than that block, and the other cases' reservations by then.
fn case_key(case: &str, last: u32, hist: &[Envelope], ids: &[u64], book: &Book, rpc: &Rpc, slots: &[Slot]) -> u64 {
    let mut h = DefaultHasher::new();
    case.hash(&mut h);
    // and the chain they were read from: a rollback past the block that settled one reads it again
    rpc.block_hash(slots.iter().filter_map(Slot::end).max().unwrap_or(last)).hash(&mut h);
    for (e, id) in hist.iter().zip(ids) {
        if e.height <= last || e.msg.case_id() == Some(case) {
            id.hash(&mut h);
        }
    }
    for s in book.slots.iter().filter(|s| s.case != case && s.start <= last) {
        format!("{s:?}").hash(&mut h);
    }
    h.finish()
}

impl Book {
    fn fits(&self, case: &str, h: u32, op: OutPoint, value: u64, extra: u64) -> bool {
        let used = self.slots.iter()
            .filter(|s| s.op == op && s.case != case && (s.start, s.case.as_str()) < (h, case))
            .fold(0u64, |v, s| v.saturating_add(s.outstanding(h)));
        used.saturating_add(extra) <= value / NO_SHOW_BOND_SHARE
    }

    pub(super) fn checkpoints(&self, hist: &[Envelope], rpc: &Rpc, after: u32, end: u32) -> Vec<u32> {
        let mut v = eligibility_checkpoints(hist, rpc, after, end);
        v.extend(self.slots.iter().filter_map(|s| s.release).filter(|h| *h > after && *h <= end));
        v.sort_unstable();
        v.dedup();
        v
    }

    /// Every reviewed case's reservations. Only a valid draw reserves, and an earlier draw can change a
    /// later one's list, so the cases are read again until nothing moves: each pass fixes at least the
    /// earliest draw still unsettled. A case that does not replay reserves nothing and holds up no
    /// other.
    pub(super) fn scan(hist: &[Envelope], rpc: &Rpc, current: &Alerted, roster: &Rostered,
        rc: Option<&crate::relock::RelockChain>) -> Self {
        let mut ids = std::collections::BTreeSet::new();
        let mut count = 0;
        for e in hist {
            if let Msg::Seated { case_id, tier, .. } = &e.msg {
                if is_review(*tier) {
                    ids.insert(case_id.as_str());
                    count += 1;
                }
            }
        }
        ids.remove(current.case_hex.as_str());
        if ids.is_empty() {
            return Self::default();
        }
        let tip = rpc.height();
        let marks: Vec<u64> = hist.iter().map(|e| hash_of((e.height, &e.sender, serde_json::to_string(&e.msg).unwrap_or_default()))).collect();
        let whole = hash_of((&marks, tip, rpc.block_hash(tip), &current.case_hex, format!("{current:?}{roster:?}"), rc.is_some()));
        if let Some(b) = rpc.reservations.lock().unwrap().books.iter().find(|x| x.0 == whole) {
            return b.1.clone();
        }
        let mut cases = std::collections::BTreeMap::new();
        for e in hist {
            let Msg::Alert { case_id, .. } = &e.msg else { continue };
            if !ids.contains(case_id.as_str()) || cases.contains_key(case_id) { continue; }
            let Some(a) = crate::relock::decode_alert(e, rpc) else { continue };
            if a.oracle_key != current.oracle_key { continue; }
            if let Some(r) = pinned_roster(hist, &a, rpc) {
                cases.insert(case_id.clone(), (a, r));
            }
        }
        let mut book = Self::default();
        if !cases.is_empty() {
            for _ in 0..=count + 1 {
                let mut next = Self::default();
                for (a, r) in cases.values().map(|(a, r)| (a, r)).chain(std::iter::once((current, roster))) {
                    next.slots.extend(Self::of_case(hist, &marks, rpc, a, r, rc, &book, tip));
                }
                next.slots.sort_by(|x, y| (x.start, &x.case, x.tier, &x.who).cmp(&(y.start, &y.case, y.tier, &y.who)));
                let done = next == book;
                book = next;
                if done { break; }
            }
        }
        let mut c = rpc.reservations.lock().unwrap();
        c.books.push((whole, book.clone()));
        if c.books.len() > 32 {
            c.books.remove(0);
        }
        book
    }

    #[allow(clippy::too_many_arguments)]
    fn of_case(hist: &[Envelope], marks: &[u64], rpc: &Rpc, a: &Alerted, r: &Rostered,
        rc: Option<&crate::relock::RelockChain>, book: &Book, tip: u32) -> Vec<Slot> {
        let kept = rpc.reservations.lock().unwrap().cases.get(&a.case_hex).cloned();
        if let Some((last, key, slots)) = kept {
            if case_key(&a.case_hex, last, hist, marks, book, rpc, &slots) == key {
                return slots;
            }
        }
        let Some(rp) = Replay::core_with_book(hist, a, r, rpc, rc, book.clone()) else { return vec![] };
        let slots: Vec<Slot> = rp.book.slots.into_iter().filter(|s| s.case == a.case_hex).collect();
        if let Some(last) = slots.iter().map(|s| s.start).max().filter(|_| slots.iter().all(|s| s.settled(tip))) {
            let key = case_key(&a.case_hex, last, hist, marks, book, rpc, &slots);
            rpc.reservations.lock().unwrap().cases.insert(a.case_hex.clone(), (last, key, slots.clone()));
        }
        slots
    }

    /// This case's reservations, bills and payments, as its replay now stands.
    pub(super) fn record(&mut self, rp: &Replay, a: &Alerted, rpc: &Rpc) -> (Vec<NoShowBill>, Vec<Deposit>) {
        self.slots.retain(|s| s.case != rp.case);
        let amount = face(rp.base_fee, rp.flagger.is_some());
        let needed = rp.supplement_due(a, rpc).map(|x| review_round(x.0));
        let tip = rpc.height();
        let spk = rp.seizure_spk();
        let paid_in: Vec<crate::ledger::BillRec> = rpc.ledger(|l| l.bills.iter()
            .filter(|b| b.case == rp.case && Some(&b.spk) == spk.as_ref()).cloned().collect());
        let (mut bills, mut deposits) = (vec![], vec![]);
        let all = rp.past.iter().map(|p| &p.reviews).chain(std::iter::once(&rp.reviews));
        for ((nth, reviews), r) in all.enumerate().flat_map(|x| (0..4).map(move |r| (x, r))) {
            let running = nth == rp.past.len();
            // A replacement that also misses keeps its predecessors in the same lane.
            let mut pending: Vec<Vec<usize>> = vec![];
            let mut confirmed = 0;
            for j in 0.. {
                let k = review_tier(r, j) + nth as u32 * REVIEW_ATTEMPT;
                let Some(t) = reviews.get(&k) else { break };
                let close = t.commit_txid.as_ref().and_then(|id| rpc.tx_height(id))
                    .map(|h| h.saturating_add(a.template.dispute_blocks))
                    .filter(|h| *h <= tip);
                let mut seats = t.seats.clone();
                seats.sort();
                let mut lanes = std::mem::take(&mut pending).into_iter();
                for w in seats {
                    let mut lane = lanes.next().unwrap_or_default();
                    let Some(b) = t.offers.get(&w) else { continue };
                    let start = t.seat_height.get(&w).copied().unwrap_or(0);
                    let idx = self.slots.len();
                    self.slots.push(Slot { case: rp.case.clone(), who: w.clone(), op: b.op,
                        start, tier: k, face: amount, release: None, bill: None });
                    let Some(h) = close else { continue };
                    confirmed = confirmed.max(h);
                    if t.reveals.iter().any(|x| x.0 == w) {
                        self.slots[idx].release = Some(h);
                        for i in lane {
                            let s = &mut self.slots[i];
                            let mut bill = NoShowBill { debtor: s.who.clone(), payee: w.clone(),
                                tier: k, amount, due: confirmed.saturating_add(NO_SHOW_DUE_BLOCKS), paid: false };
                            let back = reviews.values().find_map(|t| t.offers.get(&bill.debtor)).map(|b| b.payout.clone());
                            let record = bill.record(&rp.case);
                            for d in paid_in.iter().filter(|d| Some(&d.record) == record.as_ref()) {
                                let Some(back) = back.clone() else { continue };
                                let good = !bill.paid && d.value >= amount && d.height >= confirmed && d.height <= bill.due;
                                if good {
                                    bill.paid = true;
                                    s.release = Some(d.height);
                                }
                                if d.height + crate::draw_depth() > tip { continue; }
                                deposits.push(settle(d.op, d.value, good.then(|| (amount, b.payout.clone())), back, &bill));
                            }
                            s.bill = Some(bill.clone());
                            bills.push(bill);
                        }
                    } else {
                        if t.accepted.contains(&w) { lane.push(idx); }
                        else { self.slots[idx].release = Some(h); }
                        pending.push(lane);
                    }
                }
                if close.is_none() { break; }
                if !(running && needed == Some(r)) && !reviews.contains_key(&(k + 10)) {
                    for i in pending.drain(..).flatten() { self.slots[i].release = Some(confirmed); }
                }
            }
        }
        (bills, deposits)
    }

    /// What an entry bond, wherever its re-locks took it (`ops`), pays replacements at `height`: None
    /// while a seat it answers for is still open or its bill still payable, so one move settles all.
    fn payments(&self, ops: &[OutPoint], height: u32, payout: impl Fn(&NoShowBill) -> Option<ScriptBuf>) -> Option<Vec<(u64, ScriptBuf)>> {
        let mut payments = BTreeMap::<ScriptBuf, u64>::new();
        for s in self.slots.iter().filter(|s| ops.contains(&s.op) && s.start <= height) {
            let owing = s.outstanding(height);
            if owing == 0 { continue; }
            let b = s.bill.as_ref()?;
            if !b.overdue(height) { return None; }
            let sum = payments.entry(payout(b)?).or_default();
            *sum = sum.checked_add(owing)?;
        }
        Some(payments.into_iter().map(|(k, v)| (v, k)).collect())
    }
}

/// A payment in time goes to the replacement, any excess back; every other goes back whole.
fn settle(op: OutPoint, sats: u64, to: Option<(u64, ScriptBuf)>, back: ScriptBuf, b: &NoShowBill) -> Deposit {
    let who = crate::pre(&b.debtor, 8);
    match to {
        Some((due, spk)) => {
            let rest = sats - due;
            let outs = if rest < bitaid_core::payouts::DUST { vec![(sats, spk)] } else { vec![(due, spk), (rest, back)] };
            Deposit { op, sats, outs, what: format!("the no-show bill of {who} forwarded to its replacement {}: {due} sats", crate::pre(&b.payee, 8)) }
        }
        None => Deposit { op, sats, outs: vec![(sats, back)], what: format!("a no-show payment of {who} that was late, short or not needed returned whole: {sats} sats") },
    }
}

impl Replay {
    /// The arbitrators a review of this case can draw at block `h`: the one eligibility rule, and room
    /// on the entry bond for one more no-show bill.
    pub fn eligible_reviewers(&self, hist: &[Envelope], rpc: &Rpc, h: u32,
        excluded: &std::collections::HashSet<String>) -> HashMap<String, Bond> {
        self.eligible_if(self.flagger.is_some(), hist, rpc, h, excluded)
    }

    pub(super) fn eligible_if(&self, flagged: bool, hist: &[Envelope], rpc: &Rpc, h: u32,
        excluded: &std::collections::HashSet<String>) -> HashMap<String, Bond> {
        let mut all = review_eligible_at(hist, rpc, &self.oracle, h, excluded);
        let charge = face(self.base_fee, flagged);
        all.retain(|_, b| self.book.fits(&self.case, h, b.op, b.value, charge));
        all
    }

    /// Whether this entry bond has room at `h` for the bill a seat here could cost (§10.3).
    pub fn has_room(&self, h: u32, b: Option<&Bond>) -> bool {
        b.is_some_and(|b| self.book.fits(&self.case, h, b.op, b.value, face(self.base_fee, self.flagger.is_some())))
    }

    pub fn bill_holds(&self, op: &OutPoint, h: u32) -> bool {
        self.book.slots.iter().any(|s| s.op == *op && s.start <= h && s.outstanding(h) > 0)
    }

    /// The same for an arbitrator's entry bond, wherever its re-locks took it.
    pub fn bills_hold(&self, who: &str) -> bool {
        self.entry_ops(who).iter().any(|op| self.bill_holds(op, self.bill_height))
    }

    fn entry_ops(&self, who: &str) -> Vec<OutPoint> {
        let mut v: Vec<OutPoint> = self.entry_alts.get(who).into_iter().flatten().map(|x| x.0.op).collect();
        v.extend(self.entries.get(who).map(|x| x.0.op));
        v
    }

    pub fn bills_pending(&self) -> bool {
        self.book.slots.iter().any(|s| s.case == self.case && s.outstanding(self.bill_height) > 0)
    }

    /// The overdue bills an entry bond pays in one move, for every case at once.
    pub(super) fn bill_move(&self, who: &str) -> Option<Vec<(u64, ScriptBuf)>> {
        self.book.payments(&self.entry_ops(who), self.bill_height, |b| self.registry_spks.get(&b.payee).cloned())
    }

    /// A misconduct claim on an entry bond waits while a bill against it is not due yet: one move
    /// settles both.
    pub fn pending_claims(&self, a: &Alerted, r: &Rostered) -> bool {
        self.misconduct_claims(a, r).iter().any(|(w, _)| self.entries.contains_key(w) && self.bill_move(w).is_none())
    }

    pub(super) fn debtor_names(&self) -> Vec<String> {
        self.noshow_bills.iter().filter(|b| b.overdue(self.bill_height)).map(|b| b.debtor.clone()).collect()
    }
}

// vout 0 stays the review input whenever there is a misconduct distribution.
// Nothing left over goes to the replacement or to the case, even as dust.
fn split(value: u64, claim: u64, seizure: &ScriptBuf, holding: ScriptBuf,
    mut pay: Vec<(u64, ScriptBuf)>) -> Option<(Vec<(u64, ScriptBuf)>, u64)> {
    let total = pay.iter().try_fold(0u64, |v, x| v.checked_add(x.0))?;
    if total > value / NO_SHOW_BOND_SHARE { return None; }
    let rest = value - total;
    let mut paid = claim.min(rest);
    // a claim too small to relay is not taken; a remainder too small goes with the claim
    if paid < bitaid_core::payouts::DUST { paid = 0; }
    else if rest - paid < bitaid_core::payouts::DUST { paid = rest; }
    if paid != 0 { pay.insert(0, (paid, seizure.clone())); }
    if rest > paid { pay.push((rest - paid, holding)); }
    if pay.iter().any(|x| x.0 < bitaid_core::payouts::DUST) { return None; }
    Some((pay, paid))
}

pub(super) fn move_from_holding(tree: &ScriptTree, seized: &Transaction, value: u64,
    claim: u64, seizure: &ScriptBuf, pay: Vec<(u64, ScriptBuf)>) -> Option<(Transaction, [u8;32], u64)> {
    let (outputs, paid) = split(value, claim, seizure, tree.script_pubkey(), pay)?;
    let tx = txbuild::payout(OutPoint::new(seized.compute_txid(), 0), &outputs);
    let digest = txbuild::scriptspend_digest(&tx, 0,
        &[txbuild::txout(value, tree.script_pubkey())], &tree.scripts[0]);
    Some((tx, digest, paid))
}


/// What a move that paid only bills left under the holding's script: the output before the anchor that
/// ends every payout, by the order `split` writes them.
pub(super) fn left_in_holding(tree: &ScriptTree, mv: &Transaction) -> Option<(OutPoint, u64)> {
    let i = mv.output.len().checked_sub(2)?;
    let o = &mv.output[i];
    (o.script_pubkey == tree.script_pubkey()).then(|| (OutPoint::new(mv.compute_txid(), i as u32), o.value.to_sat()))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn slot(release: Option<u32>, bill: Option<NoShowBill>) -> Slot {
        Slot { case: "a".into(), who: "d".into(), op: OutPoint::null(), start: 10, tier: 100, face: 9000, release, bill }
    }
    fn bill() -> NoShowBill {
        NoShowBill { debtor: "d".into(), payee: "p".into(), tier: 101, amount: 9000, due: 244, paid: false }
    }
    fn script(i: u8) -> ScriptBuf {
        ScriptBuf::from_bytes(vec![i])
    }

    #[test]
    fn the_bond_answers_only_once_no_payment_in_time_can_appear() {
        let ops = [OutPoint::null()];
        let at = |b: &Book, h| b.payments(&ops, h, |_| Some(script(81)));
        let mut book = Book { slots: vec![slot(None, Some(bill()))] };
        let last = 244 + crate::draw_depth();
        assert!(at(&book, 244).is_none() && at(&book, last).is_none());
        assert_eq!(at(&book, last + 1), Some(vec![(9000, script(81))]));
        // paid in time: nothing to collect, ever
        book.slots[0].release = Some(244);
        assert_eq!(at(&book, last + 1), Some(vec![]));
        // another seat still open holds the one move back
        book.slots = vec![slot(None, Some(bill())), slot(None, None)];
        assert!(at(&book, last + 1).is_none());
    }

    #[test]
    fn a_payment_is_forwarded_once_and_otherwise_comes_back_whole() {
        let op = OutPoint::null();
        let d = settle(op, 9000, Some((9000, script(1))), script(2), &bill());
        assert_eq!(d.outs, vec![(9000, script(1))]);
        let d = settle(op, 12000, Some((9000, script(1))), script(2), &bill());
        assert_eq!(d.outs, vec![(9000, script(1)), (3000, script(2))]);
        assert_eq!(settle(op, 9000, None, script(2), &bill()).outs, vec![(9000, script(2))]);
    }

    #[test]
    fn a_tenth_of_the_bond_covers_every_open_seat() {
        let op = OutPoint::null();
        assert_eq!((face(1000, true), face(1000, false)), (9000, 3000));
        let mut b = Book { slots: vec![slot(Some(20), None)] };
        assert!(b.fits("a", 10, op, 100_000, 9000));
        assert!(!b.fits("b", 11, op, 100_000, 9000), "two flagged seats owe 18,000 and the tenth is 10,000");
        assert!(b.fits("b", 20, op, 100_000, 9000));
        b.slots[0].release = None;
        assert!(!b.fits("b", 99, op, 100_000, 9000));
    }

    /// Astra's review: the leftover was read from the last output, which is the zero-value anchor, so a
    /// later misconduct claim on the bond came to nothing.
    #[test]
    fn a_later_claim_reaches_what_the_bills_left() {
        let secp = Secp256k1::new();
        let key = |b: u8| bitcoin::key::Keypair::from_seckey_slice(&secp, &[b; 32]).unwrap().x_only_public_key().0;
        let (oracle, pref, cold, holders) = (key(1), key(2), key(3), [key(4), key(5), key(6)]);
        let seizure = ScriptBuf::new_p2tr(&secp, key(7), None);
        let payee = |b: u8| ScriptBuf::new_p2tr(&secp, key(b), None);
        for p in [None, Some(&pref)] {
            let (tree, _) = holding_tree_with(&oracle, p, &holders, &cold).unwrap();
            let seized = txbuild::payout(OutPoint::null(), &[(1_000_000, tree.script_pubkey())]);
            for pay in [vec![(9_000, payee(8))], vec![(9_000, payee(8)), (3_000, payee(9))]] {
                let spent: u64 = pay.iter().map(|x| x.0).sum();
                let (mv, _, _) = move_from_holding(&tree, &seized, 1_000_000, 0, &seizure, pay).unwrap();
                let (op, rest) = left_in_holding(&tree, &mv).unwrap();
                assert_eq!(rest, 1_000_000 - spent);
                assert_eq!((op.txid, mv.output[op.vout as usize].value.to_sat()), (mv.compute_txid(), rest));
                let bond = payee(10);
                let claim = |due: u64| holding_move_from(&oracle, p, &holders, &cold, op, rest, &seizure, Some((due, bond.clone()))).unwrap().0;
                let m = claim(100_000);
                assert_eq!((paid_into(&m, &seizure), m.output[1].value.to_sat()), (100_000, rest - 100_000));
                assert_eq!(m.input[0].previous_output, op);
                // what is claimed is what the move really carries, dust or not
                assert_eq!(paid_into(&claim(rest - 10), &seizure), rest);
                assert_eq!(paid_into(&claim(10), &seizure), 0);
            }
        }
    }

    #[test]
    fn a_claim_or_remainder_too_small_to_relay_never_stops_the_move() {
        assert_eq!(split(100_000, 99_900, &script(2), script(3), vec![]), Some((vec![(100_000, script(2))], 100_000)));
        assert_eq!(split(100_000, 10, &script(2), script(3), vec![]), Some((vec![(100_000, script(3))], 0)));
    }

    #[test]
    fn holding_pays_replacements_before_misconduct() {
        let bill = vec![(7000, script(1))];
        assert_eq!(split(100_000, 0, &script(2), script(3), bill.clone()), Some((vec![(7000, script(1)), (93_000, script(3))], 0)));
        assert_eq!(split(100_000, 100_000, &script(2), script(3), bill.clone()), Some((vec![(93_000, script(2)), (7000, script(1))], 93_000)));
        assert_eq!(split(100_000, 40_000, &script(2), script(3), bill), Some((vec![(40_000, script(2)), (7000, script(1)), (53_000, script(3))], 40_000)));
        assert!(split(100_000, 0, &script(2), script(3), vec![(10_001, script(1))]).is_none());
    }
}
