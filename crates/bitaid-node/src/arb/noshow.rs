//! Review reservations are reconstructed from valid panel draws, never from a relayer's memory.
use super::*;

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
    release: Option<u32>,
    bill: Option<NoShowBill>,
    credits: Vec<(u32, u64)>,
}

impl Slot {
    fn outstanding(&self, h: u32) -> u64 {
        if self.release.is_some_and(|end| end <= h) { return 0; }
        self.credits.iter().filter(|x| x.0 <= h).fold(self.face, |v, x| v.saturating_sub(x.1))
    }
}

impl NoShowBill {
    pub fn tag(&self, case: &str) -> String {
        format!("bitaid-noshow:{case}:{}:{}:{}", self.tier, self.debtor, self.payee)
    }
}

fn face(f: u64, flagged: bool) -> u64 {
    f.saturating_mul(if flagged { 9 } else { NO_SHOW_MULTIPLE })
}

impl Book {
    fn fits(&self, case: &str, h: u32, op: OutPoint, value: u64, extra: u64) -> bool {
        let used = self.slots.iter()
            .filter(|s| s.op == op && s.case != case && (s.start, s.case.as_str()) < (h, case))
            .fold(0u64, |v, s| v.saturating_add(s.outstanding(h)));
        used.saturating_add(extra) <= value / 10
    }

    pub(super) fn checkpoints(&self, hist: &[Envelope], rpc: &Rpc, after: u32, end: u32) -> Vec<u32> {
        let mut v = eligibility_checkpoints(hist, rpc, after, end);
        for s in &self.slots {
            v.extend(s.release.into_iter().chain(s.credits.iter().map(|x| x.0))
                .filter(|h| *h > after && *h <= end));
        }
        v.sort_unstable();
        v.dedup();
        v
    }

    // Only valid draws can reserve. Earlier draws can change later lists, so re-evaluate
    // interleaved cases to a fixed point. Each pass fixes at least the earliest unsettled draw.
    pub(super) fn scan(hist: &[Envelope], rpc: &Rpc, current: &Alerted, roster: &Rostered,
        rc: Option<&crate::relock::RelockChain>) -> Option<Self> {
        let mut book = Self::default();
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
        if ids.is_empty() || (ids.len() == 1 && ids.contains(current.case_hex.as_str())) {
            return Some(book);
        }
        let mut cases = std::collections::BTreeMap::new();
        for e in hist {
            let Msg::Alert { case_id, .. } = &e.msg else { continue };
            if !ids.contains(case_id.as_str()) || *case_id == current.case_hex || cases.contains_key(case_id) { continue; }
            let Some(a) = crate::relock::decode_alert(e, rpc) else { continue };
            if a.oracle_key != current.oracle_key { continue; }
            if let Some(r) = pinned_roster(hist, &a, rpc) {
                cases.insert(case_id.clone(), (a, r));
            }
        }
        if cases.is_empty() { return Some(book); }
        for _ in 0..=count + 1 {
            let mut next = Self::default();
            for (a, r) in cases.values().map(|(a,r)| (a,r)).chain(std::iter::once((current, roster))) {
                if let Some(rp) = Replay::core_with_book(hist, a, r, rpc, rc, book.clone()) {
                    next.slots.extend(rp.book.slots.into_iter().filter(|s| s.case == a.case_hex));
                }
            }
            next.slots.sort_by_key(|s| (s.start, s.case.clone(), s.tier, s.who.clone()));
            if next == book { return Some(book); }
            book = next;
        }
        None
    }

    pub(super) fn record(&mut self, rp: &Replay, a: &Alerted, rpc: &Rpc) -> Vec<NoShowBill> {
        self.slots.retain(|s| s.case != rp.case);
        let amount = face(rp.base_fee, rp.flagger.is_some());
        let needed = rp.supplement_due(a, rpc).map(|x| review_round(x.0));
        let mut bills = vec![];
        for r in 0..4 {
            // A replacement that also misses keeps its predecessors in the same lane.
            let mut pending: Vec<Vec<usize>> = vec![];
            let mut confirmed = 0;
            for j in 0.. {
                let k = review_tier(r, j);
                let Some(t) = rp.reviews.get(&k) else { break };
                let close = t.commit_txid.as_ref().and_then(|id| rpc.tx_height(id))
                    .map(|h| h.saturating_add(a.template.dispute_blocks))
                    .filter(|h| *h <= rpc.height());
                let mut seats = t.seats.clone();
                seats.sort();
                let mut lanes = std::mem::take(&mut pending).into_iter();
                for w in seats {
                    let mut lane = lanes.next().unwrap_or_default();
                    let Some(b) = t.offers.get(&w) else { continue };
                    let start = t.seat_height.get(&w).copied().unwrap_or(0);
                    let idx = self.slots.len();
                    self.slots.push(Slot { case: rp.case.clone(), who: w.clone(), op: b.op,
                        start, tier: k, face: amount, release: None, bill: None, credits: vec![] });
                    let Some(h) = close else { continue };
                    confirmed = confirmed.max(h);
                    if t.reveals.iter().any(|x| x.0 == w) {
                        self.slots[idx].release = Some(h);
                        for i in lane {
                            let s = &mut self.slots[i];
                            let mut bill = NoShowBill { debtor: s.who.clone(), payee: w.clone(),
                                tier: k, amount, remaining: amount, due: confirmed.saturating_add(NO_SHOW_DUE_BLOCKS), paid: false,
                                payout: b.payout.clone() };
                            let record = crate::ledger::noshow_record(&bill.tag(&rp.case));
                            rpc.ledger(|l| {
                                for (tag, _, height, outputs) in &l.bill_outputs {
                                    if tag != &record || *height < confirmed { continue; }
                                    for (v, script) in outputs {
                                        if *script == b.payout {
                                            s.credits.push((*height, *v));
                                        }
                                    }
                                }
                            });
                            bill.remaining = s.outstanding(u32::MAX);
                            bill.paid = bill.remaining == 0;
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
                if needed != Some(r) && !rp.reviews.contains_key(&review_tier(r, j+1)) {
                    for i in pending.drain(..).flatten() { self.slots[i].release = Some(confirmed); }
                }
            }
        }
        bills
    }
}

impl Replay {
    pub fn eligible_reviewers(&self, hist: &[Envelope], rpc: &Rpc, h: u32,
        excluded: &std::collections::HashSet<String>) -> HashMap<String, Bond> {
        let mut all = review_eligible_at(hist, rpc, &self.oracle, h, excluded);
        let charge = face(self.base_fee, self.flagger.is_some());
        all.retain(|_, b| self.book.fits(&self.case, h, b.op, b.value, charge));
        all
    }
}

impl Replay {
    pub fn bill_holds(&self, op: &OutPoint, h: u32) -> bool {
        self.book.slots.iter().any(|s| s.op == *op && s.start <= h && s.outstanding(h) > 0)
    }

    pub fn bills_pending(&self) -> bool {
        self.book.slots.iter().any(|s| s.case == self.case && s.outstanding(self.bill_height) > 0)
    }

    // One holding spend for all claims against the same entry. Never advance the deadline of
    // a second bill merely because an earlier bill or a misconduct claim has matured.
    pub(super) fn bill_move(&self, op: OutPoint) -> Option<Vec<(u64, ScriptBuf)>> {
        self.book.payments(op, self.bill_height)
    }

    // Never authorize a second payment alongside a known wallet transfer. A message
    // alone is insufficient. Verify both the reference and the actual destination.
    pub(super) fn defer_in_flight(&mut self, hist: &[Envelope], rpc: &Rpc) {
        for s in &mut self.book.slots {
            let Some(bill) = s.bill.as_ref() else { continue };
            if bill.paid || self.bill_height <= bill.due { continue; }
            let record = crate::ledger::noshow_record(&bill.tag(&s.case));
            if hist.iter().any(|e| e.sender == bill.debtor && matches!(&e.msg,
                Msg::FeePaid { case_id, tier, txid } if *case_id == s.case && *tier == bill.tier
                    && rpc.bill_in_flight(txid, &record, &bill.payout, bill.remaining))) {
                // Keep the reservation but decline to move the holding this pass.
                s.bill = None;
            }
        }
    }

    pub fn pending_claims(&self, a: &Alerted, r: &Rostered) -> bool {
        self.misconduct_claims(a, r).iter().any(|(w, _)| {
            self.entries.get(w).is_some_and(|(b,_,_)| self.bill_move(b.op).is_none())
        })
    }
}

impl Book {
    fn payments(&self, op: OutPoint, height: u32) -> Option<Vec<(u64, ScriptBuf)>> {
        let mut payments = std::collections::BTreeMap::<ScriptBuf, u64>::new();
        for s in self.slots.iter().filter(|s| s.op == op && s.start <= height) {
            let owing = s.outstanding(height);
            if owing == 0 { continue; }
            let b = s.bill.as_ref()?;
            if height <= b.due { return None; }
            let sum = payments.entry(b.payout.clone()).or_default();
            *sum = sum.checked_add(owing)?;
        }
        Some(payments.into_iter().map(|(k,v)| (v,k)).collect())
    }

}

impl Replay {
    pub(super) fn debtor_names(&self) -> Vec<String> {
        self.noshow_bills.iter().filter(|b| !b.paid && self.bill_height > b.due)
            .map(|b| b.debtor.clone()).collect()
    }
}

// vout 0 stays the review input whenever there is a misconduct distribution.
// Nothing left over goes to the replacement or to the case, even as dust.
fn split(value: u64, claim: u64, seizure: &ScriptBuf, holding: ScriptBuf,
    mut pay: Vec<(u64, ScriptBuf)>) -> Option<(Vec<(u64, ScriptBuf)>, u64)> {
    let total = pay.iter().try_fold(0u64, |v, x| v.checked_add(x.0))?;
    if total > value / 10 { return None; }
    let rest = value - total;
    let paid = claim.min(rest);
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

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn deadline_late_credit_and_takeover() {
        let op = OutPoint::null();
        let payout = ScriptBuf::from_bytes(vec![81]);
        let bill = NoShowBill { debtor:"d".into(), payee:"p".into(), tier:101,
            amount:9000, remaining:9000, due:244, paid:false, payout:payout.clone() };
        let mut book = Book::default();
        book.slots.push(Slot { case:"c".into(), who:"d".into(), op, start:10, tier:100,
            face:9000, release:None, bill:Some(bill), credits:vec![] });
        assert!(book.payments(op,244).is_none());
        let plan = book.payments(op,245).unwrap();
        assert_eq!(plan,vec![(9000,payout.clone())]);
        let unsigned = |p: Vec<(u64, ScriptBuf)>| {
            let (outputs, _) = split(100000,0,&ScriptBuf::new(),ScriptBuf::new(),p).unwrap();
            txbuild::payout(op,&outputs)
        };
        let tx = unsigned(plan);
        assert_eq!(tx.compute_txid(), unsigned(book.clone().payments(op,245).unwrap()).compute_txid());
        book.slots[0].credits.push((246,2000));
        let revised = book.payments(op,246).unwrap();
        assert_eq!(revised,vec![(7000,payout)]);
        let tx2 = unsigned(revised);
        assert_eq!(tx.input[0].previous_output, tx2.input[0].previous_output);
        assert_ne!(tx.compute_txid(),tx2.compute_txid());
        book.slots[0].credits.push((247,7000));
        assert!(book.payments(op,247).unwrap().is_empty());
    }
    #[test]
    fn simultaneous_seats_and_release() {
        let op = OutPoint::null();
        let mut b = Book::default();
        assert_eq!((face(1000,true), face(1000,false)), (9000,3000));
        b.slots.push(Slot { case:"a".into(), who:"w".into(), op, start:10, tier:100,
            face:9000, release:Some(20), bill:None, credits:vec![] });
        assert!(b.fits("a",10,op,100000,9000));
        assert!(!b.fits("b",10,op,100000,9000));
        assert!(b.fits("b",20,op,100000,9000));
        b.slots[0].release = None;
        b.slots[0].credits = vec![(22,8000)];
        assert!(!b.fits("b",21,op,100000,9000));
        assert!(b.fits("b",22,op,100000,9000));
    }
    #[test]
    fn holding_pays_only_balance_before_misconduct() {
        let s = |i| ScriptBuf::from_bytes(vec![i]);
        let bill = vec![(7000,s(1))];
        assert_eq!(split(100000,0,&s(2),s(3),bill.clone()), Some((vec![(7000,s(1)),(93000,s(3))],0)));
        assert_eq!(split(100000,100000,&s(2),s(3),bill.clone()), Some((vec![(93000,s(2)),(7000,s(1))],93000)));
        assert_eq!(split(100000,40000,&s(2),s(3),bill), Some((vec![(40000,s(2)),(7000,s(1)),(53000,s(3))],40000)));
        assert!(split(100000,0,&s(2),s(3),vec![(10001,s(1))]).is_none());
    }
}

#[cfg(test)]
#[test]
#[ignore = "requires an isolated funded Bitcoin Core regtest wallet"]
fn entry_and_replacement_regtest() {
    use crate::node::xo;
    use bitaid_core::oracle::{random_scalar, sign_bip340};
    let rpc = Rpc::from_env();
    assert!(rpc.is_regtest());
    let (operator, pool, cold) = (random_scalar(), random_scalar(), random_scalar());
    let oracle = xo(&pool);
    let committee: Vec<_> = (0..9).map(|_| random_scalar()).collect();
    let holders: Vec<_> = committee.iter().map(xo).collect();
    let (tree, _) = holding_tree_with(&oracle, None, &holders, &xo(&cold)).unwrap();
    let payee = rpc.new_spk().unwrap();
    let case = rpc.new_spk().unwrap();
    let value = 1_000_000;
    // Keep a tag-bearing wallet payment separate from an unrelated payment to the same script.
    let tag = format!("test-{}", rand::random::<u64>());
    let (hex, id) = rpc.prepare_bill_payment(&[(payee.clone(), 2000)], Some(&tag)).unwrap();
    rpc.broadcast_hex(&hex).unwrap();
    rpc.mine(1).unwrap();
    rpc.sync();
    rpc.ledger(|l| assert!(l.bill_outputs.iter().any(|(record,tx,_,outputs)|
        *tx == id && record == &crate::ledger::noshow_record(&tag)
            && outputs.contains(&(2000,payee.clone())))));

    for claim in [0, value] {
        let mut b = Bond::single(OutPoint::null(), value, xo(&operator), xo(&cold), 12960, rpc.new_spk().unwrap());
        b.op = rpc.fund(&b.tree(&oracle).script_pubkey(), value).unwrap();
        rpc.mine(1).unwrap();
        let (mut parent, digest) = b.entry_seizure(&oracle, None, &holders).unwrap();
        let pre = hex::encode(sign_bip340(&operator, &digest));
        assert!(b.witness_from_pre(&oracle, &mut parent, &pre, &sign_bip340(&pool, &digest)));
        rpc.package(&parent).unwrap();
        rpc.mine(1).unwrap();
        let balance = if claim == 0 { 9000 - 2000 } else { 9000 };
        let build = || move_from_holding(&tree, &parent, value, claim, &case,
            vec![(balance, payee.clone())]).unwrap();
        let (mut mv, d, paid) = build();
        assert_eq!(paid, claim.min(value - balance));
        let signatures = committee.iter().take(5).map(|key| (xo(key), sign_bip340(key,&d).to_vec())).collect();
        holding_witness(&oracle,None,&holders,&xo(&cold),&mut mv,&sign_bip340(&pool,&d),&signatures).unwrap();
        rpc.package(&mv).unwrap();
        rpc.mine(1).unwrap();
        let replayed = build().0.compute_txid();
        assert_eq!(replayed, mv.compute_txid());
        assert!(rpc.confirmations(&replayed) > 0);
        assert_eq!(rpc.paid_to(&replayed.to_string(), &payee), balance);
        let rest = if claim == 0 { tree.script_pubkey() } else { case.clone() };
        assert_eq!(rpc.paid_to(&replayed.to_string(), &rest), value - balance);
        assert!(rpc.confirmed_utxo(&OutPoint::new(parent.compute_txid(),0)).is_none());
    }
}
