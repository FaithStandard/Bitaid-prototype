//! Experimental one-pool admission batch. Supply the pre-batch live exposure,
// including ordinary unsigned exits, and the complete set of same-height grants.
// No reservation is advertised until the batch has a common replay result.
use super::*;

struct Pool {
    pool_id: String,
    smallest_group: u64,
    live: BTreeMap<OutPoint, u64>,
    occupied: BTreeMap<OutPoint, Id>,
}

impl Pool {
    fn admit(&mut self, view: &View, grants: &[(&Grant, &Signature)]) -> Result<(), String> {
        if view.pool != self.pool_id || !view.exit_checked {
            return Err("unverified pool snapshot".into());
        }
        if self.occupied.keys().any(|op| !self.live.contains_key(op)) {
            return Err("reserved output absent from pool history".into());
        }
        let mut used = self.live.values().try_fold(0u64, |sum, n| sum.checked_add(*n))
            .ok_or("pool exposure overflow")?;
        if used > self.smallest_group { return Err("existing exposure exceeds capacity".into()); }
        let mut batch = grants.to_vec();
        batch.sort_by_key(|(g, _)| g.id());
        for (g, consent) in batch {
            if view.height >= g.start { continue; }
            let Ok(a) = backing(g, consent, view, None) else { continue };
            if self.occupied.contains_key(&a.funding) || a.funding_value > self.smallest_group / 4 {
                continue;
            }
            // An unassigned draw already counted under this key consumes no
            // additional capacity. A busy ordinary case must be in occupied.
            if let Some(value) = self.live.get(&a.funding) {
                if *value != a.funding_value { continue; }
            } else {
                let Some(next) = used.checked_add(a.funding_value) else { continue };
                if next > self.smallest_group { continue; }
                used = next;
                self.live.insert(a.funding, a.funding_value);
            }
            self.occupied.insert(a.funding, g.id());
        }
        Ok(())
    }
}

#[test]
fn two_customers_one_remaining_slot() {
    let (a, sa, mut view) = enroll(true);
    let (b, sb, other) = enroll_at(true, 0x12);
    let op_a = clean(&view).op;
    let op_b = clean(&other).op;
    assert_ne!(op_a, op_b);
    view.height = 99;
    view.available.extend(other.available);
    view.reserved.clear();
    let pool = || Pool {
        pool_id: view.pool.clone(),
        smallest_group: 4_000_000,
        live: BTreeMap::from([(OutPoint::null(), 3_000_000)]),
        occupied: BTreeMap::new(),
    };
    let mut left = pool();
    let mut right = pool();
    left.admit(&view, &[(&a, &sa), (&b, &sb), (&a, &sa)]).unwrap();
    right.admit(&view, &[(&b, &sb), (&a, &sa)]).unwrap();
    assert_eq!(left.live, right.live);
    assert_eq!(left.occupied, right.occupied);
    let (win, lose) = if a.id() < b.id() { (op_a, op_b) } else { (op_b, op_a) };
    assert_eq!(left.occupied, BTreeMap::from([(win, a.id().min(b.id()))]));
    // Independent carriers have copies of both grants. Only the exact
    // allocation from the completed batch may pass through to activation.
    let cache = BTreeMap::from([(a.id(), (a.clone(), sa)), (b.id(), (b.clone(), sb))]);
    let mut at_press = view.clone();
    at_press.height = 101;
    at_press.reserved.clone_from(&right.occupied);
    for (g, device, op) in [(&a, 7, op_a), (&b, 8, op_b)] {
        let bytes = press(g).frame(&key(device));
        let result = codec::receive(&bytes, &cache, &at_press);
        assert_eq!(result.is_some(), op == win);
        if let Some(candidate) = result {
            let (request, proof) = codec::decode(&bytes).unwrap();
            let snap = Snapshot {
                op, complete: true, signing_fence: false,
                smallest_group: left.smallest_group, live: left.live.clone(),
            };
            let enrollment = (99, Event::Reserve(g, &cache[&g.id()].1));
            let activation = (101, Event::Activate(&request, &proof));
            let history = [activation, enrollment, activation];
            assert_eq!(snap.replay(&at_press, &history), State::Activated(candidate.request));
            let mut expired = at_press.clone();
            expired.height = g.end + 3;
            assert!(!snap.release(g, &expired, &history));
            let mut invalidated = history.to_vec();
            invalidated.push((100, Event::Authorized));
            assert_eq!(snap.replay(&at_press, &invalidated), State::Unavailable);
        }
    }
    // Replaying both cannot count the same A twice or displace the winner.
    left.admit(&view, &[(&b, &sb), (&a, &sa)]).unwrap();
    assert_eq!(left.live.values().sum::<u64>(), 4_000_000);
    assert!(!left.occupied.contains_key(&lose));
    // Freeing unrelated capacity lets the other client enroll later.
    left.live.remove(&OutPoint::null());
    left.admit(&view, &[(&a, &sa), (&b, &sb)]).unwrap();
    assert_eq!(left.occupied.len(), 2);

    let mut precharged = pool();
    precharged.live.insert(op_b, 1_000_000);
    precharged.admit(&view, &[(&a, &sa), (&b, &sb)]).unwrap();
    assert_eq!(precharged.occupied, BTreeMap::from([(op_b, b.id())]));
    let mut busy = pool();
    busy.live.insert(op_a, 1_000_000);
    busy.occupied.insert(op_a, [5; 32]);
    busy.admit(&view, &[(&a, &sa)]).unwrap();
    assert_eq!(busy.occupied[&op_a], [5; 32]);
    busy.live.insert(op_b, u64::MAX);
    assert!(busy.admit(&view, &[(&b, &sb)]).is_err());
    assert!(!busy.occupied.contains_key(&op_b));
}
