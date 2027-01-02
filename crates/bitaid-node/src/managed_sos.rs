//! Offline design experiment only. No live message handler or transaction signer.
//! See design/managed-sos.md for the assumptions behind the supplied chain view.
use crate::{case::{self, Alerted}, stall_live, wire::{self, Msg}};
use bitaid_core::hashes::{sha256, tagged};
use bitcoin::{OutPoint, ScriptBuf, secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey, schnorr::Signature}};
use std::collections::BTreeMap;

type Id = [u8; 32];

fn key(n: u8) -> Keypair {
    Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[n; 32]).unwrap())
}

fn pk(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn sign(k: &Keypair, d: Id) -> Signature {
    Secp256k1::new().sign_schnorr_no_aux_rand(&Message::from_digest(d), k)
}

fn check(k: XOnlyPublicKey, d: Id, sig: &Signature) -> Result<(), String> {
    Secp256k1::verification_only().verify_schnorr(sig, &Message::from_digest(d), &k)
        .map_err(|_| "invalid signature".into())
}

// One exclusive slot. The wallet opts into automatic activation at enrollment.
// Neither bearer access to a registration nor the insurer's transport key is enough.
#[derive(Clone)]
struct Grant {
    registration: Vec<u8>,
    device: XOnlyPublicKey,
    start: u32,
    end: u32,
}

impl Grant {
    fn id(&self) -> Id {
        let mut b = sha256(&self.registration).to_vec();
        b.extend(self.device.serialize());
        b.extend(self.start.to_be_bytes());
        b.extend(self.end.to_be_bytes());
        tagged("Bitaid/test/regtest/managed-sos/auto/v1", &b)
    }
}

// The phone needs a grant digest, not a transaction, template or wallet.
#[derive(Clone)]
struct Press {
    grant: Id,
    nonce: Id,
    cell: h3o::CellIndex,
    place: Id,
    evidence: Id,
    reference: u32,
    until: u32,
}

impl Press {
    fn case(&self) -> String {
        let mut b = self.grant.to_vec();
        b.extend(self.nonce);
        hex::encode(tagged("Bitaid/test/regtest/sos-case/v1", &b))
    }
}

mod codec;
mod capacity;

// Inputs from an assumed, complete, common replay at the activation height.
// A receipt is deliberately absent: it cannot establish any of these facts.
#[derive(Clone)]
struct View {
    height: u32,
    pool: String,
    available: BTreeMap<OutPoint, (u64, ScriptBuf)>,
    reserved: BTreeMap<OutPoint, Id>,
    exit_checked: bool,
}

struct Candidate {
    alert: Alerted,
    request: Id,
}

fn validate(g: &Grant, consent: &Signature, p: &Press, proof: &Signature, view: &View)
    -> Result<Candidate, String>
{
    if g.id() != p.grant || !(g.start <= p.reference && p.reference <= view.height
        && view.height < p.until && p.until <= g.end && p.until - p.reference <= 3) {
        return Err("wrong grant or inactive window".into());
    }
    if p.cell.resolution() != h3o::Resolution::Nine || p.place == [0; 32] {
        return Err("missing routing or place commitment".into());
    }
    check(g.device, p.id(), proof)?;
    let a = backing(g, consent, view, Some(p))?;
    if view.reserved.get(&a.funding) != Some(&p.grant) {
        return Err("no matching exclusive reservation".into());
    }
    Ok(Candidate { alert: a, request: p.id() })
}

// Reuse the registration and output checks without creating an event at enrollment.
fn backing(g: &Grant, consent: &Signature, view: &View, request: Option<&Press>)
    -> Result<Alerted, String>
{
    let reg = wire::verify(&g.registration)?;
    let Msg::Registration { wallet_key, scoped_key, oracle_key, preferred_key, attest_key, template, stall, .. } = reg.msg else {
        return Err("expected registration".into());
    };
    let wallet = wire::xonly(&wallet_key).ok_or("wallet")?;
    check(wallet, g.id(), consent)?;
    if [wallet_key, scoped_key, oracle_key, preferred_key, attest_key, reg.sender.clone()]
        .iter().chain(stall.iter().flat_map(|s| s.committee.iter()))
        .any(|k| wire::xonly(k) == Some(g.device)) {
        return Err("device key must be separate".into());
    }
    // Project the authorized request into the existing economic checker. Never
    // represent this projection as a legacy wire envelope signed by the insurer.
    let probe = press(g); // fixed well-formed fields for the economic checker only
    let p = request.unwrap_or(&probe);
    let msg = Msg::Alert {
        case_id: p.case(), cell: p.cell.to_string(), registration: wire::b64(&g.registration),
        template, pre_trigger: hex::encode(p.evidence), place: hex::encode(p.place), sent_ms: 0,
    };
    let a = Alerted::check(&reg.sender, &msg, |op| view.available.get(op).cloned(), &view.pool)?;
    // §3.6 provisional >60 days, Bitcoin blocks. The actual draw, capacity,
    // staleness and complete-history checks must precede this in a live node.
    if !view.exit_checked || a.stall.is_none() || a.template.max_signers > 5
        || g.start >= g.end || a.fallback_height.saturating_sub(g.end - 1) <= 60 * 144
        || a.fallback_height.saturating_sub(view.height) <= 60 * 144 {
        return Err("independent settlement unavailable".into());
    }
    Ok(a)
}

#[derive(Debug, PartialEq)]
enum Admission { New, Repeat, Conflict }

// Local idempotence only. Supply candidates in canonical replay order.
#[derive(Default)]
struct Book(BTreeMap<OutPoint, Id>);

impl Book {
    fn apply(&mut self, c: &Candidate) -> Admission {
        match self.0.get(&c.alert.funding) {
            Some(id) if id == &c.request => Admission::Repeat,
            Some(_) => Admission::Conflict,
            None => {
                self.0.insert(c.alert.funding, c.request);
                Admission::New
            }
        }
    }
}

fn enroll(exit: bool) -> (Grant, Signature, View) {
    enroll_at(exit, 0xab)
}

fn enroll_at(exit: bool, seed: u8) -> (Grant, Signature, View) {
    let (insurer, wallet, scoped) = (key(1), key(2), key(3));
    let hex = |n| pk(&key(n)).to_string();
    let pool = case::pool_id_full(&hex(4), &hex(5), &hex(6));
    let fallback_height = 30_000;
    let funding: OutPoint = format!("{}:0", hex::encode([seed; 32])).parse().unwrap();
    let x = bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &[7; 32]).unwrap();
    let template = wire::Template {
        pots: [100_000, 600_000, 300_000], intervener_pct: 70, good_faith_pct: 50,
        max_signers: 4, joining_window: 60, dispute_blocks: 288, arb_fee: 20_000,
        refund_delay: 12_000, refund_xpub: bitcoin::bip32::Xpub::from_priv(&Secp256k1::new(), &x).to_string(),
        commit_blocks: 1008, reveal_blocks: 144, review_delay: 1, review_pct: None,
        min_labor_score: 0, stepdown_if_unfilled: true, endpoint_blocks: 144,
        service_offer: None, seat_classes: vec![],
        stall: exit.then_some(wire::StallTerms { sign_blocks: stall_live::SIGN_BLOCKS }),
    };
    let committee: Vec<_> = (11..16).map(hex).collect();
    let spk = if exit {
        stall_live::a_tree(&hex(2), &hex(3), &hex(4), &hex(6), fallback_height, &committee).unwrap().script_pubkey()
    } else {
        bitaid_core::outputs::funding(&Secp256k1::verification_only(), &pk(&wallet), &pk(&scoped), &pk(&key(4)), fallback_height).script_pubkey()
    };
    let d = case::registration_digest(&hex(3), &template, &funding.to_string());
    let registration = wire::sign(&insurer, 99, Msg::Registration {
        funding: funding.to_string(), funding_value: 1_000_000, wallet_key: hex(2),
        scoped_key: hex(3), oracle_key: hex(4), attest_key: hex(5), preferred_key: hex(6),
        fallback_height, template, wallet_sig: sign(&wallet, d).to_string(),
        stall: exit.then_some(stall_live::StallReg {
            identity: format!("{}:0", hex::encode([seed ^ 0x66; 32])), output_index: 0, committee,
        }),
    });
    let grant = Grant { registration, device: pk(&key(if seed == 0xab { 7 } else { 8 })), start: 100, end: 21_000 };
    let view = View { height: 101, pool, available: BTreeMap::from([(funding, (1_000_000, spk))]),
        reserved: BTreeMap::from([(funding, grant.id())]), exit_checked: true };
    let consent = sign(&wallet, grant.id());
    (grant, consent, view)
}

fn press(g: &Grant) -> Press {
    let mut p = Press {
        grant: g.id(), nonce: [8; 32],
        cell: h3o::LatLng::new(40.0, -3.0).unwrap().to_cell(h3o::Resolution::Nine),
        place: [0; 32], evidence: [0; 32], reference: 101, until: 104,
    };
    p.place = hex::decode(case::place_commitment(&p.case(), 40.0, -3.0, "test-salt")).unwrap().try_into().unwrap();
    p
}

#[test]
fn silent_insurer_dual_delivery_and_private_location() {
    let (g, consent, view) = enroll(true);
    // No insurer signing operation after enrollment.
    let p = press(&g);
    let phone = key(7);
    let proof = sign(&phone, p.id());
    let a = validate(&g, &consent, &p, &proof, &view).unwrap();
    let b = validate(&g, &consent, &p, &proof, &view).unwrap();
    let mut book = Book::default();
    assert_eq!(book.apply(&a), Admission::New);
    assert_eq!(book.apply(&b), Admission::Repeat);
    assert_eq!(a.alert.caller, pk(&key(1)).to_string());
    assert_eq!(a.alert.funding_value, 1_000_000);
    assert_eq!(a.alert.template.pots, [100_000, 600_000, 300_000]);
    let responder = key(9);
    let sealed = hex::encode(wire::seal(&phone, &pk(&responder), format!("{}/place", p.case()).as_bytes(),
        br#"{"lat":"40.000000","lon":"-3.000000","salt":"test-salt"}"#));
    let open = |k| crate::node::open_place(k, &g.device.to_string(), &p.case(), &sealed, &a.alert.place);
    assert_eq!(open(&responder), Some((40.0, -3.0)));
    assert_eq!(open(&key(10)), None);
    let mut other = p.clone();
    other.evidence = [9; 32];
    let conflict = validate(&g, &consent, &other, &sign(&phone, other.id()), &view).unwrap();
    assert_eq!(book.apply(&conflict), Admission::Conflict);
    assert_eq!(book.apply(&a), Admission::Repeat);
}

#[test]
fn wallet_and_phone_authority_are_both_required() {
    let (g, consent, view) = enroll(true);
    let p = press(&g);
    let proof = sign(&key(7), p.id());
    assert!(validate(&g, &sign(&key(1), g.id()), &p, &proof, &view).is_err());
    assert!(validate(&g, &consent, &p, &sign(&key(9), p.id()), &view).is_err());
    for mutate in [
        (|r: &mut Press| r.evidence = [4; 32]) as fn(&mut Press),
        |r| r.nonce = [0; 32],
        |r| r.until += 1,
        |r| r.cell = h3o::LatLng::new(45.0, 5.0).unwrap().to_cell(h3o::Resolution::Nine),
        |r| r.place = [1; 32],
    ] {
        let mut changed = p.clone();
        mutate(&mut changed);
        assert!(validate(&g, &consent, &changed, &proof, &view).is_err());
    }
    let mut changed = g.clone();
    changed.end += 1;
    let mut v = view;
    *v.reserved.values_mut().next().unwrap() = changed.id();
    let r = press(&changed);
    assert!(validate(&changed, &consent, &r, &sign(&key(7), r.id()), &v).is_err());
}

#[test]
fn no_fallback_on_stale_or_unbacked_cover() {
    for exit in [true, false] {
        let (g, consent, mut v) = enroll(exit);
        let mut p = press(&g);
        let valid = |v: &View, p: &Press| validate(&g, &consent, p, &sign(&key(7), p.id()), v).is_ok();
        assert_eq!(valid(&v, &p), exit);
        if !exit { continue; }
        v.height = 99;
        assert!(!valid(&v, &p));
        v.height = p.until;
        assert!(!valid(&v, &p));
        v.height = g.end;
        p.reference = v.height;
        p.until = v.height + 1;
        assert!(!valid(&v, &p));
        v.height -= 1;
        p.reference = v.height;
        p.until = g.end;
        assert!(valid(&v, &p));
        v.height = 101;
        p.reference = 101;
        p.until = 104;
        v.exit_checked = false;
        assert!(!valid(&v, &p));
        v.exit_checked = true;
        let reserved = std::mem::take(&mut v.reserved);
        assert!(!valid(&v, &p));
        v.reserved = reserved;
        let (amount, _) = v.available.values_mut().next().unwrap();
        *amount -= 1;
        assert!(!valid(&v, &p));
        let (amount, script) = v.available.values_mut().next().unwrap();
        *amount += 1;
        *script = ScriptBuf::new();
        assert!(!valid(&v, &p));
        v.available.clear();
        assert!(!valid(&v, &p));
    }
}


// One A, one common snapshot. Other events are assumed authenticated and
// scoped to A upstream. A request is distinct from an issued authorization.
#[derive(Clone, Copy)]
enum Event<'a> {
    Authorized, Withdraw, Relock, Ordinary(Id),
    Reserve(&'a Grant, &'a Signature),
    Activate(&'a Press, &'a Signature),
}

impl Event<'_> {
    fn order(&self) -> (u8, Id) {
        match self {
            Self::Authorized => (0, [0; 32]),
            Self::Withdraw => (0, [1; 32]),
            Self::Relock => (0, [2; 32]),
            Self::Reserve(g, _) => (1, g.id()),
            Self::Ordinary(id) => (2, *id),
            Self::Activate(p, _) => (2, p.id()),
        }
    }
}

#[derive(Debug, PartialEq, Eq)]
enum State { Idle, Held(Id), Activated(Id), Unavailable }

// A durable signing decision must survive loss of its anchor. Rebuild the
// reversible part from the selected branch, never from delivery order.
struct Snapshot {
    op: OutPoint,
    complete: bool,
    signing_fence: bool,
    smallest_group: u64,
    live: BTreeMap<OutPoint, u64>,
}

impl Snapshot {
    fn room(&self, value: u64) -> bool {
        if value > self.smallest_group / 4 { return false; }
        let mut all = self.live.clone();
        if let Some(old) = all.insert(self.op, value) {
            if old != value { return false; }
        }
        all.values().try_fold(0u64, |sum, n| sum.checked_add(*n))
            .is_some_and(|sum| sum <= self.smallest_group)
    }

    fn replay(&self, tip: &View, events: &[(u32, Event<'_>)]) -> State {
        if !self.complete || self.signing_fence || !tip.available.contains_key(&self.op)
            || events.iter().any(|(h, e)| *h <= tip.height && matches!(e, Event::Authorized)) {
            return State::Unavailable;
        }
        let mut history = events.to_vec();
        history.sort_by_key(|(h, event)| (*h, event.order()));
        let mut view = tip.clone();
        view.reserved.clear();
        let mut held = None;
        for (height, event) in history {
            if height > tip.height { break; }
            view.height = height;
            match event {
                Event::Authorized => return State::Unavailable,
                Event::Withdraw | Event::Relock | Event::Ordinary(_) => {
                    // Without a reservation defer to ordinary eligibility. While
                    // held reject before recording a freeze or issuing a share.
                    if held.is_none() { return State::Unavailable; }
                }
                Event::Reserve(g, sig) if held.is_none() && height < g.start => {
                    let Ok(a) = backing(g, sig, &view, None) else { continue };
                    if a.funding != self.op || !self.room(a.funding_value) { continue; }
                    view.reserved.insert(self.op, g.id());
                    held = Some((g, sig));
                }
                Event::Reserve(..) => (),
                Event::Activate(p, sig) => {
                    let Some((g, consent)) = held else { continue };
                    if let Ok(c) = validate(g, consent, p, sig, &view) {
                        return State::Activated(c.request);
                    }
                }
            }
        }
        match held {
            Some((g, _)) => State::Held(g.id()),
            None => State::Idle,
        }
    }

    fn release(&self, g: &Grant, tip: &View, events: &[(u32, Event<'_>)]) -> bool {
        // Three blocks is a fixture reconciliation delay, not finality.
        g.end.checked_add(3).is_some_and(|h| tip.height >= h)
            && self.replay(tip, events) == State::Held(g.id())
    }
}

fn clean(view: &View) -> Snapshot {
    Snapshot {
        op: *view.available.keys().next().unwrap(), complete: true, signing_fence: false,
        smallest_group: 4_000_000, live: BTreeMap::new(),
    }
}

// Positive control with a single unused grant.
fn unused_release_allowed(g: &Grant, consent: &Signature, view: &View) -> bool {
    if view.available.len() != 1 { return false; }
    clean(view).release(g, view, &[(99, Event::Reserve(g, consent))])
}

#[cfg(unix)]
mod guard;
#[cfg(unix)]
mod withdrawal;

#[test]
fn reservation_survives_silence_replay_and_competing_requests() {
    use Event::*;
    let (g, sig, mut v) = enroll(true);
    let snap = clean(&v);
    let reserve = (99, Reserve(&g, &sig));
    let mut history = vec![reserve, (100, Withdraw), (101, Relock), (101, Ordinary([8; 32]))];
    assert_eq!(snap.replay(&v, &history), State::Held(g.id()));
    for e in [Withdraw, Relock, Authorized] {
        assert_eq!(snap.replay(&v, &[reserve, (99, e)]), State::Unavailable);
    }
    let p = press(&g);
    let mut other = p.clone();
    other.nonce = [1; 32];
    let a = sign(&key(7), p.id());
    let b = sign(&key(7), other.id());
    history.extend([(101, Activate(&p, &a)), (101, Activate(&other, &b)), (101, Activate(&p, &a))]);
    let expected = State::Activated(p.id().min(other.id()));
    for _ in 0..history.len() {
        assert_eq!(snap.replay(&v, &history), expected);
        history.rotate_left(1);
    }
    history.reverse();
    v.height = g.end + 3;
    assert_eq!(snap.replay(&v, &history), expected);
    assert!(!snap.release(&g, &v, &history));
    assert!(snap.release(&g, &v, &[reserve]));
    v.height -= 1;
    assert!(!snap.release(&g, &v, &[reserve]));
}

#[test]
fn conflicting_grants_and_incomplete_reorgs() {
    use Event::*;
    let (g, sig, mut v) = enroll(true);
    let mut snap = clean(&v);
    let mut other = g.clone();
    other.device = pk(&key(8));
    let second = sign(&key(2), other.id());
    let events = [(99, Reserve(&g, &sig)), (99, Reserve(&other, &second))];
    for h in [events, [events[1], events[0]]] {
        assert_eq!(snap.replay(&v, &h), State::Held(g.id().min(other.id())));
    }
    assert_eq!(snap.replay(&v, &[(99, Reserve(&other, &sig))]), State::Idle);
    v.height = g.end + 3;
    snap.complete = false;
    assert!(!snap.release(&g, &v, &events[..1]));
    snap.complete = true;
    snap.signing_fence = true;
    assert_eq!(snap.replay(&v, &events), State::Unavailable);
    snap.signing_fence = false;
    assert_eq!(snap.replay(&v, &[]), State::Idle);
    v.available.clear();
    assert_eq!(snap.replay(&v, &events), State::Unavailable);
}

#[test]
fn economics_and_freshness_boundaries() {
    let (mut g, _, v) = enroll(true);
    let mut snap = clean(&v);
    snap.live.insert(snap.op, 1_000_000);
    snap.live.insert(OutPoint::null(), 3_000_000);
    assert!(snap.room(1_000_000));
    assert!(!snap.room(1_000_001));
    for n in [3_000_001, u64::MAX] {
        snap.live.insert(OutPoint::null(), n);
        assert!(!snap.room(1_000_000));
    }
    for end in [100, 21_360, 21_361] {
        g.end = end;
        let sig = sign(&key(2), g.id());
        assert_eq!(backing(&g, &sig, &v, None).is_ok(), end == 21_360);
    }
    for n in [1, 2, 3, 4, 5, 6, 11] {
        let (mut bad, _, view) = enroll(true);
        bad.device = pk(&key(n));
        assert!(backing(&bad, &sign(&key(2), bad.id()), &view, None).is_err());
    }
    let (g, sig, mut v) = enroll(true);
    // Re-signing a registration can change its envelope hash. Never carry a
    // reservation from a different grant into the freshness checks.
    let mut stale = v.clone();
    stale.reserved.insert(snap.op, [3; 32]);
    let p = press(&g);
    assert!(validate(&g, &sig, &p, &sign(&key(7), p.id()), &stale).is_err());
    for (reference, until, at, ok) in [(101,104,103,true), (101,105,101,false),
        (102,104,101,false), (101,104,104,false), (99,102,100,false)] {
        let mut p = press(&g);
        p.reference = reference;
        p.until = until;
        v.height = at;
        assert_eq!(validate(&g, &sig, &p, &sign(&key(7), p.id()), &v).is_ok(), ok);
    }
}
