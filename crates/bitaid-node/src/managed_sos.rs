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
    until: u32,
}

impl Press {
    fn case(&self) -> String {
        let mut b = self.grant.to_vec();
        b.extend(self.nonce);
        hex::encode(tagged("Bitaid/test/regtest/sos-case/v1", &b))
    }

    fn id(&self) -> Id {
        let mut b = self.grant.to_vec();
        b.extend(self.nonce);
        b.extend(u64::from(self.cell).to_be_bytes());
        b.extend(self.place);
        b.extend(self.evidence);
        b.extend(self.until.to_be_bytes());
        tagged("Bitaid/test/regtest/sos-press/v1", &b)
    }
}

// Inputs from an assumed, complete, common replay at the activation height.
// A receipt is deliberately absent: it cannot establish any of these facts.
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
    if g.id() != p.grant || !(g.start <= view.height && view.height < p.until && p.until <= g.end) {
        return Err("wrong grant or inactive window".into());
    }
    if p.cell.resolution() != h3o::Resolution::Nine || p.place == [0; 32] {
        return Err("missing routing or place commitment".into());
    }
    check(g.device, p.id(), proof)?;
    let reg = wire::verify(&g.registration)?;
    let Msg::Registration { wallet_key, scoped_key, template, .. } = reg.msg else {
        return Err("expected registration".into());
    };
    let wallet = wire::xonly(&wallet_key).ok_or("wallet")?;
    check(wallet, g.id(), consent)?;
    if [wallet_key, scoped_key, reg.sender.clone()].contains(&g.device.to_string()) {
        return Err("device key must be separate".into());
    }
    // Project the authorized request into the existing economic checker. Never
    // represent this projection as a legacy wire envelope signed by the insurer.
    let msg = Msg::Alert {
        case_id: p.case(), cell: p.cell.to_string(), registration: wire::b64(&g.registration),
        template, pre_trigger: hex::encode(p.evidence), place: hex::encode(p.place), sent_ms: 0,
    };
    let a = Alerted::check(&reg.sender, &msg, |op| view.available.get(op).cloned(), &view.pool)?;
    if view.reserved.get(&a.funding) != Some(&p.grant) {
        return Err("no matching exclusive reservation".into());
    }
    // §3.6 provisional >60 days, Bitcoin blocks. The actual draw, capacity,
    // staleness and complete-history checks must precede this in a live node.
    if !view.exit_checked || a.stall.is_none() || a.template.max_signers > 5
        || a.fallback_height.saturating_sub(view.height) <= 60 * 144 {
        return Err("independent settlement unavailable".into());
    }
    Ok(Candidate { alert: a, request: p.id() })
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
    let (insurer, wallet, scoped) = (key(1), key(2), key(3));
    let hex = |n| pk(&key(n)).to_string();
    let pool = case::pool_id_full(&hex(4), &hex(5), &hex(6));
    let fallback_height = 30_000;
    let funding: OutPoint = format!("{}:0", "ab".repeat(32)).parse().unwrap();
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
            identity: format!("{}:0", "cd".repeat(32)), output_index: 0, committee,
        }),
    });
    let grant = Grant { registration, device: pk(&key(7)), start: 100, end: 25_000 };
    let view = View { height: 101, pool, available: BTreeMap::from([(funding, (1_000_000, spk))]),
        reserved: BTreeMap::from([(funding, grant.id())]), exit_checked: true };
    let consent = sign(&wallet, grant.id());
    (grant, consent, view)
}

fn press(g: &Grant) -> Press {
    let mut p = Press {
        grant: g.id(), nonce: [8; 32],
        cell: h3o::LatLng::new(40.0, -3.0).unwrap().to_cell(h3o::Resolution::Nine),
        place: [0; 32], evidence: [0; 32], until: 104,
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
        v.height = 30_000 - 60 * 144;
        p.until = v.height + 1;
        assert!(!valid(&v, &p));
        v.height -= 1;
        assert!(valid(&v, &p));
        v.height = 101;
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
