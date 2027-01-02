//! Experimental regtest-only SOS request. The wallet grant is retrieved by
//! digest from independent caches. No public address or carrier identity.
use super::*;

const MAGIC: &[u8; 4] = b"SRG1";
const BODY: usize = 32 + 32 + 8 + 32 + 32 + 4 + 4;
const LEN: usize = MAGIC.len() + BODY + 64;

impl Press {
    fn body(&self) -> [u8; BODY] {
        let mut b = [0; BODY];
        b[..32].copy_from_slice(&self.grant);
        b[32..64].copy_from_slice(&self.nonce);
        b[64..72].copy_from_slice(&u64::from(self.cell).to_be_bytes());
        b[72..104].copy_from_slice(&self.place);
        b[104..136].copy_from_slice(&self.evidence);
        b[136..140].copy_from_slice(&self.reference.to_be_bytes());
        b[140..].copy_from_slice(&self.until.to_be_bytes());
        b
    }

    pub(super) fn id(&self) -> Id {
        tagged("Bitaid/test/regtest/sos-press/v1", &self.body())
    }

    pub(super) fn frame(&self, device: &Keypair) -> [u8; LEN] {
        let mut frame = [0; LEN];
        frame[..4].copy_from_slice(MAGIC);
        frame[4..4 + BODY].copy_from_slice(&self.body());
        frame[4 + BODY..].copy_from_slice(&sign(device, self.id()).serialize());
        frame
    }
}

// Fix the length before any indexing. Version and chain are also committed
// by the signature domain. No parser fallback into legacy Msg::Alert.
pub(super) fn decode(frame: &[u8]) -> Option<(Press, Signature)> {
    if frame.len() != LEN || &frame[..4] != MAGIC { return None; }
    let b = &frame[4..4 + BODY];
    let request = Press {
        grant: b[..32].try_into().ok()?,
        nonce: b[32..64].try_into().ok()?,
        cell: h3o::CellIndex::try_from(u64::from_be_bytes(b[64..72].try_into().ok()?)).ok()?,
        place: b[72..104].try_into().ok()?,
        evidence: b[104..136].try_into().ok()?,
        reference: u32::from_be_bytes(b[136..140].try_into().ok()?),
        until: u32::from_be_bytes(b[140..].try_into().ok()?),
    };
    Some((request, Signature::from_slice(&frame[4 + BODY..]).ok()?))
}

pub(super) fn receive(frame: &[u8], cache: &BTreeMap<Id, (Grant, Signature)>, view: &View) -> Option<Candidate> {
    let (p, proof) = decode(frame)?;
    let (g, consent) = cache.get(&p.grant)?;
    validate(g, consent, &p, &proof, view).ok()
}

#[test]
fn independent_gateway_can_use_identical_212_byte_request() {
    let (g, sig, mut view) = enroll(true);
    let p = press(&g);
    let frame = p.frame(&key(7));
    assert_eq!(frame.len(), 212);
    assert!(wire::verify(&frame).is_err());
    let mut cache = BTreeMap::new();
    assert!(receive(&frame, &cache, &view).is_none());
    cache.insert(g.id(), (g, sig));
    let local = receive(&frame, &cache, &view).unwrap();
    let replica = cache.clone();
    drop(cache);
    view.height += 2;
    let remote = receive(&frame, &replica, &view).unwrap();
    assert_eq!(remote.request, local.request);
    assert_eq!(remote.alert.case_id, local.alert.case_id);
    assert_eq!(remote.alert.funding, local.alert.funding);
    view.height += 1;
    assert!(receive(&frame, &replica, &view).is_none());
}

#[test]
fn strict_length_and_mutations() {
    let (g, sig, view) = enroll(true);
    let p = press(&g);
    let frame = p.frame(&key(7));
    let cache = BTreeMap::from([(g.id(), (g, sig))]);
    for n in 0..LEN { assert!(decode(&frame[..n]).is_none()); }
    let mut longer = frame.to_vec();
    longer.push(0);
    assert!(decode(&longer).is_none());
    for i in 0..LEN {
        let mut bad = frame;
        bad[i] ^= 1;
        assert!(receive(&bad, &cache, &view).is_none(), "changed byte {i}");
    }
}
