//! The independent hosts of a reviewed case's evidence (§10.3, §12 item 5, B.1). Whatever a seizure
//! leaves once everyone it owes is paid never goes to an archivist the case's own caller picked, whom
//! the guilty might control: it is split among bonded hosts drawn by a block hash, each of which must
//! prove that it holds a copy of the evidence.
//!
//! The prototype keeps no archival labor score, so the draw is weighted by nothing but the bond: one
//! place per bond of `HOST_BOND`, registered before anybody disputed the case. The bond is watched on
//! chain and not yet forfeited for a copy lost later.

use crate::blossom::SLICE;
use crate::chain::Rpc;
use crate::wire::{self, Envelope, Msg};
use bitaid_core::hashes::sha256;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bitcoin::{OutPoint, XOnlyPublicKey};
use std::collections::{HashMap, HashSet};

/// A host's bond, in satoshis (§6: the archival bond's floor, 0.005 BTC).
pub const HOST_BOND: u64 = 500_000;
/// Independent hosts drawn for a case (B.1).
pub const HOSTS: usize = 21;
/// Blocks from a review's opening to the block that says which slices to show: time to copy.
pub const HOST_COPY_BLOCKS: u32 = 12;
/// Blocks from there in which a proof counts, by the block that anchors it.
pub const HOST_PROOF_BLOCKS: u32 = 72;
/// Slices shown per upload.
pub const PROOF_SLICES: usize = 4;
/// Uploads of one case a host answers for.
pub const MAX_ITEMS: usize = 32;

/// One upload of the case's evidence, as its uploader listed it: each blob's hash, size and slice root.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Item {
    pub uploader: String,
    pub blobs: Vec<(String, u64)>,
    pub slice_roots: Vec<String>,
}

/// One 4 KiB slice and its path to the blob's slice root.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct Shown {
    pub slice: String,
    pub path: Vec<String>,
}

impl Item {
    /// Usable: as many roots as blobs, all well formed, and none of them empty.
    pub fn well_formed(&self) -> bool {
        let hex32 = |s: &String| s.len() == 64 && s.bytes().all(|b| b.is_ascii_digit() || (b'a'..=b'f').contains(&b));
        !self.blobs.is_empty()
            && self.blobs.len() == self.slice_roots.len()
            && self.blobs.iter().all(|b| hex32(&b.0) && b.1 > 0 && b.1 < 1 << 40)
            && self.slice_roots.iter().all(hex32)
    }

    pub fn id(&self) -> String {
        let mut b = b"Bitaid/evidence-item".to_vec();
        b.extend_from_slice(self.uploader.as_bytes());
        for ((h, n), r) in self.blobs.iter().zip(&self.slice_roots) {
            b.extend_from_slice(h.as_bytes());
            b.extend_from_slice(&n.to_le_bytes());
            b.extend_from_slice(r.as_bytes());
        }
        hex::encode(sha256(&b))
    }

    pub fn bytes(&self) -> u64 {
        self.blobs.iter().fold(0u64, |s, b| s.saturating_add(b.1))
    }

    /// The (blob, slice) pairs `host` must show, chosen by a block nobody knew when it had to copy.
    pub fn asked(&self, block_hash: &str, host: &str) -> Vec<(usize, usize)> {
        let slices: Vec<u64> = self.blobs.iter().map(|b| b.1.div_ceil(SLICE as u64)).collect();
        let total: u64 = slices.iter().fold(0u64, |s, n| s.saturating_add(*n));
        if total == 0 {
            return vec![];
        }
        let id = self.id();
        (0..PROOF_SLICES)
            .map(|j| {
                let h = sha256(format!("Bitaid/host-slice{block_hash}{id}{host}{j}").as_bytes());
                let mut x = u64::from_le_bytes(h[..8].try_into().unwrap()) % total;
                for (i, n) in slices.iter().enumerate() {
                    if x < *n {
                        return (i, x as usize);
                    }
                    x -= n;
                }
                (0, 0)
            })
            .collect()
    }

    /// What `host` shows, from the blobs it holds. None if it lacks one that is asked for.
    pub fn show(&self, block_hash: &str, host: &str, read: impl Fn(&str) -> Option<Vec<u8>>) -> Option<Vec<Shown>> {
        self.asked(block_hash, host)
            .into_iter()
            .map(|(b, i)| {
                let (h, n) = &self.blobs[b];
                let blob = read(h).filter(|x| x.len() as u64 == *n)?;
                let slice = blob.chunks(SLICE).nth(i)?;
                Some(Shown { slice: wire::b64(slice), path: slice_path(&blob, i).iter().map(hex::encode).collect() })
            })
            .collect()
    }

    pub fn proved(&self, block_hash: &str, host: &str, shown: &[Shown]) -> bool {
        let asked = self.asked(block_hash, host);
        self.well_formed()
            && !asked.is_empty()
            && asked.len() == shown.len()
            && asked.iter().zip(shown).all(|((b, i), s)| slice_ok(self.blobs[*b].1, &self.slice_roots[*b], *i, s))
    }
}

/// Siblings from slice `i` up to the blob's slice root (odd nodes paired with themselves).
fn slice_path(blob: &[u8], mut i: usize) -> Vec<[u8; 32]> {
    let mut level: Vec<[u8; 32]> = blob.chunks(SLICE).map(sha256).collect();
    let mut path = vec![];
    while level.len() > 1 {
        path.push(*level.get(i ^ 1).unwrap_or(&level[i]));
        level = level
            .chunks(2)
            .map(|p| sha256(&[p[0], *p.get(1).unwrap_or(&p[0])].concat()))
            .collect();
        i /= 2;
    }
    path
}

fn slice_ok(size: u64, root: &str, i: usize, s: &Shown) -> bool {
    let n = size.div_ceil(SLICE as u64);
    if i as u64 >= n {
        return false;
    }
    let want = (size - i as u64 * SLICE as u64).min(SLICE as u64) as usize;
    // the exact length and depth, so an inner node never passes for a slice
    let depth = n.next_power_of_two().trailing_zeros() as usize;
    if s.path.len() != depth || s.slice.len() > 2 * SLICE {
        return false;
    }
    let Some(b) = wire::unb64(&s.slice).filter(|b| b.len() == want) else { return false };
    let mut h = sha256(&b);
    let mut i = i;
    for p in &s.path {
        let Some(p) = hex::decode(p).ok().filter(|p| p.len() == 32) else { return false };
        h = if i % 2 == 0 { sha256(&[&h[..], &p].concat()) } else { sha256(&[&p, &h[..]].concat()) };
        i /= 2;
    }
    hex::encode(h) == root
}

/// What a host signs with its bond's scoped key, so nobody registers on another's bond.
pub fn offer_digest(host: &str, bond: &str) -> [u8; 32] {
    sha256(format!("Bitaid/host-offer{host}{bond}").as_bytes())
}

/// The hosts registered by block `by` and still bonded at `at`: the first anchored offer of each, and
/// one host per bond.
pub fn registered(hist: &[Envelope], rpc: &Rpc, oracle: &XOnlyPublicKey, by: u32, at: u32) -> Vec<String> {
    bonded(hist, rpc, oracle, by, at).into_iter().map(|x| x.0).collect()
}

/// Whether `who` ever registered with a bond the chain bore out: a standing test, so it asks nothing of what
/// became of the bond since, which nodes that look at different times would answer differently.
pub fn once_bonded(hist: &[Envelope], rpc: &Rpc, oracle: &XOnlyPublicKey, who: &str) -> bool {
    hist.iter()
        .filter(|e| e.sender == who && matches!(e.msg, Msg::HostOffer { .. }))
        .any(|e| !bonded(std::slice::from_ref(e), rpc, oracle, e.height, e.height).is_empty())
}

/// The same, each with the value of its bond as the chain shows it.
pub fn bonded(hist: &[Envelope], rpc: &Rpc, oracle: &XOnlyPublicKey, by: u32, at: u32) -> Vec<(String, u64)> {
    let mut v: Vec<(u32, String, OutPoint, crate::arb::Bond)> = hist
        .iter()
        .filter(|e| e.height <= by)
        .filter_map(|e| {
            let Msg::HostOffer { bond, value, scoped, cold, fallback, sig, .. } = &e.msg else { return None };
            let k = wire::xonly(scoped)?;
            let g = schnorr::Signature::from_slice(&hex::decode(sig).ok()?).ok()?;
            Secp256k1::verification_only().verify_schnorr(&g, &Message::from_digest(offer_digest(&e.sender, bond)), &k).ok()?;
            let op: OutPoint = bond.parse().ok()?;
            wire::xonly(&e.sender)?;
            let b = crate::arb::Bond::single(op, *value, k, wire::xonly(cold)?, *fallback, Default::default());
            Some((e.height, e.sender.clone(), op, b))
        })
        .collect();
    v.sort_by(|a, b| (a.0, &a.1, a.2).cmp(&(b.0, &b.1, b.2)));
    let (mut who, mut ops) = (HashSet::new(), HashSet::new());
    v.into_iter()
        .filter(|(_, _, _, b)| {
            [by, at].iter().all(|h| crate::arb::chain_bonded(rpc, oracle, b, *h, crate::sats(HOST_BOND)))
        })
        .filter(|(_, w, op, _)| !who.contains(w) && !ops.contains(op) && who.insert(w.clone()) && ops.insert(*op))
        .map(|x| (x.1, x.3.value))
        .collect()
}

/// The draw: up to `HOSTS` of them, in the order the block's hash puts them.
pub fn draw(from: &[String], out: &HashSet<String>, case: &str, block_hash: &str) -> Vec<String> {
    let mut v = order(from, out, case, block_hash);
    v.truncate(HOSTS);
    v
}

/// The whole order a block's hash puts them in, without those in `out`.
pub fn order(from: &[String], out: &HashSet<String>, case: &str, block_hash: &str) -> Vec<String> {
    let mut v: Vec<([u8; 32], &String)> = from
        .iter()
        .filter(|w| !out.contains(*w))
        .map(|w| (sha256(format!("Bitaid/host-draw{block_hash}{case}{w}").as_bytes()), w))
        .collect();
    v.sort();
    v.dedup();
    v.into_iter().map(|x| x.1.clone()).collect()
}

/// Which drawn hosts hold the case. A party may list an upload nobody has, so what a host must prove
/// is what at least half of the hosts that proved anything could.
pub fn holders(drawn: &[String], proofs: &HashMap<String, HashSet<String>>) -> HashSet<String> {
    let any: Vec<&HashSet<String>> = drawn.iter().filter_map(|w| proofs.get(w)).filter(|p| !p.is_empty()).collect();
    let mut n: HashMap<&String, usize> = HashMap::new();
    for i in any.iter().flat_map(|p| p.iter()) {
        *n.entry(i).or_default() += 1;
    }
    let need: Vec<&String> = n.into_iter().filter(|x| 2 * x.1 >= any.len()).map(|x| x.0).collect();
    drawn
        .iter()
        .filter(|w| !need.is_empty() && proofs.get(*w).is_some_and(|p| need.iter().all(|i| p.contains(*i))))
        .cloned()
        .collect()
}

/// The hosts drawn for a case under review, as its record stands.
#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Drawn {
    /// in the draw's order
    pub hosts: Vec<String>,
    pub held: HashSet<String>,
    /// the block whose hash says which slices to show
    pub challenge: u32,
    /// no proof still to come can change who is paid
    pub settled: bool,
}

impl Drawn {
    /// `left` split into one equal share per drawn host, as many as make shares large enough to relay:
    /// what the holders are paid, and the shares nobody proved. An unproved share never enlarges
    /// another's, so whoever keeps the evidence from the other hosts gains nothing by it.
    pub fn split(&self, left: u64) -> (Vec<(u64, String)>, u64) {
        let n = (self.hosts.len() as u64).min(left / bitaid_core::payouts::DUST);
        if n == 0 {
            return (vec![], left);
        }
        let paid: Vec<(u64, String)> =
            self.hosts.iter().take(n as usize).filter(|w| self.held.contains(*w)).map(|w| (left / n, w.clone())).collect();
        let used: u64 = paid.iter().map(|x| x.0).sum();
        // the satoshis division leaves over are nobody's unproved share
        let rest = if paid.len() as u64 == n { 0 } else { left - used };
        (paid, rest)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn blob(n: usize, k: u8) -> Vec<u8> {
        (0..n).map(|i| (i as u8).wrapping_mul(31) ^ (i >> 8) as u8 ^ k).collect()
    }
    fn item(who: &str, blobs: &[Vec<u8>]) -> Item {
        Item {
            uploader: who.into(),
            blobs: blobs.iter().map(|b| (hex::encode(sha256(b)), b.len() as u64)).collect(),
            slice_roots: blobs.iter().map(|b| hex::encode(crate::blossom::slice_root(b))).collect(),
        }
    }

    #[test]
    fn every_slice_proves_and_nothing_else_does() {
        for n in [1, 64, 4096, 4097, 5 * 4096, 7 * 4096 + 9, 64 * 4096] {
            let b = blob(n, 3);
            let root = hex::encode(crate::blossom::slice_root(&b));
            for (i, s) in b.chunks(SLICE).enumerate() {
                let good = Shown { slice: wire::b64(s), path: slice_path(&b, i).iter().map(hex::encode).collect() };
                assert!(slice_ok(n as u64, &root, i, &good), "{n} bytes, slice {i}");
                let mut bad = s.to_vec();
                bad[0] ^= 1;
                assert!(!slice_ok(n as u64, &root, i, &Shown { slice: wire::b64(&bad), ..good.clone() }));
                assert!(!slice_ok(n as u64 + 4096 * 64, &root, i, &good), "a size that is not the blob's");
            }
        }
        // the two halves of the root, sent as if they were a 64-byte slice
        let b = blob(2 * 4096, 1);
        let two: Vec<u8> = b.chunks(SLICE).flat_map(sha256).collect();
        assert!(!slice_ok(b.len() as u64, &hex::encode(crate::blossom::slice_root(&b)), 0, &Shown { slice: wire::b64(&two), path: vec![] }));
    }

    #[test]
    fn a_host_proves_with_its_own_slices_only() {
        let bs = [blob(100_000, 1), blob(262_144, 2), blob(5, 3)];
        let it = item("up", &bs);
        let read = |h: &str| bs.iter().find(|b| hex::encode(sha256(b)) == h).cloned();
        let p = it.show("aa", "host1", read).unwrap();
        assert!(it.proved("aa", "host1", &p));
        assert!(!it.proved("aa", "host2", &p), "copied from another host's proof");
        assert!(!it.proved("bb", "host1", &p), "made for another block");
        assert!(!it.proved("aa", "host1", &p[1..]));
        assert!(it.show("aa", "host1", |_| None).is_none());
        // a listing with a root missing proves nothing
        let short = Item { slice_roots: it.slice_roots[1..].to_vec(), ..it.clone() };
        assert!(!short.well_formed() && !short.proved("aa", "host1", &p));
    }

    #[test]
    fn an_upload_nobody_has_disqualifies_nobody() {
        let s = |v: &[&str]| v.iter().map(|x| x.to_string()).collect::<HashSet<_>>();
        let d: Vec<String> = ["a", "b", "c", "d"].iter().map(|x| x.to_string()).collect();
        // d alone "holds" an upload it invented with a party; c holds only half of the evidence
        let p = HashMap::from([
            ("a".to_string(), s(&["1", "2"])),
            ("b".to_string(), s(&["1", "2"])),
            ("c".to_string(), s(&["1"])),
            ("d".to_string(), s(&["fake"])),
            ("x".to_string(), s(&["fake"])),
        ]);
        assert_eq!(holders(&d, &p), s(&["a", "b"]));
        assert!(holders(&d, &HashMap::new()).is_empty());
    }

    #[test]
    fn a_missing_host_never_enlarges_the_others_shares() {
        let hosts: Vec<String> = (0..HOSTS).map(|i| format!("h{i}")).collect();
        let all = Drawn { hosts: hosts.clone(), held: hosts.iter().cloned().collect(), challenge: 0, settled: true };
        let (p, rest) = all.split(1_690_000);
        assert_eq!((p.len(), p[0].0, rest), (21, 80_476, 0));
        let two = Drawn { held: hosts[..2].iter().cloned().collect(), ..all.clone() };
        let (p, rest) = two.split(1_690_000);
        assert_eq!((p.len(), p[0].0, rest), (2, 80_476, 1_690_000 - 2 * 80_476));
        // too little for 21 relayable outputs: the first hosts drawn share it
        let dust = bitaid_core::payouts::DUST;
        assert_eq!(all.split(3 * dust + 1).0.iter().map(|x| x.1.as_str()).collect::<Vec<_>>(), ["h0", "h1", "h2"]);
        assert_eq!(all.split(dust - 1), (vec![], dust - 1));
        assert_eq!(Drawn::default().split(5_000), (vec![], 5_000));
    }

    #[test]
    fn the_draw_leaves_out_who_it_must_and_nobody_twice() {
        let from: Vec<String> = (0..60).map(|i| format!("h{i}")).collect();
        let out: HashSet<String> = ["h3".to_string(), "h4".to_string()].into();
        let d = draw(&from, &out, "case", "aa");
        assert_eq!(d.len(), HOSTS);
        assert!(!d.iter().any(|w| out.contains(w)));
        assert_eq!(d.iter().collect::<HashSet<_>>().len(), HOSTS);
        assert_ne!(d, draw(&from, &out, "case", "ab"));
        // whoever registers first makes no difference
        let mut rev = from.clone();
        rev.reverse();
        assert_eq!(d, draw(&rev, &out, "case", "aa"));
    }
}
