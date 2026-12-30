//! The chain as Bitaid's record: what decides money is read from blocks, never from gossip.
//!
//! Gossip carries pointers and signed objects; it is neither ordered, nor complete, nor the same on
//! two nodes, and a sender states its own height. So every fact that several nodes must agree on
//! before money moves is a transaction: a record in an OP_RETURN output, an output it creates, and
//! the block that confirmed it. Any node with the chain reads the same records in the same order,
//! whenever it started and whatever its links delivered.
//!
//! A record is `MAGIC ‖ kind ‖ fields` in an OP_RETURN output of at most 80 bytes:
//!
//! * `POST` (§10.6): a case's posting on the fee market for a tier. It names the case, the tier, the
//!   seat fee bid, the poster's key and a lock height; output 0 of the same transaction is the
//!   posting's escrow, under the bond script of the poster's key (spendable with the oracle pool's
//!   co-signature, which the pool gives only to pay the seats drawn for that case, or by the poster
//!   alone after the lock height). A posting therefore costs what it bids, locked, for as long as it
//!   counts; when its escrow is spent before the lock height the case was seated and paid.
//! * `REGISTER` (§10.2): an arbitrator's entry bond. It names the bond's keys and fallback height;
//!   the output it points at in the same transaction is the bond.
//!
//! * `ANCHOR` (§7): a timestamp. It carries 32 bytes: the id of one signed message, or the root of a
//!   checkpoint (a list of message ids, published beside it). A message whose timing decides
//!   anything (a seat offer, a vote commitment, a reviewer's answer, an appeal, a flag) counts from
//!   the first block that anchors it, never from the height its sender states. Anyone may anchor
//!   anything: an anchor proves only that the message existed by that block, which nobody has to
//!   take on trust, and a message left out of the checkpoints is anchored by its own sender.
//!
//! * `INCIDENT` (§3.1, §10.7): a case that exists. The incident transaction carries the case id, and
//!   it spends the caller's funding output through a leaf that takes the oracle pool's signature.
//!   The record counts only with that signature: the reader takes, from the witness of each input,
//!   the key whose signature the spent script ends by checking, and a case is real for a pool when
//!   that pool's key is among them. Consensus checked the signature, so nobody has to. The pool
//!   signs a transaction carrying this record only when it is the incident it co-signs for that case.
//!
//! * `TIER` (§10.4): a tier's commitment. It names the case and the tier and carries the hash of the
//!   roster and the reveals counted. The chain therefore lists every tier anyone has committed, in
//!   order, for every node; what a tier decided is in its case's log, which archivists keep and any
//!   node fetches and checks against this hash (a record whose log nobody can produce, or whose log
//!   does not replay into it, is nobody's vote).
//!
//! * `UNSIGNED` (§3.6, §10.7): the pool's certificate that a case's final deadline passed with seats and
//!   without a complete signature of the caller's side. Such a case has no incident, so this stands in its
//!   place in the queue. It carries the pool's signature, over a message no transaction can have, and the
//!   seats that may claim, so a posting is checked against it from the chain alone. It moves no money.
//!
//! * `FLAG` (§10.3): a funded flag of a closed case: the flagger, and the review's whole budget in
//!   output 0. The chain alone orders them, so every node accepts the same one.
//!
//! This module only reads: it parses blocks (as `getblock` verbosity 2 gives them), tracks which
//! recorded outputs were spent and when, and can be cut back to a height when the chain reorganises.
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{OutPoint, ScriptBuf, Txid};
use serde_json::Value;
use std::collections::HashMap;
use std::str::FromStr;

pub const MAGIC: &[u8; 4] = b"BTAD";
pub const KIND_POST: u8 = 1;
pub const KIND_REGISTER: u8 = 2;
pub const KIND_ANCHOR: u8 = 3;
pub const KIND_RELEASE: u8 = 4;
pub const KIND_INCIDENT: u8 = 5;

pub const KIND_TIER: u8 = 6;
/// The pool's certificate for a case nobody signed.
pub const KIND_UNSIGNED: u8 = 9;
/// The rules a certificate was made under: another version's certificate is not this one's.
pub const UNSIGNED_RULES: u8 = 5;
/// The most seats a certificate can name.
pub const UNSIGNED_SEATS: usize = 32;

/// What the pool found of a case nobody signed. The chain is named by the hash of the deadline's block.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnsignedClaim {
    pub case: String,
    /// output A of the case
    pub funding: OutPoint,
    /// the pool's co-signing key, under which A is locked
    pub pool: XOnlyPublicKey,
    /// the caller, who may claim too: only in the seats' own time, when it can no longer sign instead
    pub caller: XOnlyPublicKey,
    /// what else A's script is made of, so that a reader of the chain alone can tell that A is a real
    /// escrow of this pool: the caller's wallet and scoped keys, the pool's preferred key, the block of
    /// the wallet fallback, and the committee
    pub wallet: XOnlyPublicKey,
    pub scoped: XOnlyPublicKey,
    pub preferred: XOnlyPublicKey,
    pub fallback_height: u32,
    pub committee: [XOnlyPublicKey; 5],
    /// the final signing deadline, and its block
    pub deadline: u32,
    pub deadline_hash: String,
    /// the last block in which a seat, or the caller, may claim
    pub claim_by: u32,
    /// the pool's members among the first 256 archival nodes in the draw's order, one bit each: the draw
    /// passes over them, and looks no further than these, so a reader who does not know the pool's members derives the same candidates
    pub passed: [u8; 32],
    /// commits to the whole replay: lists, ranking, and each seat's accept and payout destination
    pub record: [u8; 32],
    /// the derived seats in order: each one's key and the hash of its signed accept, which fixes the key
    /// it signs with and where it is paid
    pub seats: Vec<(XOnlyPublicKey, [u8; 32])>,
}

impl UnsignedClaim {
    /// Everything but the signature. None if a field does not fit the record.
    pub fn body(&self) -> Option<Vec<u8>> {
        use bitcoin::hashes::Hash;
        let h32 = |s: &str| hex::decode(s).ok().filter(|b| b.len() == 32);
        if self.seats.is_empty() || self.seats.len() > UNSIGNED_SEATS {
            return None;
        }
        let mut v = MAGIC.to_vec();
        v.extend([KIND_UNSIGNED, UNSIGNED_RULES]);
        v.extend(h32(&self.case)?);
        v.extend(self.funding.txid.to_byte_array());
        v.extend(self.funding.vout.to_le_bytes());
        for k in [&self.pool, &self.caller, &self.wallet, &self.scoped, &self.preferred] {
            v.extend(k.serialize());
        }
        v.extend(self.fallback_height.to_le_bytes());
        self.committee.iter().for_each(|k| v.extend(k.serialize()));
        v.extend(self.deadline.to_le_bytes());
        v.extend(h32(&self.deadline_hash)?);
        v.extend(self.claim_by.to_le_bytes());
        v.extend(self.passed);
        v.extend(self.record);
        v.push(self.seats.len() as u8);
        for (k, accept) in &self.seats {
            v.extend(k.serialize());
            v.extend(accept);
        }
        Some(v)
    }

    /// What the pool signs. The tag keeps it apart from every signature that could spend a coin.
    pub fn digest(&self) -> Option<[u8; 32]> {
        Some(bitaid_core::hashes::tagged("Bitaid/unsigned-case/v1", &self.body()?))
    }

    /// The script A must have on the chain.
    pub fn escrow_script(&self) -> Option<bitcoin::ScriptBuf> {
        let committee: Vec<String> = self.committee.iter().map(|k| k.to_string()).collect();
        let [w, s, o, p] = [&self.wallet, &self.scoped, &self.pool, &self.preferred].map(|k| k.to_string());
        Some(crate::stall_live::a_tree(&w, &s, &o, &p, self.fallback_height, &committee)?.script_pubkey())
    }

    pub fn record(&self, sig: &[u8; 64]) -> Option<Vec<u8>> {
        let mut v = self.body()?;
        v.extend_from_slice(sig);
        Some(v)
    }

    /// Reads a certificate and checks its signature.
    pub fn read(p: &[u8]) -> Option<Self> {
        use bitcoin::hashes::Hash;
        use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
        const HEAD: usize = 6 + 32 + 36 + 5 * 32 + 4 + 5 * 32 + 4 + 32 + 4 + 32 + 32 + 1;
        if p.len() < HEAD || !p.starts_with(MAGIC) || p[4] != KIND_UNSIGNED || p[5] != UNSIGNED_RULES {
            return None;
        }
        let n = p[HEAD - 1] as usize;
        if n == 0 || n > UNSIGNED_SEATS || p.len() != HEAD + 64 * n + 64 {
            return None;
        }
        let mut at = 6;
        let mut take = |n: usize| {
            at += n;
            &p[at - n..at]
        };
        let key = |b: &[u8]| XOnlyPublicKey::from_slice(b).ok();
        let c = Self {
            case: hex::encode(take(32)),
            funding: OutPoint { txid: Txid::from_byte_array(take(32).try_into().ok()?), vout: le32(take(4)) },
            pool: key(take(32))?,
            caller: key(take(32))?,
            wallet: key(take(32))?,
            scoped: key(take(32))?,
            preferred: key(take(32))?,
            fallback_height: le32(take(4)),
            committee: take(160).chunks(32).map(key).collect::<Option<Vec<_>>>()?.try_into().ok()?,
            deadline: le32(take(4)),
            deadline_hash: hex::encode(take(32)),
            claim_by: le32(take(4)),
            passed: take(32).try_into().ok()?,
            record: take(32).try_into().ok()?,
            seats: p[HEAD..HEAD + 64 * n]
                .chunks(64)
                .map(|x| Some((key(&x[..32])?, x[32..].try_into().ok()?)))
                .collect::<Option<_>>()?,
        };
        let once = c.seats.iter().map(|s| s.0).collect::<std::collections::HashSet<_>>().len() == n;
        if c.claim_by <= c.deadline || !once {
            return None;
        }
        let sig = schnorr::Signature::from_slice(&p[HEAD + 64 * n..]).ok()?;
        Secp256k1::verification_only().verify_schnorr(&sig, &Message::from_digest(c.digest()?), &c.pool).ok()?;
        Some(c)
    }
}

/// A certificate as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Unsigned {
    pub claim: UnsignedClaim,
    pub txid: Txid,
    pub height: u32,
    pub pos: usize,
    /// whether the chain bears out what it names: A, with the very script of such an escrow, funded by the
    /// deadline and not spent before this record, and the deadline's block. None until the reader has
    /// looked it up, and until then it counts for nothing
    pub real: Option<bool>,
    /// the block in which A was spent after this record: the case has been paid out
    pub settled: Option<u32>,
}

/// A no-show's bill paid into its case (§10.3): the case and the bill's own hash. 4 + 1 + 32 + 32.
pub const KIND_NOSHOW: u8 = 7;

pub fn noshow_record(case: &[u8; 32], bill: &str) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_NOSHOW);
    v.extend_from_slice(case);
    v.extend_from_slice(&bitaid_core::hashes::tagged("Bitaid/no-show", bill.as_bytes()));
    v
}

/// A no-show's payment as the chain records it, whatever it is worth: replay judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct BillRec {
    pub case: String,
    pub record: Vec<u8>,
    pub op: OutPoint,
    pub value: u64,
    pub spk: ScriptBuf,
    pub height: u32,
}

pub const KIND_FLAG: u8 = 8;

/// A funded flag's record (§10.3): 4 + 1 + 32 + 32 + 4 = 73 bytes. Output 0 of the transaction holds
/// the whole review budget, `quoted` is the block whose eligible arbitrators sized it.
pub fn flag_record(case: &[u8; 32], flagger: &XOnlyPublicKey, quoted: u32) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_FLAG);
    v.extend_from_slice(case);
    v.extend_from_slice(&flagger.serialize());
    v.extend_from_slice(&quoted.to_le_bytes());
    v
}

/// A funded flag as the chain records it, valid or not: replay judges it.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FlagRec {
    pub case: String,
    pub flagger: String,
    pub quoted: u32,
    pub op: OutPoint,
    pub value: u64,
    pub spk: ScriptBuf,
    pub height: u32,
    pub pos: usize,
}

/// A tier commitment's record: 4 + 1 + 32 + 1 + 32 = 70 bytes. (Panels double with
/// each tier, so none comes near 255. Reviews number theirs from 100 and can pass it: those are written
/// as 255, and the commitment says which one it is.)
pub fn tier_record(case: &str, tier: u32, commitment: &[u8; 32]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_TIER);
    v.extend_from_slice(&<[u8; 32]>::try_from(hex::decode(case).unwrap_or_default()).unwrap_or_default());
    v.push(recorded_tier(tier) as u8);
    v.extend_from_slice(commitment);
    v
}

/// A tier's number as its record gives it.
pub fn recorded_tier(tier: u32) -> u32 {
    tier.min(MANY_TIERS)
}

/// The number that stands for every tier from 255 on: a record with it does not say which one it is.
pub const MANY_TIERS: u32 = 255;

/// A tier commitment, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TierRec {
    pub case: String,
    pub tier: u32,
    pub commitment: String,
    pub txid: Txid,
    pub height: u32,
    pub pos: usize,
}

/// An incident's record: 4 + 1 + 32 = 37 bytes.
pub fn incident_record(case: &[u8; 32]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_INCIDENT);
    v.extend_from_slice(case);
    v
}

/// The record a transaction carries, as the reader takes it: its first OP_RETURN output that holds
/// one. (For whoever signs a transaction and must know what the chain will read from it.)
pub fn record_of(tx: &bitcoin::Transaction) -> Option<Vec<u8>> {
    tx.output
        .iter()
        .find_map(|o| op_return_payload(&hex::encode(o.script_pubkey.as_bytes())).filter(|p| p.starts_with(MAGIC)))
}

/// The key whose signature a spent tapscript ends by checking (`… <key> OP_CHECKSIG`), read from an
/// input's witness as `getblock` gives it: the script is the item before the control block.
fn closing_key(witness: &[Value]) -> Option<XOnlyPublicKey> {
    let n = witness.len();
    if n < 3 {
        return None;
    }
    let control = hex::decode(witness[n - 1].as_str()?).ok()?;
    if control.len() < 33 || (control.len() - 33) % 32 != 0 || control[0] & 0xfe != 0xc0 {
        return None;
    }
    let script = hex::decode(witness[n - 2].as_str()?).ok()?;
    let k = script.len().checked_sub(34)?;
    (script[k] == 0x20 && script[k + 33] == 0xac).then(|| XOnlyPublicKey::from_slice(&script[k + 1..k + 33]).ok())?
}

/// A release's record (5 bytes), carried by the transaction that hands a posting's escrow back
/// before its lock height. Such a spend takes the oracle pool's co-signature, so the pool's word is
/// what the record carries: this escrow was let go, not paid out to a panel.
pub fn release_record() -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_RELEASE);
    v
}

/// An anchor's record: 4 + 1 + 32 = 37 bytes.
pub fn anchor_record(root: &[u8; 32]) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_ANCHOR);
    v.extend_from_slice(root);
    v
}

/// The root a checkpoint of several message ids is anchored under. One id alone is its own root.
pub fn checkpoint_root(leaves: &[String]) -> Option<String> {
    match leaves {
        [] => None,
        [one] => (one.len() == 64).then(|| one.clone()),
        many => {
            let mut b = Vec::with_capacity(32 * many.len());
            for l in many {
                b.extend_from_slice(&<[u8; 32]>::try_from(hex::decode(l).ok()?).ok()?);
            }
            Some(hex::encode(bitaid_core::hashes::tagged("Bitaid/checkpoint", &b)))
        }
    }
}

/// A posting's record: 4 + 1 + 32 + 1 + 4 + 32 + 4 = 78 bytes.
pub fn post_record(case: &[u8; 32], tier: u8, fee: u32, poster: &XOnlyPublicKey, lock: u32) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_POST);
    v.extend_from_slice(case);
    v.push(tier);
    v.extend_from_slice(&fee.to_le_bytes());
    v.extend_from_slice(&poster.serialize());
    v.extend_from_slice(&lock.to_le_bytes());
    v
}

/// A registration's record: 4 + 1 + 32 + 32 + 4 + 1 = 74 bytes.
pub fn register_record(scoped: &XOnlyPublicKey, cold: &XOnlyPublicKey, fallback: u32, vout: u8) -> Vec<u8> {
    let mut v = MAGIC.to_vec();
    v.push(KIND_REGISTER);
    v.extend_from_slice(&scoped.serialize());
    v.extend_from_slice(&cold.serialize());
    v.extend_from_slice(&fallback.to_le_bytes());
    v.push(vout);
    v
}

/// Where a recorded output stands on the chain.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Anchor {
    pub op: OutPoint,
    pub value: u64,
    pub spk: ScriptBuf,
    /// the block that confirmed the record, and the transaction's place in it
    pub height: u32,
    pub pos: usize,
    /// the block in which the output was spent, if it has been
    pub spent: Option<u32>,
    /// spent by a release (see `release_record`), not by a payout
    pub released: bool,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Posting {
    pub case: String,
    pub tier: u8,
    pub fee: u64,
    pub poster: XOnlyPublicKey,
    pub lock: u32,
    pub at: Anchor,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Registration {
    pub scoped: XOnlyPublicKey,
    pub cold: XOnlyPublicKey,
    pub fallback: u32,
    pub at: Anchor,
}

/// A case's incident transaction, as recorded.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Incident {
    pub case: String,
    pub txid: Txid,
    pub height: u32,
    pub pos: usize,
    /// the keys whose signatures its inputs' scripts ended by checking
    pub signed_by: Vec<XOnlyPublicKey>,
}

#[derive(Default, Clone, Debug)]
pub struct Ledger {
    /// every no-show payment recorded, in chain order
    pub bills: Vec<BillRec>,
    pub incidents: Vec<Incident>,
    /// every certificate of a case nobody signed whose signature verifies, in chain order
    pub unsigned: Vec<Unsigned>,
    /// every tier commitment recorded, in chain order
    pub tiers: Vec<TierRec>,
    /// every funded flag recorded, in chain order
    pub flags: Vec<FlagRec>,
    pub postings: Vec<Posting>,
    pub registrations: Vec<Registration>,
    /// anchored roots (hex) and the block that confirmed each, in chain order
    pub anchors: Vec<(String, u32)>,
    /// anchored roots with their confirming `(root, txid, height, tx_pos)` (for light-server pagination)
    pub anchor_txs: Vec<(String, Txid, u32, u32)>,
    /// recorded outputs still unspent: (is a posting, index)
    watch: HashMap<OutPoint, (bool, usize)>,
    /// the escrows of recorded certificates, while unspent
    escrows: std::collections::HashSet<OutPoint>,
    /// every block read: (height, hash), oldest first
    pub(crate) blocks: Vec<(u32, String)>,
}

fn le32(b: &[u8]) -> u32 {
    u32::from_le_bytes([b[0], b[1], b[2], b[3]])
}

/// The payload of an OP_RETURN script given as hex: a single push. Longer than 255 bytes, only a
/// certificate (`UNSIGNED`) can be.
fn op_return_payload(hex_spk: &str) -> Option<Vec<u8>> {
    let b = hex::decode(hex_spk).ok()?;
    match b.as_slice() {
        [0x6a, n, rest @ ..] if (*n as usize) <= 75 && rest.len() == *n as usize => Some(rest.to_vec()),
        [0x6a, 0x4c, n, rest @ ..] if rest.len() == *n as usize => Some(rest.to_vec()),
        [0x6a, 0x4d, a, b, rest @ ..] if rest.len() == u16::from_le_bytes([*a, *b]) as usize => {
            Some(rest.to_vec()).filter(|p| p.starts_with(MAGIC) && p.get(4) == Some(&KIND_UNSIGNED))
        }
        _ => None,
    }
}

fn out_at(tx: &Value, txid: &Txid, vout: usize) -> Option<(OutPoint, u64, ScriptBuf)> {
    let o = tx["vout"].as_array()?.get(vout)?;
    // amounts arrive as BTC with eight decimals; round, never truncate
    let value = (o["value"].as_f64()? * 1e8).round() as u64;
    let spk = ScriptBuf::from_hex(o["scriptPubKey"]["hex"].as_str()?).ok()?;
    Some((OutPoint { txid: *txid, vout: vout as u32 }, value, spk))
}

impl Ledger {
    /// The height of the last block read, if any.
    pub fn tip(&self) -> Option<u32> {
        self.blocks.last().map(|b| b.0)
    }
    /// The hash recorded for a block read, to compare with the chain's (a reorganisation).
    pub fn hash_at(&self, height: u32) -> Option<&str> {
        self.blocks.iter().rev().find(|b| b.0 == height).map(|b| b.1.as_str())
    }
    /// The blocks read, newest first (to find where a reorganisation forked).
    pub fn blocks_back(&self) -> impl Iterator<Item = &(u32, String)> {
        self.blocks.iter().rev()
    }

    /// Reads one block's transactions, in the block's order. Blocks are read in ascending height;
    /// one at or below the tip already read is ignored.
    pub fn absorb(&mut self, height: u32, hash: &str, txs: &[Value]) {
        if self.tip().is_some_and(|t| height <= t) {
            return;
        }
        self.blocks.push((height, hash.to_string()));
        if self.blocks.len() > 4_096 {
            self.blocks.drain(..1_024);
        }
        for (pos, tx) in txs.iter().enumerate() {
            // at most one record per transaction: the first OP_RETURN that parses
            let rec = tx["vout"].as_array().into_iter().flatten().find_map(|o| {
                op_return_payload(o["scriptPubKey"]["hex"].as_str()?).filter(|p| p.starts_with(MAGIC))
            });
            let release = rec.as_ref().is_some_and(|p| p.len() == 5 && p[4] == KIND_RELEASE);
            // spends first: a recorded output spent in this block
            for i in tx["vin"].as_array().into_iter().flatten() {
                let (Some(t), Some(v)) = (i["txid"].as_str(), i["vout"].as_u64()) else { continue };
                let Ok(txid) = Txid::from_str(t) else { continue };
                let op = OutPoint { txid, vout: v as u32 };
                if self.escrows.remove(&op) {
                    self.unsigned.iter_mut().filter(|u| u.claim.funding == op).for_each(|u| u.settled = Some(height));
                }
                if let Some((posting, ix)) = self.watch.remove(&op) {
                    match posting {
                        true => {
                            self.postings[ix].at.spent = Some(height);
                            self.postings[ix].at.released = release;
                        }
                        false => self.registrations[ix].at.spent = Some(height),
                    }
                }
            }
            let Some(txid) = tx["txid"].as_str().and_then(|t| Txid::from_str(t).ok()) else { continue };
            let Some(p) = rec else { continue };
            match (p.get(4), p.len()) {
                (Some(&KIND_POST), 78) => {
                    let (Ok(poster), Some((op, value, spk))) =
                        (XOnlyPublicKey::from_slice(&p[42..74]), out_at(tx, &txid, 0))
                    else {
                        continue;
                    };
                    self.watch.insert(op, (true, self.postings.len()));
                    self.postings.push(Posting {
                        case: hex::encode(&p[5..37]),
                        tier: p[37],
                        fee: le32(&p[38..42]) as u64,
                        poster,
                        lock: le32(&p[74..78]),
                        at: Anchor { op, value, spk, height, pos, spent: None, released: false },
                    });
                }
                (Some(&KIND_ANCHOR), 37) => {
                    let root = hex::encode(&p[5..37]);
                    self.anchors.push((root.clone(), height));
                    self.anchor_txs.push((root, txid, height, pos as u32));
                }
                (Some(&KIND_NOSHOW), 69) => {
                    if let Some((op, value, spk)) = out_at(tx, &txid, 0) {
                        self.bills.push(BillRec { case: hex::encode(&p[5..37]), record: p.to_vec(), op, value, spk, height });
                    }
                }
                (Some(&KIND_TIER), 70) => self.tiers.push(TierRec {
                    case: hex::encode(&p[5..37]),
                    tier: p[37] as u32,
                    commitment: hex::encode(&p[38..70]),
                    txid,
                    height,
                    pos,
                }),
                (Some(&KIND_UNSIGNED), _) => {
                    if let Some(claim) = UnsignedClaim::read(&p) {
                        // (once spent it is not spent again: a record after that finds nothing to watch)
                        let settled = self.unsigned.iter().find(|u| u.claim.funding == claim.funding).and_then(|u| u.settled);
                        if settled.is_none() {
                            self.escrows.insert(claim.funding);
                            self.unsigned.push(Unsigned { claim, txid, height, pos, real: None, settled: None });
                        }
                    }
                }
                (Some(&KIND_INCIDENT), 37) => {
                    let signed_by: Vec<XOnlyPublicKey> = tx["vin"]
                        .as_array()
                        .into_iter()
                        .flatten()
                        .filter_map(|i| closing_key(i["txinwitness"].as_array()?))
                        .collect();
                    if !signed_by.is_empty() {
                        self.incidents.push(Incident { case: hex::encode(&p[5..37]), txid, height, pos, signed_by });
                    }
                }
                (Some(&KIND_FLAG), 73) => {
                    let (Ok(who), Some((op, value, spk))) = (XOnlyPublicKey::from_slice(&p[37..69]), out_at(tx, &txid, 0)) else {
                        continue;
                    };
                    self.flags.push(FlagRec {
                        case: hex::encode(&p[5..37]),
                        flagger: who.to_string(),
                        quoted: le32(&p[69..73]),
                        op,
                        value,
                        spk,
                        height,
                        pos,
                    });
                }
                (Some(&KIND_REGISTER), 74) => {
                    let (Ok(scoped), Ok(cold), Some((op, value, spk))) = (
                        XOnlyPublicKey::from_slice(&p[5..37]),
                        XOnlyPublicKey::from_slice(&p[37..69]),
                        out_at(tx, &txid, p[73] as usize),
                    ) else {
                        continue;
                    };
                    self.watch.insert(op, (false, self.registrations.len()));
                    self.registrations.push(Registration {
                        scoped,
                        cold,
                        fallback: le32(&p[69..73]),
                        at: Anchor { op, value, spk, height, pos, spent: None, released: false },
                    });
                }
                _ => {}
            }
        }
    }

    /// Forgets everything read at `height` and above (the chain reorganised there): records confirmed
    /// there are gone, and outputs spent there are unspent again.
    pub fn truncate(&mut self, height: u32) {
        self.blocks.retain(|b| b.0 < height);
        self.postings.retain(|p| p.at.height < height);
        self.registrations.retain(|r| r.at.height < height);
        self.anchors.retain(|a| a.1 < height);
        self.anchor_txs.retain(|a| a.2 < height);
        self.incidents.retain(|i| i.height < height);
        self.unsigned.retain(|u| u.height < height);
        self.unsigned.iter_mut().filter(|u| u.settled.is_some_and(|s| s >= height)).for_each(|u| u.settled = None);
        self.escrows = self.unsigned.iter().filter(|u| u.settled.is_none()).map(|u| u.claim.funding).collect();
        self.bills.retain(|x| x.height < height);
        self.tiers.retain(|t| t.height < height);
        self.flags.retain(|f| f.height < height);
        self.watch.clear();
        for (i, p) in self.postings.iter_mut().enumerate() {
            if p.at.spent.is_some_and(|s| s >= height) {
                p.at.spent = None;
                p.at.released = false;
            }
            if p.at.spent.is_none() {
                self.watch.insert(p.at.op, (true, i));
            }
        }
        for (i, r) in self.registrations.iter_mut().enumerate() {
            if r.at.spent.is_some_and(|s| s >= height) {
                r.at.spent = None;
            }
            if r.at.spent.is_none() {
                self.watch.insert(r.at.op, (false, i));
            }
        }
    }

    /// The first block that anchored `root`, if any has.
    pub fn anchored(&self, root: &str) -> Option<u32> {
        self.anchors.iter().find(|a| a.0 == root).map(|a| a.1)
    }

    /// The incident of `case` co-signed by the pool `oracle`: the first on the chain, if any.
    pub fn incident(&self, case: &str, oracle: &XOnlyPublicKey) -> Option<&Incident> {
        self.incidents.iter().find(|i| i.case == case && i.signed_by.contains(oracle))
    }

    /// The certificate that `case` ended unsigned, from the pool `oracle`: the first on the chain that
    /// the chain bears out. An escrow is one case's: a second case named for it has none.
    pub fn unsigned(&self, case: &str, oracle: &XOnlyPublicKey) -> Option<&Unsigned> {
        let good = |u: &&Unsigned| u.real == Some(true) && u.claim.pool == *oracle && u.height > u.claim.deadline;
        let u = self.unsigned.iter().filter(good).find(|u| u.claim.case == case)?;
        let first = self.unsigned.iter().filter(good).find(|x| x.claim.funding == u.claim.funding)?;
        (first.claim.case == case).then_some(u)
    }

    /// The posting recorded in transaction `txid`, if any.
    pub fn posting(&self, txid: &str) -> Option<&Posting> {
        self.postings.iter().find(|p| p.at.op.txid.to_string() == txid)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn key(b: u8) -> XOnlyPublicKey {
        bitcoin::secp256k1::Keypair::from_seckey_slice(&bitcoin::secp256k1::Secp256k1::new(), &[b; 32])
            .unwrap()
            .x_only_public_key()
            .0
    }
    fn txid(n: u8) -> String {
        hex::encode([n; 32])
    }
    fn opret(d: &[u8]) -> String {
        if d.len() <= 75 {
            format!("6a{:02x}{}", d.len(), hex::encode(d))
        } else {
            format!("6a4c{:02x}{}", d.len(), hex::encode(d))
        }
    }
    fn tx(id: u8, spends: &[(u8, u32)], outs: &[(f64, &str)], rec: Option<&[u8]>) -> Value {
        let mut vout: Vec<Value> = outs
            .iter()
            .map(|(v, spk)| json!({"value": v, "scriptPubKey": {"hex": spk}}))
            .collect();
        if let Some(r) = rec {
            vout.push(json!({"value": 0.0, "scriptPubKey": {"hex": opret(r)}}));
        }
        let vin: Vec<Value> = spends.iter().map(|(t, v)| json!({"txid": txid(*t), "vout": v})).collect();
        json!({"txid": txid(id), "vin": vin, "vout": vout})
    }

    #[test]
    fn an_escrow_spent_after_its_certificate_is_paid_out() {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
        let s = Secp256k1::new();
        let k = Keypair::from_seckey_slice(&s, &[9; 32]).unwrap();
        let claim = UnsignedClaim {
            case: "ab".repeat(32),
            funding: OutPoint { txid: Txid::from_str(&txid(1)).unwrap(), vout: 0 },
            pool: key(9),
            caller: key(20),
            wallet: key(21),
            scoped: key(22),
            preferred: key(23),
            fallback_height: 9_000,
            committee: [31, 32, 33, 34, 35].map(key),
            passed: [0; 32],
            deadline: 90,
            deadline_hash: "cd".repeat(32),
            claim_by: 95,
            record: [0; 32],
            seats: vec![(key(1), [1; 32])],
        };
        let sig = s.sign_schnorr_no_aux_rand(&Message::from_digest(claim.digest().unwrap()), &k).serialize();
        let rec = claim.record(&sig).unwrap();
        let cert = json!({"txid": txid(2), "vin": [], "vout": [{"value": 0.0, "scriptPubKey": {"hex": format!("6a4d{}{}", hex::encode((rec.len() as u16).to_le_bytes()), hex::encode(&rec))}}]});
        let spend = |id: u8| tx(id, &[(1, 0)], &[(0.1, "5120aa")], None);
        let settled = |l: &Ledger| l.unsigned.iter().map(|u| u.settled).collect::<Vec<_>>();
        // before the record, in its block or an earlier one: nothing here shows it spent since
        let mut l = Ledger::default();
        l.absorb(100, "h", &[spend(3), cert.clone()]);
        assert_eq!(settled(&l), [None]);
        // after it, in the same block or a later one
        let mut l = Ledger::default();
        l.absorb(100, "h", &[cert.clone(), spend(3)]);
        assert_eq!(settled(&l), [Some(100)]);
        let mut l = Ledger::default();
        l.absorb(100, "h", &[cert.clone()]);
        l.absorb(101, "i", &[tx(4, &[(1, 1)], &[], None)]);
        assert_eq!(settled(&l), [None], "another output of the same transaction");
        l.absorb(102, "j", &[spend(3)]);
        l.absorb(103, "k", &[cert]);
        assert_eq!(settled(&l), [Some(102)], "a record made afterwards finds nothing");
        // a reorganisation takes the spend back, and it is seen again
        l.truncate(102);
        assert_eq!(settled(&l), [None]);
        l.absorb(102, "j2", &[]);
        l.absorb(103, "k2", &[spend(3)]);
        assert_eq!(settled(&l), [Some(103)]);
    }

    #[test]
    fn no_show_payments_follow_the_chain() {
        let mut l = Ledger::default();
        let tag = noshow_record(&[7; 32], "101:debtor:payee");
        assert_ne!(tag, noshow_record(&[7; 32], "102:debtor:payee"));
        assert_ne!(tag, noshow_record(&[8; 32], "101:debtor:payee"));
        let payment = tx(1, &[], &[(0.00009, "5120aa")], Some(&tag));
        l.absorb(100, "h100", &[payment.clone()]);
        l.absorb(100, "h100", &[payment.clone()]);
        assert_eq!(l.bills.len(), 1);
        assert_eq!((l.bills[0].record.clone(), l.bills[0].value, l.bills[0].case.clone()), (tag, 9000, "07".repeat(32)));
        l.truncate(100);
        assert!(l.bills.is_empty());
        l.absorb(101, "h101", &[payment]);
        assert_eq!(l.bills[0].height, 101);
    }

    #[test]
    fn postings_and_registrations_are_read_spent_and_cut_back() {
        let mut l = Ledger::default();
        let post = post_record(&[7; 32], 1, 20_000, &key(1), 900);
        assert_eq!(post.len(), 78);
        let reg = register_record(&key(2), &key(3), 5_000, 1);
        assert_eq!(reg.len(), 74);
        l.absorb(
            100,
            "h100",
            &[
                tx(1, &[], &[(0.0006, "5120aa")], Some(&post)),
                tx(2, &[], &[(0.5, "5120bb"), (0.1, "5120cc")], Some(&reg)),
                // not ours: another magic, and a record of the wrong length
                tx(3, &[], &[(1.0, "5120dd")], Some(b"XXXX\x01")),
                tx(4, &[], &[(1.0, "5120dd")], Some(&post[..50])),
            ],
        );
        assert_eq!(l.postings.len(), 1);
        let p = &l.postings[0];
        assert_eq!((p.case.as_str(), p.tier, p.fee, p.lock), (hex::encode([7; 32]).as_str(), 1, 20_000, 900));
        assert_eq!((p.at.value, p.at.height, p.at.pos, p.at.spent), (60_000, 100, 0, None));
        assert_eq!(l.registrations.len(), 1);
        assert_eq!((l.registrations[0].at.op.vout, l.registrations[0].at.value), (1, 10_000_000));
        // the escrow is spent in block 103; the bond in 104
        l.absorb(103, "h103", &[tx(5, &[(1, 0)], &[(0.0006, "5120ee")], None)]);
        l.absorb(104, "h104", &[tx(6, &[(2, 1)], &[(0.1, "5120ee")], None)]);
        assert_eq!(l.postings[0].at.spent, Some(103));
        assert_eq!(l.registrations[0].at.spent, Some(104));
        assert!(!l.postings[0].at.released);
        // a block already read changes nothing
        l.absorb(103, "other", &[tx(9, &[], &[(0.0006, "5120aa")], Some(&post))]);
        assert_eq!(l.postings.len(), 1);
        // the chain reorganises from 103: both are unspent again, and can be spent again
        l.truncate(103);
        assert_eq!((l.tip(), l.postings[0].at.spent, l.registrations[0].at.spent), (Some(100), None, None));
        // this time by a release: the spend carries the release record
        l.absorb(103, "h103b", &[tx(7, &[(1, 0)], &[(0.0006, "5120ee")], Some(&release_record()))]);
        assert_eq!((l.postings[0].at.spent, l.postings[0].at.released), (Some(103), true));
        assert_eq!(l.hash_at(103), Some("h103b"));
        // cut back below the records: nothing is left
        l.truncate(100);
        assert!(l.postings.is_empty() && l.registrations.is_empty() && l.tip().is_none());
    }

    #[test]
    fn anchors_count_from_the_first_block_that_holds_them() {
        let (a, b, c) = (hex::encode([1u8; 32]), hex::encode([2u8; 32]), hex::encode([3u8; 32]));
        // one id is its own root; several are anchored under one root, in the order listed
        assert_eq!(checkpoint_root(&[a.clone()]), Some(a.clone()));
        let root = checkpoint_root(&[a.clone(), b.clone()]).unwrap();
        assert_ne!(Some(root.clone()), checkpoint_root(&[b.clone(), a.clone()]));
        assert!(checkpoint_root(&[]).is_none() && checkpoint_root(&["zz".into(), a.clone()]).is_none());
        let rec = |r: &str| anchor_record(&<[u8; 32]>::try_from(hex::decode(r).unwrap()).unwrap());
        let mut l = Ledger::default();
        l.absorb(200, "h200", &[tx(1, &[], &[(1.0, "5120aa")], Some(&rec(&root)))]);
        // the same root anchored again later, and a single id anchored alone
        l.absorb(203, "h203", &[tx(2, &[], &[], Some(&rec(&root))), tx(3, &[], &[], Some(&rec(&c)))]);
        assert_eq!((l.anchored(&root), l.anchored(&c), l.anchored(&a)), (Some(200), Some(203), None));
        // a record of another length is not an anchor
        l.absorb(204, "h204", &[tx(4, &[], &[], Some(&rec(&b)[..36]))]);
        assert_eq!(l.anchored(&b), None);
        // a reorganisation takes back what it confirmed
        l.truncate(203);
        assert_eq!((l.anchored(&root), l.anchored(&c)), (Some(200), None));
    }

    /// An incident record counts only with the pool's signature, which the chain shows in the
    /// witness of the input it spends: a record on a transaction the pool did not sign is not read.
    #[test]
    fn an_incident_counts_only_with_the_pools_signature() {
        let pool = key(9);
        let other = key(8);
        let case = [7u8; 32];
        let script = |k: &XOnlyPublicKey| {
            let mut s = vec![0x20];
            s.extend_from_slice(&key(3).serialize());
            s.push(0xad);
            s.push(0x20);
            s.extend_from_slice(&k.serialize());
            s.push(0xac);
            hex::encode(s)
        };
        let control = hex::encode([0xc0u8; 33]);
        let tx = |id: u8, wit: Value| json!({"txid": txid(id), "vin": [{"txid": txid(1), "vout": 0, "txinwitness": wit}],
            "vout": [{"value": 0.001, "scriptPubKey": {"hex": "51"}}, {"value": 0, "scriptPubKey": {"hex": opret(&incident_record(&case))}}]});
        let mut l = Ledger::default();
        l.absorb(10, "a", &[
            // a key-path spend: one signature, no script, nobody's word
            tx(20, json!(["00"])),
            // a script that ends by checking some other key
            tx(21, json!(["00", "00", script(&other), control])),
        ]);
        assert!(l.incident(&hex::encode(case), &pool).is_none());
        l.absorb(11, "b", &[tx(22, json!(["00", "00", script(&pool), control]))]);
        let i = l.incident(&hex::encode(case), &pool).expect("read");
        assert_eq!((i.height, i.signed_by.clone()), (11, vec![pool]));
        l.truncate(11);
        assert!(l.incident(&hex::encode(case), &pool).is_none());
    }
}
