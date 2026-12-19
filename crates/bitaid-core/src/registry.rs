//! Private asset records (Specification §5.1.1): signed record framing, the BAAR v1 registry batch,
//! and the two proof routes that date it, a direct Bitcoin OP_RETURN (BAAR v1) and an optional
//! OpenTimestamps (OTS) proof. Everything here is pure and offline: no network requests, no keys
//! beyond what the caller passes in. Encryption, grants and storage belong to the wallet.
//!
//! Byte-level choices the Specification leaves open are marked PROVISIONAL and listed in
//! `design/asset_registry.md`; change them only together with the test vectors.

use bitcoin::consensus::encode::deserialize;
use bitcoin::hashes::{sha256, sha256d, Hash, HashEngine};
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::Transaction;
use serde::{Deserialize, Serialize};

/// SHA-256 of an ASCII tag followed by `data` (plain concatenation, as §5.1.1 specifies; not a
/// BIP340 tagged hash).
pub fn tag_hash(tag: &str, data: &[u8]) -> [u8; 32] {
    let mut e = sha256::Hash::engine();
    e.input(tag.as_bytes());
    e.input(data);
    sha256::Hash::from_engine(e).to_byte_array()
}

fn sha(data: &[u8]) -> [u8; 32] {
    sha256::Hash::hash(data).to_byte_array()
}

// ---------------------------------------------------------------------------------------------
// Signed record framing
// ---------------------------------------------------------------------------------------------

/// The signed object types of §5.1.1. Each signs under its own domain `bitaid-asset-TYPE-v1`; a
/// signature under any other type is rejected.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RecordType {
    Manifest,
    Grant,
    Transfer,
    Release,
    Delegation,
    TrackerAssoc,
    History,
    Summary,
    LiveGrant,
    HistoryGrant,
}

impl RecordType {
    pub fn domain(self) -> &'static str {
        match self {
            RecordType::Manifest => "bitaid-asset-manifest-v1",
            RecordType::Grant => "bitaid-asset-grant-v1",
            RecordType::Transfer => "bitaid-asset-transfer-v1",
            RecordType::Release => "bitaid-asset-release-v1",
            RecordType::Delegation => "bitaid-asset-delegation-v1",
            RecordType::TrackerAssoc => "bitaid-asset-tracker-assoc-v1",
            RecordType::History => "bitaid-asset-history-v1",
            RecordType::Summary => "bitaid-asset-summary-v1",
            RecordType::LiveGrant => "bitaid-asset-live-grant-v1",
            RecordType::HistoryGrant => "bitaid-asset-history-grant-v1",
        }
    }
}

/// Length-delimited field writer. PROVISIONAL: each field is a Bitcoin CompactSize length followed
/// by its bytes; fixed-size fields (keys, salts, digests) are written the same way so that a parser
/// never needs to know the schema to split fields.
#[derive(Default, Clone)]
pub struct Fields(Vec<u8>);

impl Fields {
    pub fn new() -> Self {
        Fields(Vec::new())
    }
    pub fn bytes(mut self, b: &[u8]) -> Self {
        write_compact(&mut self.0, b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }
    pub fn u8(self, v: u8) -> Self {
        self.bytes(&[v])
    }
    pub fn u32(self, v: u32) -> Self {
        self.bytes(&v.to_le_bytes())
    }
    pub fn into_vec(self) -> Vec<u8> {
        self.0
    }
}

fn write_compact(out: &mut Vec<u8>, n: u64) {
    match n {
        0..=0xfc => out.push(n as u8),
        0xfd..=0xffff => {
            out.push(0xfd);
            out.extend_from_slice(&(n as u16).to_le_bytes())
        }
        0x10000..=0xffff_ffff => {
            out.push(0xfe);
            out.extend_from_slice(&(n as u32).to_le_bytes())
        }
        _ => {
            out.push(0xff);
            out.extend_from_slice(&n.to_le_bytes())
        }
    }
}

/// Splits a length-delimited body back into fields; `None` on any malformed or non-minimal length.
pub fn split_fields(mut b: &[u8]) -> Option<Vec<&[u8]>> {
    let mut out = Vec::new();
    while !b.is_empty() {
        let (n, used) = read_compact(b)?;
        b = &b[used..];
        if (b.len() as u64) < n {
            return None;
        }
        let (f, rest) = b.split_at(n as usize);
        out.push(f);
        b = rest;
    }
    Some(out)
}

fn read_compact(b: &[u8]) -> Option<(u64, usize)> {
    let first = *b.first()?;
    let (n, used) = match first {
        0..=0xfc => (first as u64, 1),
        0xfd => (u16::from_le_bytes(b.get(1..3)?.try_into().ok()?) as u64, 3),
        0xfe => (u32::from_le_bytes(b.get(1..5)?.try_into().ok()?) as u64, 5),
        0xff => (u64::from_le_bytes(b.get(1..9)?.try_into().ok()?), 9),
    };
    // reject non-minimal encodings, so one body has exactly one serialization
    let minimal = match used {
        1 => true,
        3 => n >= 0xfd,
        5 => n > 0xffff,
        _ => n > 0xffff_ffff,
    };
    minimal.then_some((n, used))
}

/// The message a record's key signs: `SHA256(domain || body)`.
pub fn signing_digest(t: RecordType, body: &[u8]) -> [u8; 32] {
    tag_hash(t.domain(), body)
}

/// A signed record as stored and hashed into a leaf: `domain || body || BIP340 signature (64)`.
pub fn sign_record(t: RecordType, body: &[u8], key: &Keypair) -> Vec<u8> {
    let secp = Secp256k1::new();
    let msg = Message::from_digest(signing_digest(t, body));
    let sig = secp.sign_schnorr(&msg, key);
    let mut out = Vec::with_capacity(t.domain().len() + body.len() + 64);
    out.extend_from_slice(t.domain().as_bytes());
    out.extend_from_slice(body);
    out.extend_from_slice(sig.as_ref());
    out
}

/// Verifies a signed record of type `t` under `signer` and returns its body. Fails on a different
/// type's domain, a truncated record or a bad signature.
pub fn verify_record<'a>(
    t: RecordType,
    signed: &'a [u8],
    signer: &XOnlyPublicKey,
) -> Result<&'a [u8], RegistryError> {
    let d = t.domain().as_bytes();
    if signed.len() < d.len() + 64 || &signed[..d.len()] != d {
        return Err(RegistryError::WrongType);
    }
    let body = &signed[d.len()..signed.len() - 64];
    let sig = schnorr::Signature::from_slice(&signed[signed.len() - 64..])
        .map_err(|_| RegistryError::BadSignature)?;
    let msg = Message::from_digest(signing_digest(t, body));
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &msg, signer)
        .map_err(|_| RegistryError::BadSignature)?;
    Ok(body)
}

// ---------------------------------------------------------------------------------------------
// Manifest and attachment commitments
// ---------------------------------------------------------------------------------------------

/// How the item was acquired (§5.1.1 "Acquisition evidence"), labelled separately from the item type.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum Acquisition {
    PurchaseReceipt = 1,
    BillOfSale = 2,
    SignedTransfer = 3,
    PriorPossessionOnly = 4,
}

impl Acquisition {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(Acquisition::PurchaseReceipt),
            2 => Some(Acquisition::BillOfSale),
            3 => Some(Acquisition::SignedTransfer),
            4 => Some(Acquisition::PriorPossessionOnly),
            _ => None,
        }
    }
}

/// How the item is identified: a serial number, or several close photographs of distinguishing marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum MarkType {
    Serial = 1,
    DistinguishingMarks = 2,
}

impl MarkType {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(MarkType::Serial),
            2 => Some(MarkType::DistinguishingMarks),
            _ => None,
        }
    }
}

/// `SHA256("bitaid-asset-file-v1" || file_id || role || salt || SHA256(original bytes))`, with the
/// variable fields length-delimited. Salt and raw digest stay outside the manifest and are released
/// only with the file key.
pub fn file_commitment(
    file_id: &[u8],
    role: &str,
    salt: &[u8; 32],
    file_digest: &[u8; 32],
) -> [u8; 32] {
    let body = Fields::new()
        .bytes(file_id)
        .bytes(role.as_bytes())
        .bytes(salt)
        .bytes(file_digest)
        .into_vec();
    tag_hash("bitaid-asset-file-v1", &body)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Attachment {
    pub file_id: Vec<u8>,
    pub role: String,
    pub commitment: [u8; 32],
}

/// The canonical, versioned manifest an item key signs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Manifest {
    pub version: u8,
    pub item_key: XOnlyPublicKey,
    pub salt: [u8; 32],
    pub acquisition: Acquisition,
    pub mark: MarkType,
    /// Sorted by unique file ID when encoded; duplicates are rejected.
    pub attachments: Vec<Attachment>,
}

impl Manifest {
    /// The body to sign. `None` if two attachments share a file ID.
    pub fn body(&self) -> Option<Vec<u8>> {
        let mut atts = self.attachments.clone();
        atts.sort_by(|a, b| a.file_id.cmp(&b.file_id));
        if atts.windows(2).any(|w| w[0].file_id == w[1].file_id) {
            return None;
        }
        let mut f = Fields::new()
            .u8(self.version)
            .bytes(&self.item_key.serialize())
            .bytes(&self.salt)
            .u8(self.acquisition as u8)
            .u8(self.mark as u8)
            .u32(atts.len() as u32);
        for a in &atts {
            f = f
                .bytes(&a.file_id)
                .bytes(a.role.as_bytes())
                .bytes(&a.commitment);
        }
        Some(f.into_vec())
    }

    /// Signed with the item's own key (a fresh key per item).
    pub fn sign(&self, item: &Keypair) -> Option<Vec<u8>> {
        if item.x_only_public_key().0 != self.item_key {
            return None;
        }
        Some(sign_record(RecordType::Manifest, &self.body()?, item))
    }

    /// Parses a canonical length-delimited manifest body back into a [`Manifest`].
    pub fn parse(body: &[u8]) -> Result<Self, RegistryError> {
        let fields = split_fields(body).ok_or(RegistryError::WrongType)?;
        if fields.len() < 6
            || fields[0].len() != 1
            || fields[3].len() != 1
            || fields[4].len() != 1
            || fields[5].len() != 4
        {
            return Err(RegistryError::WrongType);
        }
        let version = fields[0][0];
        if version != 1 {
            return Err(RegistryError::WrongType);
        }
        let item_key =
            XOnlyPublicKey::from_slice(fields[1]).map_err(|_| RegistryError::WrongType)?;
        let salt: [u8; 32] = fields[2].try_into().map_err(|_| RegistryError::WrongType)?;
        let acquisition = Acquisition::from_u8(fields[3][0]).ok_or(RegistryError::WrongType)?;
        let mark = MarkType::from_u8(fields[4][0]).ok_or(RegistryError::WrongType)?;
        let count = u32::from_le_bytes(fields[5].try_into().unwrap()) as usize;
        if fields.len() != 6 + count * 3 {
            return Err(RegistryError::WrongType);
        }
        let mut attachments = Vec::with_capacity(count);
        for chunk in fields[6..].chunks_exact(3) {
            let file_id = chunk[0].to_vec();
            if attachments
                .last()
                .is_some_and(|prev: &Attachment| prev.file_id >= file_id)
            {
                return Err(RegistryError::WrongType);
            }
            let role = std::str::from_utf8(chunk[1])
                .map_err(|_| RegistryError::WrongType)?
                .to_string();
            let commitment: [u8; 32] = chunk[2].try_into().map_err(|_| RegistryError::WrongType)?;
            attachments.push(Attachment {
                file_id,
                role,
                commitment,
            });
        }
        Ok(Manifest {
            version,
            item_key,
            salt,
            acquisition,
            mark,
            attachments,
        })
    }
}

/// Checks that a disclosed file matches the manifest's commitment for `file_id`.
pub fn check_file(manifest: &Manifest, file_id: &[u8], salt: &[u8; 32], bytes: &[u8]) -> bool {
    manifest.attachments.iter().any(|a| {
        a.file_id == file_id && a.commitment == file_commitment(file_id, &a.role, salt, &sha(bytes))
    })
}

// ---------------------------------------------------------------------------------------------
// Registry batch (BAAR v1)
// ---------------------------------------------------------------------------------------------

/// Leaf types; item, transfer, release, history and summary leaves are never interchangeable.
#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum LeafKind {
    Item,
    Transfer,
    Release,
    History,
    Summary,
}

impl LeafKind {
    pub fn tag(self) -> &'static str {
        match self {
            LeafKind::Item => "bitaid-asset-leaf-v1",
            LeafKind::Transfer => "bitaid-asset-transfer-leaf-v1",
            LeafKind::Release => "bitaid-asset-release-leaf-v1",
            LeafKind::History => "bitaid-asset-history-leaf-v1",
            LeafKind::Summary => "bitaid-asset-summary-leaf-v1",
        }
    }
}

/// A batch leaf: `SHA256(leaf tag || signed record)`.
pub fn leaf(kind: LeafKind, signed_record: &[u8]) -> [u8; 32] {
    tag_hash(kind.tag(), signed_record)
}

pub fn node(left: &[u8; 32], right: &[u8; 32]) -> [u8; 32] {
    let mut b = [0u8; 64];
    b[..32].copy_from_slice(left);
    b[32..].copy_from_slice(right);
    tag_hash("bitaid-asset-node-v1", &b)
}

/// Pairs adjacent hashes in order; an odd final node is promoted unchanged; a single leaf is its
/// own root. `None` for an empty batch.
pub fn batch_root(leaves: &[[u8; 32]]) -> Option<[u8; 32]> {
    if leaves.is_empty() {
        return None;
    }
    let mut level = leaves.to_vec();
    while level.len() > 1 {
        level = level
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    node(&c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect();
    }
    Some(level[0])
}

/// What a wallet keeps to show its leaf is in a batch.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BatchPath {
    pub index: u32,
    pub size: u32,
    /// Siblings bottom-up, one per level at which the node had a sibling (promotions add none).
    pub siblings: Vec<[u8; 32]>,
}

pub fn batch_path(leaves: &[[u8; 32]], index: usize) -> Option<BatchPath> {
    if index >= leaves.len() {
        return None;
    }
    let mut level = leaves.to_vec();
    let mut i = index;
    let mut siblings = Vec::new();
    while level.len() > 1 {
        let sib = i ^ 1;
        if sib < level.len() {
            siblings.push(level[sib]);
        }
        level = level
            .chunks(2)
            .map(|c| {
                if c.len() == 2 {
                    node(&c[0], &c[1])
                } else {
                    c[0]
                }
            })
            .collect();
        i /= 2;
    }
    Some(BatchPath {
        index: index as u32,
        size: leaves.len() as u32,
        siblings,
    })
}

/// Rebuilds the root from a leaf and its path. The batch size fixes where promotions happen, so a
/// path with too many or too few siblings, or an index outside the batch, is rejected.
pub fn root_from_path(leaf_hash: &[u8; 32], p: &BatchPath) -> Option<[u8; 32]> {
    if p.size == 0 || p.index >= p.size {
        return None;
    }
    let (mut h, mut i, mut n) = (*leaf_hash, p.index as u64, p.size as u64);
    let mut sibs = p.siblings.iter();
    while n > 1 {
        if i ^ 1 < n {
            let s = sibs.next()?;
            h = if i % 2 == 0 { node(&h, s) } else { node(s, &h) };
        }
        i /= 2;
        n = n.div_ceil(2);
    }
    sibs.next().is_none().then_some(h)
}

pub const BAAR_MAGIC: &[u8; 4] = b"BAAR";
pub const BAAR_V1: u8 = 0x01;

/// The 37 bytes both proof routes commit to: `BAAR || 0x01 || root`.
pub fn baar_payload(root: &[u8; 32]) -> [u8; 37] {
    let mut p = [0u8; 37];
    p[..4].copy_from_slice(BAAR_MAGIC);
    p[4] = BAAR_V1;
    p[5..].copy_from_slice(root);
    p
}

// ---------------------------------------------------------------------------------------------
// Proof routes
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RegistryError {
    WrongType,
    BadSignature,
    BadPath,
    /// The transaction carries no OP_RETURN with exactly the expected 37 bytes.
    PayloadMissing,
    BadTransaction,
    BadMerkleBranch,
    /// The header for the attested height is outside the locally validated range (§7.2).
    HeaderUnavailable(u32),
    Ots(String),
}

/// The transaction Merkle root inside an 80-byte header: bytes 36..68, internal byte order.
pub fn header_merkle_root(header: &[u8; 80]) -> [u8; 32] {
    header[36..68].try_into().unwrap()
}

pub fn header_hash(header: &[u8; 80]) -> [u8; 32] {
    sha256d::Hash::hash(header).to_byte_array()
}

/// A direct BAAR v1 proof as saved after confirmation.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct DirectProof {
    pub raw_tx: Vec<u8>,
    pub height: u32,
    pub tx_index: u32,
    pub tx_count: u32,
    /// The transaction Merkle branch, bottom-up, internal byte order.
    pub branch: Vec<[u8; 32]>,
}

/// Verifies a direct proof against the validated header at `proof.height` (§5.1.1, "Direct Bitcoin
/// proof"). Returns the block hash. The caller supplies only headers from its own §7.2 chain.
pub fn verify_direct(
    payload: &[u8; 37],
    proof: &DirectProof,
    header_at: &dyn Fn(u32) -> Option<[u8; 80]>,
) -> Result<[u8; 32], RegistryError> {
    // a 64-byte transaction can be confused with an inner Merkle node; Bitcoin Core rejects them
    if proof.raw_tx.len() == 64 {
        return Err(RegistryError::BadTransaction);
    }
    let tx: Transaction = deserialize(&proof.raw_tx).map_err(|_| RegistryError::BadTransaction)?;
    let carries = tx.output.iter().any(|o| {
        let s = o.script_pubkey.as_bytes();
        // OP_RETURN, then a single push of exactly 37 bytes
        s.len() == 39 && s[0] == 0x6a && s[1] == 37 && &s[2..] == payload
    });
    if !carries {
        return Err(RegistryError::PayloadMissing);
    }
    if proof.tx_count == 0 || proof.tx_index >= proof.tx_count {
        return Err(RegistryError::BadMerkleBranch);
    }
    // the branch length is fixed by the transaction count
    let depth = 32 - (proof.tx_count - 1).leading_zeros();
    if proof.tx_count > 1 && proof.branch.len() != depth as usize
        || proof.tx_count == 1 && !proof.branch.is_empty()
    {
        return Err(RegistryError::BadMerkleBranch);
    }
    let mut h = tx.compute_txid().to_byte_array();
    let mut i = proof.tx_index;
    for s in &proof.branch {
        let mut b = [0u8; 64];
        if i & 1 == 1 {
            b[..32].copy_from_slice(s);
            b[32..].copy_from_slice(&h);
        } else {
            b[..32].copy_from_slice(&h);
            b[32..].copy_from_slice(s);
        }
        h = sha256d::Hash::hash(&b).to_byte_array();
        i >>= 1;
    }
    let header = header_at(proof.height).ok_or(RegistryError::HeaderUnavailable(proof.height))?;
    if header_merkle_root(&header) != h {
        return Err(RegistryError::BadMerkleBranch);
    }
    Ok(header_hash(&header))
}

/// Prior-record credit needs six confirmations counting the inclusion block (§5.1.1 "Prior
/// evidence"); chronology still uses the inclusion height.
pub fn prior_credit(inclusion_height: u32, tip_height: u32) -> bool {
    tip_height >= inclusion_height && tip_height - inclusion_height + 1 >= 6
}

/// OpenTimestamps reader for the provisional profile of §5.1.1.
pub mod ots {
    use super::*;

    pub const MAGIC: &[u8] = b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
    pub const BITCOIN_TAG: [u8; 8] = [0x05, 0x88, 0x96, 0x0d, 0x73, 0xd7, 0x19, 0x01];
    pub const PENDING_TAG: [u8; 8] = [0x83, 0xdf, 0xe3, 0x0d, 0x2e, 0xf9, 0x0c, 0x8e];

    pub const MAX_FILE: usize = 64 * 1024;
    pub const MAX_BYTES: usize = 4096;
    pub const MAX_PATH_OPS: usize = 128;
    pub const MAX_TREE_OPS: usize = 512;
    pub const MAX_TERMINALS: usize = 16;

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Attestation {
        Bitcoin { height: u32 },
        Pending,
        Unknown,
    }

    /// One terminal of the timestamp tree: the message reached and the attestation on it.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Terminal {
        pub ops: usize,
        pub digest: Vec<u8>,
        pub attestation: Attestation,
    }

    #[derive(Clone, Debug)]
    pub struct Proof {
        pub file_digest: [u8; 32],
        pub terminals: Vec<Terminal>,
    }

    fn err<T>(m: &str) -> Result<T, RegistryError> {
        Err(RegistryError::Ots(m.into()))
    }

    struct Reader<'a> {
        b: &'a [u8],
        pos: usize,
        tree_ops: usize,
    }

    impl Reader<'_> {
        fn byte(&mut self) -> Result<u8, RegistryError> {
            let v = *self
                .b
                .get(self.pos)
                .ok_or(RegistryError::Ots("truncated".into()))?;
            self.pos += 1;
            Ok(v)
        }
        fn take(&mut self, n: usize) -> Result<&[u8], RegistryError> {
            if self.b.len() - self.pos < n {
                return err("truncated");
            }
            let s = &self.b[self.pos..self.pos + n];
            self.pos += n;
            Ok(s)
        }
        /// OTS varuint: unsigned LEB128.
        fn varuint(&mut self) -> Result<u64, RegistryError> {
            let mut v: u64 = 0;
            for shift in (0..64).step_by(7) {
                let b = self.byte()?;
                v |= ((b & 0x7f) as u64) << shift;
                if b & 0x80 == 0 {
                    return Ok(v);
                }
            }
            err("varuint too long")
        }
        fn varbytes(&mut self, max: usize) -> Result<Vec<u8>, RegistryError> {
            let n = self.varuint()? as usize;
            if n > max {
                return err("operand over limit");
            }
            Ok(self.take(n)?.to_vec())
        }

        fn timestamp(
            &mut self,
            msg: Vec<u8>,
            depth: usize,
            out: &mut Vec<Terminal>,
        ) -> Result<(), RegistryError> {
            let mut tag = self.byte()?;
            while tag == 0xff {
                let t = self.byte()?;
                self.item(t, msg.clone(), depth, out)?;
                tag = self.byte()?;
            }
            self.item(tag, msg, depth, out)
        }

        fn item(
            &mut self,
            tag: u8,
            msg: Vec<u8>,
            depth: usize,
            out: &mut Vec<Terminal>,
        ) -> Result<(), RegistryError> {
            if tag == 0x00 {
                let atag: [u8; 8] = self.take(8)?.try_into().unwrap();
                let payload = self.varbytes(MAX_BYTES)?;
                let attestation = if atag == BITCOIN_TAG {
                    let mut r = Reader {
                        b: &payload,
                        pos: 0,
                        tree_ops: 0,
                    };
                    let h = r.varuint()?;
                    if r.pos != payload.len() || h > u32::MAX as u64 {
                        return err("malformed Bitcoin attestation");
                    }
                    Attestation::Bitcoin { height: h as u32 }
                } else if atag == PENDING_TAG {
                    Attestation::Pending
                } else {
                    Attestation::Unknown
                };
                if out.len() >= MAX_TERMINALS {
                    return err("too many terminal branches");
                }
                out.push(Terminal {
                    ops: depth,
                    digest: msg,
                    attestation,
                });
                return Ok(());
            }
            if depth >= MAX_PATH_OPS {
                return err("path over operation limit");
            }
            self.tree_ops += 1;
            if self.tree_ops > MAX_TREE_OPS {
                return err("tree over operation limit");
            }
            let next = match tag {
                0x08 => sha(&msg).to_vec(),
                0xf0 | 0xf1 => {
                    let arg = self.varbytes(MAX_BYTES)?;
                    if arg.is_empty() {
                        return err("empty operand");
                    }
                    let mut m = Vec::with_capacity(msg.len() + arg.len());
                    if tag == 0xf0 {
                        m.extend_from_slice(&msg);
                        m.extend_from_slice(&arg);
                    } else {
                        m.extend_from_slice(&arg);
                        m.extend_from_slice(&msg);
                    }
                    m
                }
                t => {
                    return Err(RegistryError::Ots(format!(
                        "prohibited operation 0x{t:02x}"
                    )))
                }
            };
            if next.len() > MAX_BYTES {
                return err("intermediate result over limit");
            }
            self.timestamp(next, depth + 1, out)
        }
    }

    /// Parses a detached `.ots` file under the profile. Any malformed structure, trailing byte,
    /// prohibited operation or limit violation rejects the whole file.
    pub fn parse(file: &[u8]) -> Result<Proof, RegistryError> {
        if file.len() > MAX_FILE {
            return err("file over 64 KiB");
        }
        let mut r = Reader {
            b: file,
            pos: 0,
            tree_ops: 0,
        };
        if r.take(MAGIC.len())? != MAGIC {
            return err("not an OpenTimestamps proof");
        }
        if r.varuint()? != 1 {
            return err("unsupported version");
        }
        if r.byte()? != 0x08 {
            return err("file hash is not SHA-256");
        }
        let file_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
        let mut terminals = Vec::new();
        r.timestamp(file_digest.to_vec(), 0, &mut terminals)?;
        if r.pos != file.len() {
            return err("trailing bytes");
        }
        Ok(Proof {
            file_digest,
            terminals,
        })
    }

    /// One verified Bitcoin attestation.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Verified {
        pub height: u32,
        pub block_hash: [u8; 32],
    }

    /// Verifies an OTS proof for the 37 BAAR bytes against locally validated headers. Pending and
    /// unknown attestations are skipped; a Bitcoin branch whose header is unavailable is reported
    /// separately (locally unverifiable, never assumed). Returns the matches, earliest first.
    pub fn verify(
        payload: &[u8; 37],
        file: &[u8],
        header_at: &dyn Fn(u32) -> Option<[u8; 80]>,
    ) -> Result<(Vec<Verified>, Vec<u32>), RegistryError> {
        let p = parse(file)?;
        if p.file_digest != sha(payload) {
            return err("file digest does not match the BAAR bytes");
        }
        let mut ok = Vec::new();
        let mut unverifiable = Vec::new();
        for t in &p.terminals {
            if let Attestation::Bitcoin { height } = t.attestation {
                match header_at(height) {
                    Some(h) if t.digest.as_slice() == header_merkle_root(&h) => ok.push(Verified {
                        height,
                        block_hash: header_hash(&h),
                    }),
                    Some(_) => {}
                    None => unverifiable.push(height),
                }
            }
        }
        ok.sort_by_key(|v| v.height);
        ok.dedup();
        Ok((ok, unverifiable))
    }

    /// Validated operation in an OpenTimestamps tree under the §5.1.1 profile.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum Op {
        Sha256,
        Append(Vec<u8>),
        Prepend(Vec<u8>),
    }

    /// Raw attestation carried at a terminal branch of an OpenTimestamps tree.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum RawAttestation {
        Bitcoin { height: u32 },
        Pending { uri: String },
        Unknown { tag: [u8; 8], payload: Vec<u8> },
    }

    /// One child branch in an OpenTimestamps timestamp node.
    #[derive(Clone, Debug, PartialEq, Eq)]
    pub enum NodeItem {
        Op {
            op: Op,
            digest: Vec<u8>,
            next: Timestamp,
        },
        Attestation {
            digest: Vec<u8>,
            attestation: RawAttestation,
        },
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct Timestamp {
        pub items: Vec<NodeItem>,
    }

    #[derive(Clone, Debug, PartialEq, Eq)]
    pub struct DetachedProof {
        pub file_digest: [u8; 32],
        pub timestamp: Timestamp,
    }

    fn write_varuint(out: &mut Vec<u8>, mut n: u64) {
        loop {
            let b = (n & 0x7f) as u8;
            n >>= 7;
            if n == 0 {
                out.push(b);
                break;
            }
            out.push(b | 0x80);
        }
    }

    fn write_varbytes(out: &mut Vec<u8>, b: &[u8]) {
        write_varuint(out, b.len() as u64);
        out.extend_from_slice(b);
    }

    impl Reader<'_> {
        fn parse_ts(
            &mut self,
            msg: Vec<u8>,
            depth: usize,
            terminals: &mut usize,
        ) -> Result<Timestamp, RegistryError> {
            let mut items = Vec::new();
            let mut tag = self.byte()?;
            while tag == 0xff {
                let t = self.byte()?;
                items.push(self.parse_item(t, msg.clone(), depth, terminals)?);
                tag = self.byte()?;
            }
            items.push(self.parse_item(tag, msg, depth, terminals)?);
            Ok(Timestamp { items })
        }

        fn parse_item(
            &mut self,
            tag: u8,
            msg: Vec<u8>,
            depth: usize,
            terminals: &mut usize,
        ) -> Result<NodeItem, RegistryError> {
            if tag == 0x00 {
                let atag: [u8; 8] = self.take(8)?.try_into().unwrap();
                let payload = self.varbytes(MAX_BYTES)?;
                let attestation = if atag == BITCOIN_TAG {
                    let mut r = Reader {
                        b: &payload,
                        pos: 0,
                        tree_ops: 0,
                    };
                    let h = r.varuint()?;
                    if r.pos != payload.len() || h > u32::MAX as u64 {
                        return err("malformed Bitcoin attestation");
                    }
                    RawAttestation::Bitcoin { height: h as u32 }
                } else if atag == PENDING_TAG {
                    let mut r = Reader {
                        b: &payload,
                        pos: 0,
                        tree_ops: 0,
                    };
                    let uri_bytes = r.varbytes(MAX_BYTES)?;
                    if r.pos != payload.len() {
                        return err("malformed pending attestation");
                    }
                    let uri = String::from_utf8(uri_bytes)
                        .map_err(|_| RegistryError::Ots("non-utf8 pending calendar URI".into()))?;
                    RawAttestation::Pending { uri }
                } else {
                    RawAttestation::Unknown { tag: atag, payload }
                };
                if *terminals >= MAX_TERMINALS {
                    return err("too many terminal branches");
                }
                *terminals += 1;
                return Ok(NodeItem::Attestation {
                    digest: msg,
                    attestation,
                });
            }
            if depth >= MAX_PATH_OPS {
                return err("path over operation limit");
            }
            self.tree_ops += 1;
            if self.tree_ops > MAX_TREE_OPS {
                return err("tree over operation limit");
            }
            let (op, next_msg) = match tag {
                0x08 => (Op::Sha256, sha(&msg).to_vec()),
                0xf0 | 0xf1 => {
                    let arg = self.varbytes(MAX_BYTES)?;
                    if arg.is_empty() {
                        return err("empty operand");
                    }
                    let mut m = Vec::with_capacity(msg.len() + arg.len());
                    if tag == 0xf0 {
                        m.extend_from_slice(&msg);
                        m.extend_from_slice(&arg);
                        (Op::Append(arg), m)
                    } else {
                        m.extend_from_slice(&arg);
                        m.extend_from_slice(&msg);
                        (Op::Prepend(arg), m)
                    }
                }
                t => {
                    return Err(RegistryError::Ots(format!(
                        "prohibited operation 0x{t:02x}"
                    )))
                }
            };
            if next_msg.len() > MAX_BYTES {
                return err("intermediate result over limit");
            }
            let next = self.parse_ts(next_msg.clone(), depth + 1, terminals)?;
            Ok(NodeItem::Op {
                op,
                digest: next_msg,
                next,
            })
        }
    }

    /// Parses a detached `.ots` file into a full AST under the §5.1.1 profile.
    pub fn parse_tree(file: &[u8]) -> Result<DetachedProof, RegistryError> {
        if file.len() > MAX_FILE {
            return err("file over 64 KiB");
        }
        let mut r = Reader {
            b: file,
            pos: 0,
            tree_ops: 0,
        };
        if r.take(MAGIC.len())? != MAGIC {
            return err("not an OpenTimestamps proof");
        }
        if r.varuint()? != 1 {
            return err("unsupported version");
        }
        if r.byte()? != 0x08 {
            return err("file hash is not SHA-256");
        }
        let file_digest: [u8; 32] = r.take(32)?.try_into().unwrap();
        let mut terms = 0usize;
        let timestamp = r.parse_ts(file_digest.to_vec(), 0, &mut terms)?;
        if r.pos != file.len() {
            return err("trailing bytes");
        }
        Ok(DetachedProof {
            file_digest,
            timestamp,
        })
    }

    /// Parses a raw calendar response (`POST /digest` or `GET /timestamp/<hex>`) starting from `start_msg`.
    pub fn parse_fragment(start_msg: &[u8], fragment: &[u8]) -> Result<Timestamp, RegistryError> {
        if fragment.len() > MAX_FILE {
            return err("calendar fragment over 64 KiB");
        }
        if start_msg.len() > MAX_BYTES {
            return err("start digest over limit");
        }
        let mut r = Reader {
            b: fragment,
            pos: 0,
            tree_ops: 0,
        };
        let mut terms = 0usize;
        let ts = r.parse_ts(start_msg.to_vec(), 0, &mut terms)?;
        if r.pos != fragment.len() {
            return err("trailing bytes in calendar fragment");
        }
        Ok(ts)
    }

    fn serialize_ts(ts: &Timestamp, out: &mut Vec<u8>) -> Result<(), RegistryError> {
        if ts.items.is_empty() {
            return err("empty timestamp node");
        }
        for (i, item) in ts.items.iter().enumerate() {
            if i + 1 < ts.items.len() {
                out.push(0xff);
            }
            match item {
                NodeItem::Op { op, next, .. } => {
                    match op {
                        Op::Sha256 => out.push(0x08),
                        Op::Append(arg) => {
                            if arg.is_empty() || arg.len() > MAX_BYTES {
                                return err("invalid append operand");
                            }
                            out.push(0xf0);
                            write_varbytes(out, arg);
                        }
                        Op::Prepend(arg) => {
                            if arg.is_empty() || arg.len() > MAX_BYTES {
                                return err("invalid prepend operand");
                            }
                            out.push(0xf1);
                            write_varbytes(out, arg);
                        }
                    }
                    serialize_ts(next, out)?;
                }
                NodeItem::Attestation { attestation, .. } => {
                    out.push(0x00);
                    match attestation {
                        RawAttestation::Bitcoin { height } => {
                            out.extend_from_slice(&BITCOIN_TAG);
                            let mut payload = Vec::new();
                            write_varuint(&mut payload, *height as u64);
                            write_varbytes(out, &payload);
                        }
                        RawAttestation::Pending { uri } => {
                            out.extend_from_slice(&PENDING_TAG);
                            let mut payload = Vec::new();
                            write_varbytes(&mut payload, uri.as_bytes());
                            write_varbytes(out, &payload);
                        }
                        RawAttestation::Unknown { tag, payload } => {
                            out.extend_from_slice(tag);
                            write_varbytes(out, payload);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Serializes a detached proof and validates it against the §5.1.1 reader profile.
    pub fn serialize_proof(proof: &DetachedProof) -> Result<Vec<u8>, RegistryError> {
        let mut out = Vec::with_capacity(MAGIC.len() + 34);
        out.extend_from_slice(MAGIC);
        write_varuint(&mut out, 1);
        out.push(0x08);
        out.extend_from_slice(&proof.file_digest);
        serialize_ts(&proof.timestamp, &mut out)?;
        parse(&out)?;
        Ok(out)
    }

    /// Computes `(file_digest = SHA256(baar_payload), blinded = SHA256(file_digest || nonce_16))`
    /// so calendars only see a fresh blinded digest (§5.1.1).
    pub fn blinded_commitment(
        baar_payload: &[u8; 37],
        nonce_16: &[u8; 16],
    ) -> ([u8; 32], [u8; 32]) {
        let file_digest = sha(baar_payload);
        let mut pre = [0u8; 48];
        pre[..32].copy_from_slice(&file_digest);
        pre[32..].copy_from_slice(nonce_16);
        (file_digest, sha(&pre))
    }

    /// Assembles one or more blinded calendar branches (`Append(nonce_16) -> SHA256 -> calendar_ts`)
    /// into a detached `.ots` file for `baar_payload`.
    pub fn build_blinded_proof(
        baar_payload: &[u8; 37],
        branches: &[([u8; 16], Timestamp)],
    ) -> Result<Vec<u8>, RegistryError> {
        if branches.is_empty() {
            return err("no calendar branches to assemble");
        }
        let mut items = Vec::with_capacity(branches.len());
        let file_digest = sha(baar_payload);
        for (nonce_16, cal_ts) in branches {
            let mut appended = Vec::with_capacity(48);
            appended.extend_from_slice(&file_digest);
            appended.extend_from_slice(nonce_16);
            let blinded = sha(&appended).to_vec();
            items.push(NodeItem::Op {
                op: Op::Append(nonce_16.to_vec()),
                digest: appended,
                next: Timestamp {
                    items: vec![NodeItem::Op {
                        op: Op::Sha256,
                        digest: blinded,
                        next: cal_ts.clone(),
                    }],
                },
            });
        }
        serialize_proof(&DetachedProof {
            file_digest,
            timestamp: Timestamp { items },
        })
    }

    fn collect_pending(ts: &Timestamp, out: &mut Vec<(String, Vec<u8>)>) {
        for item in &ts.items {
            match item {
                NodeItem::Op { next, .. } => collect_pending(next, out),
                NodeItem::Attestation {
                    digest,
                    attestation: RawAttestation::Pending { uri },
                } => {
                    out.push((uri.clone(), digest.clone()));
                }
                NodeItem::Attestation { .. } => {}
            }
        }
    }

    /// Lists `(calendar_uri, reaching_commitment_bytes)` for every `Pending` terminal branch.
    pub fn pending_commitments(proof: &DetachedProof) -> Vec<(String, Vec<u8>)> {
        let mut out = Vec::new();
        collect_pending(&proof.timestamp, &mut out);
        out
    }

    fn replace_pending(
        ts: &Timestamp,
        commitment: &[u8],
        upgraded: &Timestamp,
        count: &mut usize,
    ) -> Timestamp {
        let mut items = Vec::new();
        for item in &ts.items {
            match item {
                NodeItem::Op { op, digest, next } => items.push(NodeItem::Op {
                    op: op.clone(),
                    digest: digest.clone(),
                    next: replace_pending(next, commitment, upgraded, count),
                }),
                NodeItem::Attestation {
                    digest,
                    attestation: RawAttestation::Pending { .. },
                } if digest.as_slice() == commitment => {
                    *count += 1;
                    items.extend(upgraded.items.clone());
                }
                other => items.push(other.clone()),
            }
        }
        Timestamp { items }
    }

    /// Replaces matching pending branch(es) with `upgraded` and re-validates the whole proof.
    pub fn splice_upgrade(
        proof: &DetachedProof,
        commitment: &[u8],
        upgraded: &Timestamp,
    ) -> Result<DetachedProof, RegistryError> {
        let mut replaced = 0usize;
        let next_ts = replace_pending(&proof.timestamp, commitment, upgraded, &mut replaced);
        if replaced == 0 {
            return err("no pending branch matched upgraded commitment");
        }
        let candidate = DetachedProof {
            file_digest: proof.file_digest,
            timestamp: next_ts,
        };
        let bytes = serialize_proof(&candidate)?;
        parse_tree(&bytes)
    }
}

// ---------------------------------------------------------------------------------------------
// Disputed property ballot findings (Specification §5.1.1 R1-R3)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum TriState {
    True,
    False,
    Uncertain,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum R1Finding {
    True,
    False,
    Uncertain,
    Inapplicable,
}

/// Separate R1-R3 findings for one disputed item on an incident or arbitration ballot (§5.1.1).
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub struct DisputedItemFinding {
    pub item_id: String,
    /// R1: verified signature, inclusion proof & disclosed evidence predate the incident (Inapplicable if unoffered).
    pub r1: R1Finding,
    /// R2: physical item matches the identifying evidence.
    pub r2: TriState,
    /// R3: present right to custody established (never inferred from R1 & R2 alone).
    pub r3: TriState,
    /// True if disputed possession rests ONLY on registration or tracker data (denies recovery credit per §5.1.1).
    #[serde(default)]
    pub registration_or_tracker_only: bool,
}

impl DisputedItemFinding {
    /// Authorized custody requires explicit `R3 == True`, independent of R1/R2.
    pub fn authorized_custody(&self) -> bool {
        self.r3 == TriState::True && !self.registration_or_tracker_only
    }

    /// Recovery credit is eligible only with `R3 == True` supported beyond registration/tracker alone.
    pub fn recovery_credit_eligible(&self) -> bool {
        self.authorized_custody()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn key(b: u8) -> Keypair {
        Keypair::from_secret_key(&Secp256k1::new(), &SecretKey::from_slice(&[b; 32]).unwrap())
    }

    fn leaves(n: u8) -> Vec<[u8; 32]> {
        (0..n).map(|i| leaf(LeafKind::Item, &[i])).collect()
    }

    #[test]
    fn single_leaf_is_its_own_root_and_odd_node_promotes() {
        let l = leaves(3);
        assert_eq!(batch_root(&l[..1]), Some(l[0]));
        assert_eq!(batch_root(&l), Some(node(&node(&l[0], &l[1]), &l[2])));
        assert_ne!(batch_root(&l), batch_root(&[l[0], l[1], l[2], l[2]]));
        assert_eq!(batch_root(&[]), None);
    }

    #[test]
    fn every_path_rebuilds_the_root_and_tampering_fails() {
        for n in 1..=13u8 {
            let l = leaves(n);
            let root = batch_root(&l).unwrap();
            for i in 0..n as usize {
                let p = batch_path(&l, i).unwrap();
                assert_eq!(root_from_path(&l[i], &p), Some(root), "n={n} i={i}");
                let mut wrong_index = p.clone();
                wrong_index.index ^= 1;
                if wrong_index.index < p.size && p.siblings.len() > 0 {
                    assert_ne!(root_from_path(&l[i], &wrong_index), Some(root));
                }
                let mut extra = p.clone();
                extra.siblings.push([0; 32]);
                assert_eq!(root_from_path(&l[i], &extra), None);
                if !p.siblings.is_empty() {
                    let mut short = p.clone();
                    short.siblings.pop();
                    assert_eq!(root_from_path(&l[i], &short), None);
                }
            }
        }
    }

    #[test]
    fn leaf_kinds_never_collide() {
        let rec = b"same bytes";
        let kinds = [
            LeafKind::Item,
            LeafKind::Transfer,
            LeafKind::Release,
            LeafKind::History,
            LeafKind::Summary,
        ];
        for a in kinds {
            for b in kinds {
                assert_eq!(a == b, leaf(a, rec) == leaf(b, rec));
            }
            assert_ne!(leaf(a, rec), node(&[0; 32], &[0; 32]));
        }
    }

    #[test]
    fn baar_payload_is_37_bytes() {
        let p = baar_payload(&[7; 32]);
        assert_eq!(&p[..5], b"BAAR\x01");
        assert_eq!(p.len(), 37);
    }

    fn manifest(item: &Keypair) -> (Manifest, Vec<([u8; 32], Vec<u8>, Vec<u8>)>) {
        let files = vec![
            ([1u8; 32], b"selfie".to_vec(), b"jpeg-selfie-bytes".to_vec()),
            ([2u8; 32], b"serial".to_vec(), b"jpeg-serial-bytes".to_vec()),
        ];
        let roles = ["owner-selfie", "serial-photo"];
        let atts = files
            .iter()
            .zip(roles)
            .map(|((salt, id, bytes), role)| Attachment {
                file_id: id.clone(),
                role: role.into(),
                commitment: file_commitment(id, role, salt, &sha(bytes)),
            })
            .collect();
        let m = Manifest {
            version: 1,
            item_key: item.x_only_public_key().0,
            salt: [9; 32],
            acquisition: Acquisition::PurchaseReceipt,
            mark: MarkType::Serial,
            attachments: atts,
        };
        (m, files)
    }

    #[test]
    fn manifest_signs_under_its_own_domain_only() {
        let item = key(3);
        let (m, files) = manifest(&item);
        let signed = m.sign(&item).unwrap();
        let pk = item.x_only_public_key().0;
        assert_eq!(
            verify_record(RecordType::Manifest, &signed, &pk).unwrap(),
            m.body().unwrap()
        );
        assert_eq!(
            verify_record(RecordType::Grant, &signed, &pk),
            Err(RegistryError::WrongType)
        );
        assert_eq!(
            verify_record(RecordType::Manifest, &signed, &key(4).x_only_public_key().0),
            Err(RegistryError::BadSignature)
        );
        assert!(
            m.sign(&key(4)).is_none(),
            "only the item key signs its manifest"
        );
        // the attachment order does not change the body
        let mut r = m.clone();
        r.attachments.reverse();
        assert_eq!(r.body(), m.body());
        // disclosed files check against the manifest; a substituted file or salt does not
        let (salt, id, bytes) = &files[0];
        assert!(check_file(&m, id, salt, bytes));
        assert!(!check_file(&m, id, salt, b"other bytes"));
        assert!(!check_file(&m, id, &[0; 32], bytes));
        // duplicate file IDs are rejected
        let mut d = m.clone();
        d.attachments.push(d.attachments[0].clone());
        assert!(d.body().is_none());
    }

    #[test]
    fn fields_round_trip_and_reject_non_minimal_lengths() {
        let long = vec![5u8; 300];
        let b = Fields::new().bytes(b"ab").u8(7).bytes(&long).into_vec();
        let f = split_fields(&b).unwrap();
        assert_eq!(f, vec![&b"ab"[..], &[7u8][..], &long[..]]);
        assert!(
            split_fields(&[0xfd, 0x02, 0x00, 1, 2]).is_none(),
            "non-minimal length"
        );
        assert!(split_fields(&[3, 1, 2]).is_none(), "truncated");
    }

    #[test]
    fn six_confirmations_count_the_inclusion_block() {
        assert!(!prior_credit(100, 104));
        assert!(prior_credit(100, 105));
        assert!(!prior_credit(100, 99));
    }

    #[test]
    fn manifest_parse_roundtrips_and_rejects_bad_encodings() {
        let item = key(3);
        let (m, _) = manifest(&item);
        let signed = m.sign(&item).unwrap();
        let body =
            verify_record(RecordType::Manifest, &signed, &item.x_only_public_key().0).unwrap();
        let parsed = Manifest::parse(body).unwrap();
        assert_eq!(parsed, m);
        // Unsorted attachment list is non-canonical and rejected.
        let mut swapped = m.clone();
        swapped.attachments.swap(0, 1);
        let bad_body = Fields::new()
            .u8(swapped.version)
            .bytes(&swapped.item_key.serialize())
            .bytes(&swapped.salt)
            .u8(swapped.acquisition as u8)
            .u8(swapped.mark as u8)
            .u32(2)
            .bytes(&swapped.attachments[0].file_id)
            .bytes(swapped.attachments[0].role.as_bytes())
            .bytes(&swapped.attachments[0].commitment)
            .bytes(&swapped.attachments[1].file_id)
            .bytes(swapped.attachments[1].role.as_bytes())
            .bytes(&swapped.attachments[1].commitment)
            .into_vec();
        assert_eq!(Manifest::parse(&bad_body), Err(RegistryError::WrongType));
    }

    #[test]
    fn ots_tree_serialize_blind_and_splice_upgrade_roundtrip() {
        let payload = baar_payload(&[0x42; 32]);
        let nonce = [0x11u8; 16];
        let (_, blinded) = ots::blinded_commitment(&payload, &nonce);

        // Simulated calendar pending response (`0x00 || PENDING_TAG || varbytes(varbytes(uri))`)
        let pending_frag = ots::Timestamp {
            items: vec![ots::NodeItem::Attestation {
                digest: blinded.to_vec(),
                attestation: ots::RawAttestation::Pending {
                    uri: "https://alice.btc.calendar.opentimestamps.org".into(),
                },
            }],
        };
        let ots_pending = ots::build_blinded_proof(&payload, &[(nonce, pending_frag)]).unwrap();
        let tree = ots::parse_tree(&ots_pending).unwrap();
        assert_eq!(ots::serialize_proof(&tree).unwrap(), ots_pending);
        let pendings = ots::pending_commitments(&tree);
        assert_eq!(pendings.len(), 1);
        assert_eq!(
            pendings[0].0,
            "https://alice.btc.calendar.opentimestamps.org"
        );
        assert_eq!(pendings[0].1, blinded);

        // Simulated upgraded calendar fragment (append 4 bytes -> sha256 -> Bitcoin(800001))
        let tail = [0xaa, 0xbb, 0xcc, 0xdd];
        let mut combined = blinded.to_vec();
        combined.extend_from_slice(&tail);
        let merkle_root = tag_hash("", &combined);
        let mut upg_raw = vec![0xf0, 4];
        upg_raw.extend_from_slice(&tail);
        upg_raw.push(0x08);
        upg_raw.push(0x00);
        upg_raw.extend_from_slice(&ots::BITCOIN_TAG);
        upg_raw.extend_from_slice(&[3, 0x81, 0xea, 0x30]); // 800001 = (0x30 << 14) | (0x6a << 7) | 0x01
        let upg_frag = ots::parse_fragment(&blinded, &upg_raw).unwrap();
        let upgraded = ots::splice_upgrade(&tree, &pendings[0].1, &upg_frag).unwrap();
        let upg_bytes = ots::serialize_proof(&upgraded).unwrap();
        assert!(ots::pending_commitments(&upgraded).is_empty());

        let mut hdr = [0u8; 80];
        hdr[36..68].copy_from_slice(&merkle_root);
        let (ok, unv) =
            ots::verify(&payload, &upg_bytes, &|h| (h == 800_001).then_some(hdr)).unwrap();
        assert_eq!(ok.len(), 1);
        assert_eq!(ok[0].height, 800_001);
        assert!(unv.is_empty());

        // Prohibited RIPEMD-160 (0x03) fragment must be rejected by parse_fragment.
        assert!(ots::parse_fragment(&blinded, &[0x03, 0x00]).is_err());
    }

    #[test]
    fn r1_r3_rules_never_infer_r3_or_credit_registration_only() {
        let f_no_r3 = DisputedItemFinding {
            item_id: "watch-1".into(),
            r1: R1Finding::True,
            r2: TriState::True,
            r3: TriState::Uncertain,
            registration_or_tracker_only: false,
        };
        assert!(!f_no_r3.authorized_custody());
        assert!(!f_no_r3.recovery_credit_eligible());

        let f_reg_only = DisputedItemFinding {
            item_id: "watch-1".into(),
            r1: R1Finding::True,
            r2: TriState::True,
            r3: TriState::True,
            registration_or_tracker_only: true,
        };
        assert!(!f_reg_only.recovery_credit_eligible());

        let f_ok = DisputedItemFinding {
            item_id: "watch-1".into(),
            r1: R1Finding::Inapplicable,
            r2: TriState::True,
            r3: TriState::True,
            registration_or_tracker_only: false,
        };
        assert!(f_ok.authorized_custody());
        assert!(f_ok.recovery_credit_eligible());
    }
}
