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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Acquisition {
    PurchaseReceipt = 1,
    BillOfSale = 2,
    SignedTransfer = 3,
    PriorPossessionOnly = 4,
}

/// How the item is identified: a serial number, or several close photographs of distinguishing marks.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum MarkType {
    Serial = 1,
    DistinguishingMarks = 2,
}

/// `SHA256("bitaid-asset-file-v1" || file_id || role || salt || SHA256(original bytes))`, with the
/// variable fields length-delimited. Salt and raw digest stay outside the manifest and are released
/// only with the file key.
pub fn file_commitment(file_id: &[u8], role: &str, salt: &[u8; 32], file_digest: &[u8; 32]) -> [u8; 32] {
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
            f = f.bytes(&a.file_id).bytes(a.role.as_bytes()).bytes(&a.commitment);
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
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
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
            .map(|c| if c.len() == 2 { node(&c[0], &c[1]) } else { c[0] })
            .collect();
    }
    Some(level[0])
}

/// What a wallet keeps to show its leaf is in a batch.
#[derive(Clone, Debug, PartialEq, Eq)]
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
            .map(|c| if c.len() == 2 { node(&c[0], &c[1]) } else { c[0] })
            .collect();
        i /= 2;
    }
    Some(BatchPath { index: index as u32, size: leaves.len() as u32, siblings })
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
#[derive(Clone, Debug)]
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

    pub const MAGIC: &[u8] =
        b"\x00OpenTimestamps\x00\x00Proof\x00\xbf\x89\xe2\xe8\x84\xe8\x92\x94";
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
            let v = *self.b.get(self.pos).ok_or(RegistryError::Ots("truncated".into()))?;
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

        fn timestamp(&mut self, msg: Vec<u8>, depth: usize, out: &mut Vec<Terminal>) -> Result<(), RegistryError> {
            let mut tag = self.byte()?;
            while tag == 0xff {
                let t = self.byte()?;
                self.item(t, msg.clone(), depth, out)?;
                tag = self.byte()?;
            }
            self.item(tag, msg, depth, out)
        }

        fn item(&mut self, tag: u8, msg: Vec<u8>, depth: usize, out: &mut Vec<Terminal>) -> Result<(), RegistryError> {
            if tag == 0x00 {
                let atag: [u8; 8] = self.take(8)?.try_into().unwrap();
                let payload = self.varbytes(MAX_BYTES)?;
                let attestation = if atag == BITCOIN_TAG {
                    let mut r = Reader { b: &payload, pos: 0, tree_ops: 0 };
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
                out.push(Terminal { ops: depth, digest: msg, attestation });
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
                t => return Err(RegistryError::Ots(format!("prohibited operation 0x{t:02x}"))),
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
        let mut r = Reader { b: file, pos: 0, tree_ops: 0 };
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
        Ok(Proof { file_digest, terminals })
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
                    Some(h) if t.digest.as_slice() == header_merkle_root(&h) => {
                        ok.push(Verified { height, block_hash: header_hash(&h) })
                    }
                    Some(_) => {}
                    None => unverifiable.push(height),
                }
            }
        }
        ok.sort_by_key(|v| v.height);
        ok.dedup();
        Ok((ok, unverifiable))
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
        let kinds = [LeafKind::Item, LeafKind::Transfer, LeafKind::Release, LeafKind::History, LeafKind::Summary];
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
        assert_eq!(verify_record(RecordType::Manifest, &signed, &pk).unwrap(), m.body().unwrap());
        assert_eq!(verify_record(RecordType::Grant, &signed, &pk), Err(RegistryError::WrongType));
        assert_eq!(
            verify_record(RecordType::Manifest, &signed, &key(4).x_only_public_key().0),
            Err(RegistryError::BadSignature)
        );
        assert!(m.sign(&key(4)).is_none(), "only the item key signs its manifest");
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
        assert!(split_fields(&[0xfd, 0x02, 0x00, 1, 2]).is_none(), "non-minimal length");
        assert!(split_fields(&[3, 1, 2]).is_none(), "truncated");
    }

    #[test]
    fn six_confirmations_count_the_inclusion_block() {
        assert!(!prior_credit(100, 104));
        assert!(prior_credit(100, 105));
        assert!(!prior_credit(100, 99));
    }
}
