//! Private asset records — wallet & node side (Specification §5.1.1, PR #71/#72).
//!
//! Covers:
//! - Draft gating (owner selfie + serial or distinguishing-mark photos required before anchoring),
//! - Per-attachment encryption with independent random keys and salts (`ChaCha20Poly1305`),
//!   preserving manifest proofs across ciphertext re-encryption and offline recovery bundles,
//! - RFC 9180 HPKE Base Mode (secp256k1 + HKDF-SHA256 + ChaCha20Poly1305) binding canonical
//!   signed grants (`ItemGrant`, `StandingDelegation`, `LiveGrant`, `HistoryGrant`) as AAD,
//! - Pure-Rust Tor-only OpenTimestamps client built directly on `bitaid_core::registry::ots`
//!   (blinding nonces, isolated SOCKS5 circuit credentials per request, no clearnet fallback),
//! - Offline BAAR/OTS proof & chronology verification against the local §7.2 `HeaderStore`.

use crate::light_client::HeaderStore;
use crate::wire;
use bitaid_core::registry::ots;
use bitaid_core::registry::{
    baar_payload, batch_path, batch_root, check_file, file_commitment, header_hash,
    header_merkle_root, leaf, prior_credit, root_from_path, sign_record, split_fields, tag_hash,
    verify_direct, verify_record, Acquisition, Attachment, BatchPath, DirectProof, Fields,
    LeafKind, Manifest, MarkType, RecordType,
};
use bitcoin::secp256k1::{Keypair, Parity, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeMap, BTreeSet};
use std::io::Read;
use std::time::Duration;

const OTS_HTTP_TIMEOUT: Duration = Duration::from_secs(20);
const OTS_TOR_UA: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

fn sha256_bytes(data: &[u8]) -> [u8; 32] {
    Sha256::digest(data).into()
}

// ---------------------------------------------------------------------------------------------
// RFC 5869 HKDF-SHA256 + RFC 9180 HPKE Base Mode (secp256k1 ECDH + HKDF-SHA256 + ChaCha20Poly1305)
// ---------------------------------------------------------------------------------------------

fn hmac_sha256(key: &[u8], data: &[u8]) -> [u8; 32] {
    let mut k_pad = [0u8; 64];
    if key.len() > 64 {
        let kh = Sha256::digest(key);
        k_pad[..32].copy_from_slice(&kh);
    } else {
        k_pad[..key.len()].copy_from_slice(key);
    }
    let mut i_pad = [0x36u8; 64];
    let mut o_pad = [0x5cu8; 64];
    for i in 0..64 {
        i_pad[i] ^= k_pad[i];
        o_pad[i] ^= k_pad[i];
    }
    let mut inner = Sha256::new();
    inner.update(i_pad);
    inner.update(data);
    let inner_hash = inner.finalize();
    let mut outer = Sha256::new();
    outer.update(o_pad);
    outer.update(inner_hash);
    outer.finalize().into()
}

fn hkdf_extract(salt: &[u8], ikm: &[u8]) -> [u8; 32] {
    let salt = if salt.is_empty() { &[0u8; 32] } else { salt };
    hmac_sha256(salt, ikm)
}

fn hkdf_expand(prk: &[u8; 32], info: &[u8], len: usize) -> Vec<u8> {
    let mut out = Vec::with_capacity(len);
    let mut t = Vec::new();
    let mut counter = 1u8;
    while out.len() < len {
        let mut msg = Vec::with_capacity(t.len() + info.len() + 1);
        msg.extend_from_slice(&t);
        msg.extend_from_slice(info);
        msg.push(counter);
        let block = hmac_sha256(prk, &msg);
        let take = (len - out.len()).min(32);
        out.extend_from_slice(&block[..take]);
        t = block.to_vec();
        counter = counter.wrapping_add(1);
    }
    out
}

fn labeled_extract(suite_id: &[u8], salt: &[u8], label: &[u8], ikm: &[u8]) -> [u8; 32] {
    let mut labeled = Vec::with_capacity(7 + suite_id.len() + label.len() + ikm.len());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(ikm);
    hkdf_extract(salt, &labeled)
}

fn labeled_expand(
    suite_id: &[u8],
    prk: &[u8; 32],
    label: &[u8],
    info: &[u8],
    len: usize,
) -> Vec<u8> {
    let mut labeled = Vec::with_capacity(2 + 7 + suite_id.len() + label.len() + info.len());
    labeled.extend_from_slice(&(len as u16).to_be_bytes());
    labeled.extend_from_slice(b"HPKE-v1");
    labeled.extend_from_slice(suite_id);
    labeled.extend_from_slice(label);
    labeled.extend_from_slice(info);
    hkdf_expand(prk, &labeled, len)
}

// DHKEM(secp256k1, HKDF-SHA256) = 0x0016 (the secp256k1 HPKE KEM draft); KDF HKDF-SHA256 = 0x0001;
// AEAD ChaCha20Poly1305 = 0x0003. Not 0x0020, which is X25519.
const KEM_SUITE_SECP256K1: &[u8] = b"KEM\x00\x16";
const HPKE_SUITE_BASE_CHACHA: &[u8] = b"HPKE\x00\x16\x00\x01\x00\x03";

/// DHKEM shared secret input: the raw x-coordinate of the ECDH point (RFC 9180 §7.1.3), not
/// libsecp256k1's default hashed ECDH output.
fn dh_x(pk: &PublicKey, sk: &SecretKey) -> [u8; 32] {
    let xy = bitcoin::secp256k1::ecdh::shared_secret_point(pk, sk);
    xy[..32].try_into().expect("64-byte point")
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct HpkeCiphertext {
    /// Compressed ephemeral secp256k1 public key (33 bytes).
    pub enc: Vec<u8>,
    pub ciphertext: Vec<u8>,
}

/// Converts a BIP340 x-only key to an even-Y compressed public key for HPKE encryption.
pub fn even_pubkey(xo: &XOnlyPublicKey) -> PublicKey {
    PublicKey::from_x_only_public_key(*xo, Parity::Even)
}

/// Normalizes a `Keypair`'s secret key so it matches `even_pubkey(&kp.x_only_public_key().0)`.
pub fn even_secret(kp: &Keypair) -> SecretKey {
    let (_, parity) = kp.x_only_public_key();
    let sk = kp.secret_key();
    match parity {
        Parity::Even => sk,
        Parity::Odd => sk.negate(),
    }
}

fn hpke_key_nonce(shared_secret: &[u8], info: &[u8]) -> ([u8; 32], [u8; 12]) {
    let psk_id_hash = labeled_extract(HPKE_SUITE_BASE_CHACHA, b"", b"psk_id_hash", b"");
    let info_hash = labeled_extract(HPKE_SUITE_BASE_CHACHA, b"", b"info_hash", info);
    let mut ks_context = Vec::with_capacity(1 + 32 + 32);
    ks_context.push(0x00); // mode_base
    ks_context.extend_from_slice(&psk_id_hash);
    ks_context.extend_from_slice(&info_hash);
    let secret = labeled_extract(HPKE_SUITE_BASE_CHACHA, shared_secret, b"secret", b"");
    let key: [u8; 32] = labeled_expand(HPKE_SUITE_BASE_CHACHA, &secret, b"key", &ks_context, 32)
        .try_into()
        .unwrap();
    let nonce: [u8; 12] = labeled_expand(
        HPKE_SUITE_BASE_CHACHA,
        &secret,
        b"base_nonce",
        &ks_context,
        12,
    )
    .try_into()
    .unwrap();
    (key, nonce)
}

fn kem_derive_secret(dh: &[u8; 32], enc: &[u8; 33], pk_r_ser: &[u8; 33]) -> Vec<u8> {
    let mut kem_ctx = Vec::with_capacity(66);
    kem_ctx.extend_from_slice(enc);
    kem_ctx.extend_from_slice(pk_r_ser);
    let eae_prk = labeled_extract(KEM_SUITE_SECP256K1, b"", b"eae_prk", dh);
    labeled_expand(
        KEM_SUITE_SECP256K1,
        &eae_prk,
        b"shared_secret",
        &kem_ctx,
        32,
    )
}

/// Seals `plaintext` to `recipient_pk` under RFC 9180 HPKE Base Mode with associated data `aad`.
pub fn hpke_seal(
    recipient_pk: &PublicKey,
    info: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<HpkeCiphertext, String> {
    let secp = Secp256k1::new();
    let eph = Keypair::new(&secp, &mut rand::thread_rng());
    let enc = eph.public_key().serialize();
    let dh = dh_x(recipient_pk, &eph.secret_key());
    let pk_r_ser = recipient_pk.serialize();
    let shared_secret = kem_derive_secret(&dh, &enc, &pk_r_ser);
    let (key, nonce) = hpke_key_nonce(&shared_secret, info);
    let ct = ChaCha20Poly1305::new(&key.into())
        .encrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "hpke encrypt failed".to_string())?;
    Ok(HpkeCiphertext {
        enc: enc.to_vec(),
        ciphertext: ct,
    })
}

/// Opens `ct` with `recipient_sk` under RFC 9180 HPKE Base Mode and verifies associated data `aad`.
pub fn hpke_open(
    recipient_sk: &SecretKey,
    info: &[u8],
    aad: &[u8],
    ct: &HpkeCiphertext,
) -> Result<Vec<u8>, String> {
    let enc: [u8; 33] = ct
        .enc
        .clone()
        .try_into()
        .map_err(|_| "invalid HPKE enc length".to_string())?;
    let pk_e = PublicKey::from_slice(&enc).map_err(|_| "invalid HPKE ephemeral key".to_string())?;
    let secp = Secp256k1::new();
    let pk_r = PublicKey::from_secret_key(&secp, recipient_sk).serialize();
    let dh = dh_x(&pk_e, recipient_sk);
    let shared_secret = kem_derive_secret(&dh, &enc, &pk_r);
    let (key, nonce) = hpke_key_nonce(&shared_secret, info);
    ChaCha20Poly1305::new(&key.into())
        .decrypt(
            Nonce::from_slice(&nonce),
            Payload {
                msg: &ct.ciphertext,
                aad,
            },
        )
        .map_err(|_| "hpke decryption / AAD check failed".to_string())
}

// ---------------------------------------------------------------------------------------------
// Encrypted vault & attachments (§5.1.1)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub struct AssetAttachmentInput {
    pub file_id: Vec<u8>,
    pub role: String,
    pub plaintext: Vec<u8>,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EncryptedFileMeta {
    pub file_id: Vec<u8>,
    pub role: String,
    pub file_salt: [u8; 32],
    pub file_key: [u8; 32],
    pub commitment: [u8; 32],
    pub blob_hash: [u8; 32],
}

/// Complete wallet record for one registered private asset (keeps secrets outside the signed manifest).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StoredAsset {
    pub item_secret_hex: String,
    pub item_pubkey_hex: String,
    pub manifest_salt: [u8; 32],
    pub acquisition: Acquisition,
    pub mark: MarkType,
    pub signed_manifest: Vec<u8>,
    pub leaf_hash: [u8; 32],
    pub manifest_key: [u8; 32],
    pub manifest_blob_hash: [u8; 32],
    pub files: Vec<EncryptedFileMeta>,
    pub batch_path: Option<BatchPath>,
    pub direct_proofs: Vec<DirectProof>,
    pub ots_proofs: Vec<Vec<u8>>,
}

/// Content-addressed encrypted blob store (`SHA256(ciphertext) -> ciphertext`), matching BCAEN storage.
#[derive(Clone, Debug, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct CiphertextStore {
    pub blobs: BTreeMap<[u8; 32], Vec<u8>>,
}

impl CiphertextStore {
    pub fn put(&mut self, ciphertext: Vec<u8>) -> [u8; 32] {
        let h = sha256_bytes(&ciphertext);
        self.blobs.insert(h, ciphertext);
        h
    }
    pub fn get(&self, hash: &[u8; 32]) -> Option<&[u8]> {
        self.blobs.get(hash).map(Vec::as_slice)
    }
}

fn manifest_aad(leaf_hash: &[u8; 32]) -> Vec<u8> {
    let mut v = b"bitaid-asset-manifest-enc-v1".to_vec();
    v.extend_from_slice(leaf_hash);
    v
}

fn file_aad(file_id: &[u8], commitment: &[u8; 32]) -> Vec<u8> {
    let mut v = b"bitaid-asset-file-enc-v1".to_vec();
    v.extend_from_slice(file_id);
    v.extend_from_slice(commitment);
    v
}

/// Enforces §5.1.1 non-draft registration evidence:
/// - owner selfie (`owner-selfie`) is required,
/// - `MarkType::Serial` requires `serial-photo`,
/// - `MarkType::DistinguishingMarks` requires at least 2 distinguishing-mark photographs.
pub fn validate_non_draft(
    mark: MarkType,
    attachments: &[AssetAttachmentInput],
) -> Result<(), String> {
    let has_selfie = attachments
        .iter()
        .any(|a| a.role == "owner-selfie" && !a.plaintext.is_empty());
    if !has_selfie {
        return Err("missing owner-selfie attachment (remains a local draft)".into());
    }
    let mark_count = match mark {
        MarkType::Serial => attachments
            .iter()
            .filter(|a| a.role == "serial-photo" && !a.plaintext.is_empty())
            .count(),
        MarkType::DistinguishingMarks => attachments
            .iter()
            .filter(|a| a.role.starts_with("distinguishing-mark") && !a.plaintext.is_empty())
            .count(),
    };
    let min_marks = match mark {
        MarkType::Serial => 1,
        MarkType::DistinguishingMarks => 2,
    };
    if mark_count < min_marks {
        return Err(format!(
            "insufficient identifying mark attachments for {:?} (need {min_marks}, got {mark_count})",
            mark
        ));
    }
    let mut ids = BTreeSet::new();
    for a in attachments {
        if !ids.insert(&a.file_id) {
            return Err("duplicate attachment file_id".into());
        }
    }
    Ok(())
}

/// Creates, signs, and encrypts a private asset item with a fresh item key and fresh per-file salts/keys.
pub fn create_item(
    store: &mut CiphertextStore,
    acquisition: Acquisition,
    mark: MarkType,
    attachments: &[AssetAttachmentInput],
) -> Result<StoredAsset, String> {
    validate_non_draft(mark, attachments)?;
    let secp = Secp256k1::new();
    let item_kp = Keypair::new(&secp, &mut rand::thread_rng());
    let item_xo = item_kp.x_only_public_key().0;
    let manifest_salt: [u8; 32] = rand::random();

    let mut manifest_atts = Vec::with_capacity(attachments.len());
    let mut metas = Vec::with_capacity(attachments.len());
    for a in attachments {
        let file_salt: [u8; 32] = rand::random();
        let file_key: [u8; 32] = rand::random();
        let commitment =
            file_commitment(&a.file_id, &a.role, &file_salt, &sha256_bytes(&a.plaintext));
        let ct = wire::encrypt(&file_key, &file_aad(&a.file_id, &commitment), &a.plaintext);
        let blob_hash = store.put(ct);
        manifest_atts.push(Attachment {
            file_id: a.file_id.clone(),
            role: a.role.clone(),
            commitment,
        });
        metas.push(EncryptedFileMeta {
            file_id: a.file_id.clone(),
            role: a.role.clone(),
            file_salt,
            file_key,
            commitment,
            blob_hash,
        });
    }
    metas.sort_by(|a, b| a.file_id.cmp(&b.file_id));

    let manifest = Manifest {
        version: 1,
        item_key: item_xo,
        salt: manifest_salt,
        acquisition,
        mark,
        attachments: manifest_atts,
    };
    let signed_manifest = manifest.sign(&item_kp).ok_or("failed to sign manifest")?;
    let leaf_hash = leaf(LeafKind::Item, &signed_manifest);
    let manifest_key: [u8; 32] = rand::random();
    let manifest_ct = wire::encrypt(&manifest_key, &manifest_aad(&leaf_hash), &signed_manifest);
    let manifest_blob_hash = store.put(manifest_ct);

    Ok(StoredAsset {
        item_secret_hex: hex::encode(item_kp.secret_bytes()),
        item_pubkey_hex: hex::encode(item_xo.serialize()),
        manifest_salt,
        acquisition,
        mark,
        signed_manifest,
        leaf_hash,
        manifest_key,
        manifest_blob_hash,
        files: metas,
        batch_path: None,
        direct_proofs: vec![],
        ots_proofs: vec![],
    })
}

/// Re-encrypts `asset`'s manifest and attachment ciphertexts under fresh keys while keeping
/// `signed_manifest`, `file_salt`s, `leaf_hash`, `batch_path`, and all Bitcoin/OTS proofs intact (§5.1.1).
pub fn reencrypt_item(store: &mut CiphertextStore, asset: &mut StoredAsset) -> Result<(), String> {
    let manifest_ct = store
        .get(&asset.manifest_blob_hash)
        .ok_or("missing manifest ciphertext")?;
    let plain_manifest = wire::decrypt(
        &asset.manifest_key,
        &manifest_aad(&asset.leaf_hash),
        manifest_ct,
    )
    .ok_or("cannot decrypt manifest before re-encryption")?;
    if plain_manifest != asset.signed_manifest {
        return Err("decrypted manifest mismatch".into());
    }
    let mut new_files = Vec::with_capacity(asset.files.len());
    for f in &asset.files {
        let ct = store
            .get(&f.blob_hash)
            .ok_or_else(|| format!("missing ciphertext for {:?}", f.file_id))?;
        let pt = wire::decrypt(&f.file_key, &file_aad(&f.file_id, &f.commitment), ct)
            .ok_or("cannot decrypt attachment before re-encryption")?;
        let new_key: [u8; 32] = rand::random();
        let new_ct = wire::encrypt(&new_key, &file_aad(&f.file_id, &f.commitment), &pt);
        let new_hash = store.put(new_ct);
        let mut updated = f.clone();
        updated.file_key = new_key;
        updated.blob_hash = new_hash;
        new_files.push(updated);
    }
    let new_manifest_key: [u8; 32] = rand::random();
    let new_manifest_ct = wire::encrypt(
        &new_manifest_key,
        &manifest_aad(&asset.leaf_hash),
        &asset.signed_manifest,
    );
    let new_manifest_hash = store.put(new_manifest_ct);
    asset.manifest_key = new_manifest_key;
    asset.manifest_blob_hash = new_manifest_hash;
    asset.files = new_files;
    Ok(())
}

/// Offline encrypted recovery bundle protected by an independent owner recovery key
/// (never a Bitcoin spending key; §5.1.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PlainRecoveryBundle {
    pub asset: StoredAsset,
    pub attachment_plaintexts: BTreeMap<Vec<u8>, Vec<u8>>,
}

pub fn export_recovery_bundle(
    store: &CiphertextStore,
    asset: &StoredAsset,
    recovery_key: &[u8; 32],
) -> Result<Vec<u8>, String> {
    let mut plains = BTreeMap::new();
    for f in &asset.files {
        let ct = store
            .get(&f.blob_hash)
            .ok_or("missing ciphertext for export")?;
        let pt = wire::decrypt(&f.file_key, &file_aad(&f.file_id, &f.commitment), ct)
            .ok_or("corrupt attachment ciphertext")?;
        plains.insert(f.file_id.clone(), pt);
    }
    let bundle = PlainRecoveryBundle {
        asset: asset.clone(),
        attachment_plaintexts: plains,
    };
    let mut raw = Vec::new();
    ciborium::into_writer(&bundle, &mut raw).map_err(|e| e.to_string())?;
    Ok(wire::encrypt(
        recovery_key,
        b"bitaid-asset-recovery-v1",
        &raw,
    ))
}

pub fn import_recovery_bundle(
    encrypted: &[u8],
    recovery_key: &[u8; 32],
) -> Result<(StoredAsset, CiphertextStore), String> {
    let raw = wire::decrypt(recovery_key, b"bitaid-asset-recovery-v1", encrypted)
        .ok_or("bad recovery key or corrupt bundle")?;
    let mut bundle: PlainRecoveryBundle =
        ciborium::from_reader(raw.as_slice()).map_err(|e| e.to_string())?;
    let xo = wire::xonly(&bundle.asset.item_pubkey_hex).ok_or("bad item_key")?;
    let body = verify_record(RecordType::Manifest, &bundle.asset.signed_manifest, &xo)
        .map_err(|e| format!("manifest sig invalid: {e:?}"))?;
    let manifest = Manifest::parse(body).map_err(|e| format!("manifest parse: {e:?}"))?;
    let mut store = CiphertextStore::default();
    bundle.asset.manifest_blob_hash = store.put(wire::encrypt(
        &bundle.asset.manifest_key,
        &manifest_aad(&bundle.asset.leaf_hash),
        &bundle.asset.signed_manifest,
    ));
    for f in &mut bundle.asset.files {
        let pt = bundle
            .attachment_plaintexts
            .get(&f.file_id)
            .ok_or("recovery bundle missing attachment bytes")?;
        if !check_file(&manifest, &f.file_id, &f.file_salt, pt) {
            return Err("attachment bytes do not match manifest commitment".into());
        }
        let ct = wire::encrypt(&f.file_key, &file_aad(&f.file_id, &f.commitment), pt);
        f.blob_hash = store.put(ct);
    }
    Ok((bundle.asset, store))
}

/// Signed transfer (`RecordType::Transfer` + `LeafKind::Transfer`) or release (`RecordType::Release`
/// + `LeafKind::Release`) with a fresh 256-bit salt (§5.1.1).
pub fn sign_transfer(
    seller_item_kp: &Keypair,
    previous_leaf: &[u8; 32],
    buyer_item_key: &XOnlyPublicKey,
) -> (Vec<u8>, [u8; 32]) {
    let salt: [u8; 32] = rand::random();
    let body = Fields::new()
        .u8(1)
        .bytes(previous_leaf)
        .bytes(&buyer_item_key.serialize())
        .bytes(&salt)
        .into_vec();
    let signed = sign_record(RecordType::Transfer, &body, seller_item_kp);
    let lh = leaf(LeafKind::Transfer, &signed);
    (signed, lh)
}

pub fn sign_release(
    seller_item_kp: &Keypair,
    original_leaf: &[u8; 32],
    reason: &str,
) -> (Vec<u8>, [u8; 32]) {
    let salt: [u8; 32] = rand::random();
    let body = Fields::new()
        .u8(1)
        .bytes(original_leaf)
        .bytes(reason.as_bytes())
        .bytes(&salt)
        .into_vec();
    let signed = sign_record(RecordType::Release, &body, seller_item_kp);
    let lh = leaf(LeafKind::Release, &signed);
    (signed, lh)
}

// ---------------------------------------------------------------------------------------------
// Signed Grants & Standing Delegations + HPKE Key Wrapping (§5.1.1)
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum GrantRole {
    Responder = 1,
    Arbitrator = 2,
    Reviewer = 3,
    Insurer = 4,
}

impl GrantRole {
    pub fn from_u8(v: u8) -> Option<Self> {
        match v {
            1 => Some(GrantRole::Responder),
            2 => Some(GrantRole::Arbitrator),
            3 => Some(GrantRole::Reviewer),
            4 => Some(GrantRole::Insurer),
            _ => None,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StandingDelegation {
    pub version: u8,
    pub item_key: XOnlyPublicKey,
    pub representative_key: XOnlyPublicKey,
    pub leaf: [u8; 32],
    pub permitted_file_ids: Vec<Vec<u8>>,
    pub valid_from_height: u32,
    pub valid_until_height: u32,
    pub owner_photo_consent: bool,
    pub revocation_id: [u8; 32],
}

impl StandingDelegation {
    pub fn body(&self) -> Vec<u8> {
        let mut files = self.permitted_file_ids.clone();
        files.sort();
        files.dedup();
        let mut f = Fields::new()
            .u8(self.version)
            .bytes(&self.item_key.serialize())
            .bytes(&self.representative_key.serialize())
            .bytes(&self.leaf)
            .u8(u8::from(self.owner_photo_consent))
            .u32(self.valid_from_height)
            .u32(self.valid_until_height)
            .bytes(&self.revocation_id)
            .u32(files.len() as u32);
        for id in &files {
            f = f.bytes(id);
        }
        f.into_vec()
    }

    pub fn sign(&self, item_kp: &Keypair) -> Option<Vec<u8>> {
        if item_kp.x_only_public_key().0 != self.item_key {
            return None;
        }
        Some(sign_record(RecordType::Delegation, &self.body(), item_kp))
    }

    pub fn verify_signed(signed: &[u8], expected_item: &XOnlyPublicKey) -> Result<Self, String> {
        let body = verify_record(RecordType::Delegation, signed, expected_item)
            .map_err(|e| format!("delegation sig: {e:?}"))?;
        let fs = split_fields(body).ok_or("malformed delegation fields")?;
        if fs.len() < 9
            || fs[0] != [1u8]
            || fs[4].len() != 1
            || fs[5].len() != 4
            || fs[6].len() != 4
            || fs[8].len() != 4
        {
            return Err("invalid delegation header".into());
        }
        let item_key = XOnlyPublicKey::from_slice(fs[1]).map_err(|_| "bad item key")?;
        if item_key != *expected_item {
            return Err("delegation item key mismatch".into());
        }
        let representative_key = XOnlyPublicKey::from_slice(fs[2]).map_err(|_| "bad rep key")?;
        let leaf_h: [u8; 32] = fs[3].try_into().map_err(|_| "bad leaf")?;
        let owner_photo_consent = fs[4][0] != 0;
        let valid_from_height = u32::from_le_bytes(fs[5].try_into().unwrap());
        let valid_until_height = u32::from_le_bytes(fs[6].try_into().unwrap());
        let revocation_id: [u8; 32] = fs[7].try_into().map_err(|_| "bad revocation id")?;
        let count = u32::from_le_bytes(fs[8].try_into().unwrap()) as usize;
        if fs.len() != 9 + count {
            return Err("delegation file count mismatch".into());
        }
        let permitted_file_ids = fs[9..].iter().map(|s| s.to_vec()).collect();
        Ok(StandingDelegation {
            version: 1,
            item_key,
            representative_key,
            leaf: leaf_h,
            permitted_file_ids,
            valid_from_height,
            valid_until_height,
            owner_photo_consent,
            revocation_id,
        })
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct ItemGrant {
    pub version: u8,
    pub case_id: [u8; 32],
    pub caller_case_key: XOnlyPublicKey,
    pub leaf: [u8; 32],
    pub disclosed_file_ids: Vec<Vec<u8>>,
    pub recipient_key: XOnlyPublicKey,
    pub recipient_role: GrantRole,
    pub issue_height: u32,
    /// Exclusive expiry height (`current_height < expiry_height`).
    pub expiry_height: u32,
    pub delegation_digest: Option<[u8; 32]>,
}

impl ItemGrant {
    pub fn body(&self) -> Vec<u8> {
        let mut files = self.disclosed_file_ids.clone();
        files.sort();
        files.dedup();
        let mut f = Fields::new()
            .u8(self.version)
            .bytes(&self.case_id)
            .bytes(&self.caller_case_key.serialize())
            .bytes(&self.leaf)
            .bytes(&self.recipient_key.serialize())
            .u8(self.recipient_role as u8)
            .u32(self.issue_height)
            .u32(self.expiry_height)
            .bytes(
                self.delegation_digest
                    .as_ref()
                    .map(|d| d.as_slice())
                    .unwrap_or(&[]),
            )
            .u32(files.len() as u32);
        for id in &files {
            f = f.bytes(id);
        }
        f.into_vec()
    }
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct DisclosedFileKey {
    pub file_id: Vec<u8>,
    pub file_key: [u8; 32],
    pub file_salt: [u8; 32],
    pub blob_hash: [u8; 32],
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct GrantSecretBundle {
    pub manifest_key: [u8; 32],
    pub manifest_blob_hash: [u8; 32],
    pub files: Vec<DisclosedFileKey>,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct SealedItemGrant {
    pub signer_key: XOnlyPublicKey,
    pub signed_grant: Vec<u8>,
    pub delegation: Option<Vec<u8>>,
    pub hpke: HpkeCiphertext,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct VerifiedGrantContent {
    pub grant: ItemGrant,
    pub manifest: Manifest,
    pub disclosed_files: BTreeMap<Vec<u8>, (String, Vec<u8>)>,
    pub representative_acting: bool,
}

/// Signs an `ItemGrant` (either by item key directly, or a delegated representative key) and
/// wraps ONLY the authorized `manifest_key` and `disclosed_file_ids` keys/salts using HPKE with
/// `signed_grant` as authenticated associated data.
#[allow(clippy::too_many_arguments)]
pub fn issue_item_grant(
    asset: &StoredAsset,
    grant: &ItemGrant,
    signer_kp: &Keypair,
    delegation_signed: Option<&[u8]>,
) -> Result<SealedItemGrant, String> {
    if grant.leaf != asset.leaf_hash {
        return Err("grant leaf does not match asset".into());
    }
    if grant.issue_height >= grant.expiry_height {
        return Err("grant issue_height >= expiry_height".into());
    }
    let signer_xo = signer_kp.x_only_public_key().0;
    let item_xo = wire::xonly(&asset.item_pubkey_hex).ok_or("bad asset item_pubkey_hex")?;
    if let Some(del_bytes) = delegation_signed {
        let del = StandingDelegation::verify_signed(del_bytes, &item_xo)?;
        if del.representative_key != signer_xo {
            return Err("signer is not the delegated representative".into());
        }
        if !del.owner_photo_consent {
            return Err("delegation lacks owner_photo_consent".into());
        }
        if grant.delegation_digest != Some(sha256_bytes(del_bytes)) {
            return Err("grant missing matching delegation_digest".into());
        }
        for fid in &grant.disclosed_file_ids {
            if !del.permitted_file_ids.contains(fid) {
                return Err("grant requests file outside delegation scope".into());
            }
        }
    } else if signer_xo != item_xo {
        return Err("only item key or delegated representative may sign grant".into());
    }

    let mut allowed = BTreeSet::new();
    for id in &grant.disclosed_file_ids {
        allowed.insert(id.clone());
    }
    let mut keys = Vec::new();
    for f in &asset.files {
        if allowed.remove(&f.file_id) {
            keys.push(DisclosedFileKey {
                file_id: f.file_id.clone(),
                file_key: f.file_key,
                file_salt: f.file_salt,
                blob_hash: f.blob_hash,
            });
        }
    }
    if !allowed.is_empty() {
        return Err("grant names file_id absent from asset".into());
    }

    let signed_grant = sign_record(RecordType::Grant, &grant.body(), signer_kp);
    let mut payload = Vec::new();
    ciborium::into_writer(
        &GrantSecretBundle {
            manifest_key: asset.manifest_key,
            manifest_blob_hash: asset.manifest_blob_hash,
            files: keys,
        },
        &mut payload,
    )
    .map_err(|e| e.to_string())?;
    let hpke = hpke_seal(
        &even_pubkey(&grant.recipient_key),
        b"bitaid-asset-hpke-grant-v1",
        &signed_grant,
        &payload,
    )?;
    Ok(SealedItemGrant {
        signer_key: signer_xo,
        signed_grant,
        delegation: delegation_signed.map(|b| b.to_vec()),
        hpke,
    })
}

fn parse_grant_body(body: &[u8]) -> Result<ItemGrant, String> {
    let fs = split_fields(body).ok_or("malformed grant fields")?;
    if fs.len() < 10
        || fs[0] != [1u8]
        || fs[5].len() != 1
        || fs[6].len() != 4
        || fs[7].len() != 4
        || fs[9].len() != 4
    {
        return Err("invalid grant header".into());
    }
    let case_id: [u8; 32] = fs[1].try_into().map_err(|_| "bad case_id")?;
    let caller_case_key = XOnlyPublicKey::from_slice(fs[2]).map_err(|_| "bad caller_case_key")?;
    let leaf_h: [u8; 32] = fs[3].try_into().map_err(|_| "bad leaf")?;
    let recipient_key = XOnlyPublicKey::from_slice(fs[4]).map_err(|_| "bad recipient_key")?;
    let recipient_role = GrantRole::from_u8(fs[5][0]).ok_or("bad recipient_role")?;
    let issue_height = u32::from_le_bytes(fs[6].try_into().unwrap());
    let expiry_height = u32::from_le_bytes(fs[7].try_into().unwrap());
    let delegation_digest = if fs[8].is_empty() {
        None
    } else {
        Some(fs[8].try_into().map_err(|_| "bad delegation_digest")?)
    };
    let count = u32::from_le_bytes(fs[9].try_into().unwrap()) as usize;
    if fs.len() != 10 + count {
        return Err("grant file count mismatch".into());
    }
    let disclosed_file_ids = fs[10..].iter().map(|s| s.to_vec()).collect();
    Ok(ItemGrant {
        version: 1,
        case_id,
        caller_case_key,
        leaf: leaf_h,
        disclosed_file_ids,
        recipient_key,
        recipient_role,
        issue_height,
        expiry_height,
        delegation_digest,
    })
}

/// Verifies grant signature, case/caller/role/roster binding, exclusive height range, non-closed/non-revoked
/// gate, opens HPKE with canonical `signed_grant` as AAD, and checks manifest + disclosed file commitments.
#[allow(clippy::too_many_arguments)]
pub fn verify_and_open_item_grant(
    sealed: &SealedItemGrant,
    recipient_kp: &Keypair,
    expected_case_id: &[u8; 32],
    expected_caller_case_key: &XOnlyPublicKey,
    expected_role: GrantRole,
    current_height: u32,
    recipient_eligible: bool,
    case_closed_or_revoked: bool,
    revoked_delegation_ids: &BTreeSet<[u8; 32]>,
    store: &CiphertextStore,
) -> Result<VerifiedGrantContent, String> {
    if case_closed_or_revoked {
        return Err("case closed or grant revoked".into());
    }
    if !recipient_eligible {
        return Err("recipient is not eligible on the active roster/panel".into());
    }
    let body = verify_record(RecordType::Grant, &sealed.signed_grant, &sealed.signer_key)
        .map_err(|e| format!("grant signature: {e:?}"))?;
    let grant = parse_grant_body(body)?;
    if grant.case_id != *expected_case_id {
        return Err("grant case_id mismatch".into());
    }
    if grant.caller_case_key != *expected_caller_case_key {
        return Err("grant caller_case_key mismatch".into());
    }
    if grant.recipient_key != recipient_kp.x_only_public_key().0 {
        return Err("grant recipient_key mismatch".into());
    }
    if grant.recipient_role != expected_role {
        return Err("grant recipient_role mismatch".into());
    }
    if current_height < grant.issue_height || current_height >= grant.expiry_height {
        return Err(format!(
            "grant expired or not yet active at height {current_height} ([{}, {}))",
            grant.issue_height, grant.expiry_height
        ));
    }

    let raw = hpke_open(
        &even_secret(recipient_kp),
        b"bitaid-asset-hpke-grant-v1",
        &sealed.signed_grant,
        &sealed.hpke,
    )?;
    let bundle: GrantSecretBundle =
        ciborium::from_reader(raw.as_slice()).map_err(|e| e.to_string())?;
    let m_ct = store
        .get(&bundle.manifest_blob_hash)
        .ok_or("missing manifest blob")?;
    let signed_manifest = wire::decrypt(&bundle.manifest_key, &manifest_aad(&grant.leaf), m_ct)
        .ok_or("manifest decrypt failed")?;
    if leaf(LeafKind::Item, &signed_manifest) != grant.leaf {
        return Err("decrypted manifest does not match grant leaf".into());
    }

    let mut rep_acting = false;
    let manifest_body = if let Some(del_bytes) = &sealed.delegation {
        if grant.delegation_digest != Some(sha256_bytes(del_bytes)) {
            return Err("delegation digest mismatch".into());
        }
        // Check signature first with manifest's claimed item_key; verify manifest sig under item_key too.
        let m_raw_body = verify_record_untrusted_peek_item_key(&signed_manifest)?;
        let del = StandingDelegation::verify_signed(del_bytes, &m_raw_body)?;
        if revoked_delegation_ids.contains(&del.revocation_id) {
            return Err("standing delegation revoked".into());
        }
        if del.representative_key != sealed.signer_key || !del.owner_photo_consent {
            return Err("delegation representative or consent invalid".into());
        }
        if del.leaf != grant.leaf
            || current_height < del.valid_from_height
            || current_height >= del.valid_until_height
        {
            return Err("standing delegation inactive or leaf mismatch".into());
        }
        for fid in &grant.disclosed_file_ids {
            if !del.permitted_file_ids.contains(fid) {
                return Err("grant exceeds delegated file list".into());
            }
        }
        rep_acting = true;
        verify_record(RecordType::Manifest, &signed_manifest, &m_raw_body)
            .map_err(|e| format!("manifest sig: {e:?}"))?
    } else {
        verify_record(RecordType::Manifest, &signed_manifest, &sealed.signer_key)
            .map_err(|e| format!("manifest sig: {e:?}"))?
    };
    let manifest = Manifest::parse(manifest_body).map_err(|e| format!("manifest parse: {e:?}"))?;

    let mut allowed: BTreeSet<Vec<u8>> = grant.disclosed_file_ids.iter().cloned().collect();
    let mut disclosed_files = BTreeMap::new();
    for fk in &bundle.files {
        if !allowed.remove(&fk.file_id) {
            return Err("HPKE bundle contains file_id outside signed grant".into());
        }
        let att = manifest
            .attachments
            .iter()
            .find(|a| a.file_id == fk.file_id)
            .ok_or("disclosed file missing from manifest")?;
        let f_ct = store.get(&fk.blob_hash).ok_or("missing file ciphertext")?;
        let pt = wire::decrypt(&fk.file_key, &file_aad(&fk.file_id, &att.commitment), f_ct)
            .ok_or("file decrypt failed")?;
        if !check_file(&manifest, &fk.file_id, &fk.file_salt, &pt) {
            return Err("disclosed file fails manifest commitment check".into());
        }
        disclosed_files.insert(fk.file_id.clone(), (att.role.clone(), pt));
    }
    if !allowed.is_empty() {
        return Err("HPKE bundle missing granted file key".into());
    }

    Ok(VerifiedGrantContent {
        grant,
        manifest,
        disclosed_files,
        representative_acting: rep_acting,
    })
}

fn verify_record_untrusted_peek_item_key(signed: &[u8]) -> Result<XOnlyPublicKey, String> {
    let d = RecordType::Manifest.domain().as_bytes();
    if signed.len() < d.len() + 64 || &signed[..d.len()] != d {
        return Err("not a signed manifest".into());
    }
    let body = &signed[d.len()..signed.len() - 64];
    let m = Manifest::parse(body).map_err(|e| format!("manifest parse: {e:?}"))?;
    Ok(m.item_key)
}

/// Separate live tracker-link grant (`RecordType::LiveGrant`, §5.1.1) bound via HPKE AAD.
pub fn issue_and_open_live_grant_roundtrip_aad(
    owner_kp: &Keypair,
    recipient_xo: &XOnlyPublicKey,
    item_leaf: &[u8; 32],
    case_id: &[u8; 32],
    provider: &str,
    scope: &str,
    delivery_deadline: u32,
    provider_url: &[u8],
) -> Result<(Vec<u8>, HpkeCiphertext), String> {
    let body = Fields::new()
        .u8(1)
        .bytes(item_leaf)
        .bytes(case_id)
        .bytes(provider.as_bytes())
        .bytes(scope.as_bytes())
        .bytes(&recipient_xo.serialize())
        .u32(delivery_deadline)
        .into_vec();
    let signed = sign_record(RecordType::LiveGrant, &body, owner_kp);
    let ct = hpke_seal(
        &even_pubkey(recipient_xo),
        b"bitaid-asset-live-grant-v1",
        &signed,
        provider_url,
    )?;
    Ok((signed, ct))
}

/// Separate history disclosure grant (`RecordType::HistoryGrant`, §5.1.1) wrapping only approved
/// window/summary disclosure keys (never a rolling log key).
pub fn issue_history_grant(
    owner_kp: &Keypair,
    recipient_xo: &XOnlyPublicKey,
    item_leaf: &[u8; 32],
    case_id: &[u8; 32],
    summary_or_window_digest: &[u8; 32],
    approved_window_key: &[u8; 32],
) -> Result<(Vec<u8>, HpkeCiphertext), String> {
    let body = Fields::new()
        .u8(1)
        .bytes(item_leaf)
        .bytes(case_id)
        .bytes(summary_or_window_digest)
        .bytes(&recipient_xo.serialize())
        .into_vec();
    let signed = sign_record(RecordType::HistoryGrant, &body, owner_kp);
    let ct = hpke_seal(
        &even_pubkey(recipient_xo),
        b"bitaid-asset-history-grant-v1",
        &signed,
        approved_window_key,
    )?;
    Ok((signed, ct))
}

// ---------------------------------------------------------------------------------------------
// Pure-Rust Tor-only OpenTimestamps client (Specification §5.1.1)
// ---------------------------------------------------------------------------------------------

pub const DEFAULT_OTS_CALENDARS: [&str; 3] = [
    "https://a.pool.opentimestamps.org",
    "https://b.pool.opentimestamps.org",
    "https://alice.btc.calendar.opentimestamps.org",
];

fn normalize_cal_url(raw: &str) -> Result<String, String> {
    let u = raw.trim().trim_end_matches('/');
    if !(u.starts_with("http://") || u.starts_with("https://")) {
        return Err(format!("invalid OTS calendar URL: {raw}"));
    }
    Ok(u.to_string())
}

/// Tor-only OpenTimestamps client built directly on `bitaid_core::registry::ots`.
/// Uses isolated SOCKS5 credentials per calendar request (`IsolateSOCKSAuth`) and refuses any
/// clearnet fallback.
#[derive(Clone, Debug)]
pub struct OtsTorClient {
    socks_addr: String,
    calendars: Vec<String>,
}

impl OtsTorClient {
    pub fn new(socks_addr: impl Into<String>, calendars: Vec<String>) -> Result<Self, String> {
        let socks = socks_addr.into().trim().to_string();
        if socks.is_empty() || !socks.contains(':') {
            return Err(
                "Tor SOCKS5 proxy address is required for OTS (no clearnet fallback)".into(),
            );
        }
        let mut cals = Vec::with_capacity(calendars.len());
        for c in calendars {
            cals.push(normalize_cal_url(&c)?);
        }
        if cals.is_empty() {
            return Err("at least one OTS calendar URL is required".into());
        }
        Ok(Self {
            socks_addr: socks,
            calendars: cals,
        })
    }

    pub fn calendars(&self) -> &[String] {
        &self.calendars
    }

    /// Builds a one-shot `ureq::Agent` over SOCKS5 with fresh random circuit-isolation credentials.
    fn isolated_agent(&self) -> Result<ureq::Agent, String> {
        let user: u128 = rand::random();
        let pass: u128 = rand::random();
        let proxy_url = format!("socks5://{user:032x}:{pass:032x}@{}", self.socks_addr);
        let proxy = ureq::Proxy::new(&proxy_url)
            .map_err(|e| format!("invalid SOCKS5 proxy config: {e}"))?;
        Ok(ureq::AgentBuilder::new()
            .proxy(proxy)
            // Never follow a redirect: a calendar (or a Tor exit on a plain-http calendar) could
            // otherwise send the client to a host that is not in `self.calendars`.
            .redirects(0)
            .timeout(OTS_HTTP_TIMEOUT)
            .user_agent(OTS_TOR_UA)
            .build())
    }

    fn read_capped(resp: ureq::Response) -> Result<Vec<u8>, String> {
        if resp.status() != 200 {
            return Err(format!(
                "OTS calendar answered HTTP {} (redirects are not followed)",
                resp.status()
            ));
        }
        let mut buf = Vec::with_capacity(1024);
        resp.into_reader()
            .take((ots::MAX_FILE + 1) as u64)
            .read_to_end(&mut buf)
            .map_err(|e| e.to_string())?;
        if buf.len() > ots::MAX_FILE {
            return Err("OTS calendar response exceeds 64 KiB limit".into());
        }
        Ok(buf)
    }

    /// Submits `baar_payload` to each configured calendar using fresh 16-byte blinding nonces over
    /// independent Tor circuits, returning the combined detached `.ots` file.
    pub fn submit_baar(&self, baar_payload: &[u8; 37]) -> Result<Vec<u8>, String> {
        let mut branches = Vec::new();
        let mut errs = Vec::new();
        for cal in &self.calendars {
            let nonce: [u8; 16] = rand::random();
            let (_, blinded) = ots::blinded_commitment(baar_payload, &nonce);
            let agent = self.isolated_agent()?;
            let url = format!("{cal}/digest");
            let res = agent
                .post(&url)
                .set("Content-Type", "application/x-www-form-urlencoded")
                .set("Accept", "application/vnd.opentimestamps.v1")
                .send_bytes(&blinded);
            match res {
                Ok(resp) => match Self::read_capped(resp).and_then(|raw| {
                    ots::parse_fragment(&blinded, &raw).map_err(|e| format!("{e:?}"))
                }) {
                    Ok(ts) => branches.push((nonce, ts)),
                    Err(e) => errs.push(format!("{cal}: {e}")),
                },
                Err(e) => errs.push(format!("{cal}: {e}")),
            }
        }
        if branches.is_empty() {
            return Err(format!(
                "all OTS calendar submissions failed: {}",
                errs.join("; ")
            ));
        }
        ots::build_blinded_proof(baar_payload, &branches).map_err(|e| format!("{e:?}"))
    }

    /// Upgrades pending calendar branches in `ots_bytes` over isolated Tor circuits.
    /// Queries ONLY URIs whose origin matches `self.calendars` (never follows untrusted URLs).
    pub fn upgrade_ots(
        &self,
        baar_payload: &[u8; 37],
        ots_bytes: &[u8],
    ) -> Result<(Vec<u8>, usize), String> {
        let mut tree = ots::parse_tree(ots_bytes).map_err(|e| format!("{e:?}"))?;
        let want_digest = sha256_bytes(baar_payload);
        if tree.file_digest != want_digest {
            return Err("OTS file digest does not match BAAR payload".into());
        }
        let pending = ots::pending_commitments(&tree);
        if pending.is_empty() {
            return Ok((ots_bytes.to_vec(), 0));
        }
        let mut upgrades = 0usize;
        let mut seen_commitments = BTreeSet::new();
        for (raw_uri, commitment) in pending {
            if !seen_commitments.insert(commitment.clone()) {
                continue;
            }
            let norm_uri = match normalize_cal_url(&raw_uri) {
                Ok(u) if self.calendars.iter().any(|c| c == &u) => u,
                _ => continue,
            };
            let agent = self.isolated_agent()?;
            let url = format!("{norm_uri}/timestamp/{}", hex::encode(&commitment));
            match agent
                .get(&url)
                .set("Accept", "application/vnd.opentimestamps.v1")
                .call()
            {
                Ok(resp) => {
                    if let Ok(raw) = Self::read_capped(resp) {
                        if let Ok(frag) = ots::parse_fragment(&commitment, &raw) {
                            if let Ok(next_tree) = ots::splice_upgrade(&tree, &commitment, &frag) {
                                tree = next_tree;
                                upgrades += 1;
                            }
                        }
                    }
                }
                Err(ureq::Error::Status(404, _)) => {}
                Err(_) => {}
            }
        }
        let out = ots::serialize_proof(&tree).map_err(|e| format!("{e:?}"))?;
        Ok((out, upgrades))
    }
}

// ---------------------------------------------------------------------------------------------
// Local proof verification & chronology against §7.2 HeaderStore
// ---------------------------------------------------------------------------------------------

#[derive(Clone, Debug)]
pub enum ProofRoute {
    Direct(DirectProof),
    Ots(Vec<u8>),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum PriorEvidenceStatus {
    /// Inclusion strictly before incident start; six confirmations by the evidence deadline.
    PriorCredited {
        inclusion_height: u32,
        block_hash: [u8; 32],
        confirmations: u32,
    },
    /// Verified inclusion on the active chain, fewer than 6 confirmations so far.
    IncludedPendingConfirmations {
        inclusion_height: u32,
        block_hash: [u8; 32],
        confirmations: u32,
    },
    /// Confirmed on chain at/after the incident began (e.g. anchored between theft and alert): zero prior credit.
    PostIncidentNoCredit {
        inclusion_height: u32,
        block_hash: [u8; 32],
        incident_start_height: u32,
    },
    /// Incident start height unknown; anchored at/before alert: timing uncertain, no prior credit.
    TimingUncertain {
        inclusion_height: u32,
        block_hash: [u8; 32],
        alert_height: u32,
    },
    /// Only pending / non-Bitcoin attestations exist.
    Pending,
    /// Attested heights lie outside the local §7.2 `HeaderStore` range.
    Unverifiable { heights: Vec<u32> },
}

/// Evaluates `signed_record` + `batch_path` + outer `proofs` purely locally against `headers` (§5.1.1).
/// Skips individual malformed/tampered proof routes (returning their error notes) so a bad sibling
/// route cannot mask an independently valid proof; returns `Err` only if the batch path itself is
/// invalid or every supplied route failed without yielding any valid inclusion, unverifiable height,
/// or pending OTS attestation.
/// Chronology: inclusion strictly before incident start; six confirmations by the evidence deadline.
pub fn verify_record_proofs_with_report(
    signed_record: &[u8],
    leaf_kind: LeafKind,
    batch_path: &BatchPath,
    proofs: &[ProofRoute],
    headers: &dyn HeaderStore,
    incident_start_height: Option<u32>,
    alert_height: u32,
) -> Result<(PriorEvidenceStatus, Vec<String>), String> {
    let lh = leaf(leaf_kind, signed_record);
    let root = root_from_path(&lh, batch_path)
        .ok_or_else(|| "invalid BAAR batch path for record".to_string())?;
    let payload = baar_payload(&root);

    let mut matches: Vec<(u32, [u8; 32])> = Vec::new();
    let mut unverifiable: Vec<u32> = Vec::new();
    let mut rejected_routes: Vec<String> = Vec::new();
    let mut saw_valid_pending_ots = false;

    for (idx, route) in proofs.iter().enumerate() {
        match route {
            ProofRoute::Direct(dp) => {
                match verify_direct(&payload, dp, &|h| headers.raw_header_at(h)) {
                    Ok(bh) => matches.push((dp.height, bh)),
                    Err(bitaid_core::registry::RegistryError::HeaderUnavailable(h)) => {
                        unverifiable.push(h);
                    }
                    Err(e) => {
                        rejected_routes.push(format!("route {idx} direct proof rejected: {e:?}"))
                    }
                }
            }
            ProofRoute::Ots(bytes) => {
                match ots::verify(&payload, bytes, &|h| headers.raw_header_at(h)) {
                    Ok((ok, unv)) => {
                        if ok.is_empty() && unv.is_empty() {
                            saw_valid_pending_ots = true;
                        }
                        for v in ok {
                            matches.push((v.height, v.block_hash));
                        }
                        unverifiable.extend(unv);
                    }
                    Err(e) => {
                        rejected_routes.push(format!("route {idx} OTS proof rejected: {e:?}"))
                    }
                }
            }
        }
    }

    matches.sort_by_key(|(h, _)| *h);
    matches.dedup();
    if let Some((inc_h, bh)) = matches.first().copied() {
        let tip = headers.tip_height();
        let confs = tip.saturating_sub(inc_h).saturating_add(1);
        let status = if tip < inc_h {
            PriorEvidenceStatus::Unverifiable {
                heights: vec![inc_h],
            }
        } else if let Some(start_h) = incident_start_height {
            if inc_h >= start_h {
                PriorEvidenceStatus::PostIncidentNoCredit {
                    inclusion_height: inc_h,
                    block_hash: bh,
                    incident_start_height: start_h,
                }
            } else if prior_credit(inc_h, tip) {
                PriorEvidenceStatus::PriorCredited {
                    inclusion_height: inc_h,
                    block_hash: bh,
                    confirmations: confs,
                }
            } else {
                PriorEvidenceStatus::IncludedPendingConfirmations {
                    inclusion_height: inc_h,
                    block_hash: bh,
                    confirmations: confs,
                }
            }
        } else {
            PriorEvidenceStatus::TimingUncertain {
                inclusion_height: inc_h,
                block_hash: bh,
                alert_height,
            }
        };
        return Ok((status, rejected_routes));
    }

    if !unverifiable.is_empty() {
        unverifiable.sort_unstable();
        unverifiable.dedup();
        return Ok((
            PriorEvidenceStatus::Unverifiable {
                heights: unverifiable,
            },
            rejected_routes,
        ));
    }
    if saw_valid_pending_ots || rejected_routes.is_empty() {
        return Ok((PriorEvidenceStatus::Pending, rejected_routes));
    }
    Err(rejected_routes.join("; "))
}

/// Evaluates `signed_record` + `batch_path` + outer `proofs` purely locally against `headers` (§5.1.1).
/// Selects the earliest valid active-chain inclusion (skipping individual malformed sibling routes);
/// inclusion must be strictly before incident start, with six confirmations by the evidence deadline.
pub fn verify_record_proofs(
    signed_record: &[u8],
    leaf_kind: LeafKind,
    batch_path: &BatchPath,
    proofs: &[ProofRoute],
    headers: &dyn HeaderStore,
    incident_start_height: Option<u32>,
    alert_height: u32,
) -> Result<PriorEvidenceStatus, String> {
    verify_record_proofs_with_report(
        signed_record,
        leaf_kind,
        batch_path,
        proofs,
        headers,
        incident_start_height,
        alert_height,
    )
    .map(|(status, _)| status)
}

/// Forms a local single-leaf or multi-leaf BAAR v1 batch (`root`, per-leaf `BatchPath`, and `baar_payload`).
pub fn form_local_batch(leaves: &[[u8; 32]]) -> Option<([u8; 32], Vec<BatchPath>, [u8; 37])> {
    let root = batch_root(leaves)?;
    let mut paths = Vec::with_capacity(leaves.len());
    for i in 0..leaves.len() {
        paths.push(batch_path(leaves, i)?);
    }
    Some((root, paths, baar_payload(&root)))
}

/// Helper verifying whether a local `header_at` block header matches `merkle_root` and `hash`.
pub fn header_matches(hdr: &[u8; 80], merkle_root: &[u8; 32]) -> Option<[u8; 32]> {
    (header_merkle_root(hdr) == *merkle_root).then(|| header_hash(hdr))
}

/// Helper used by `create_item` consumers to extract `tag_hash` cleanly if needed.
pub fn manifest_record_digest(signed_manifest: &[u8]) -> [u8; 32] {
    tag_hash("", signed_manifest)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn hpke_base_roundtrip_and_aad_tamper_fails() {
        let secp = Secp256k1::new();
        let kp = Keypair::new(&secp, &mut rand::thread_rng());
        let pk = even_pubkey(&kp.x_only_public_key().0);
        let sk = even_secret(&kp);
        let ct = hpke_seal(&pk, b"info", b"canonical-grant", b"secret-file-key").unwrap();
        let pt = hpke_open(&sk, b"info", b"canonical-grant", &ct).unwrap();
        assert_eq!(pt, b"secret-file-key");
        assert!(hpke_open(&sk, b"info", b"tampered-grant", &ct).is_err());
        assert!(hpke_open(&sk, b"wrong-info", b"canonical-grant", &ct).is_err());
    }
}
