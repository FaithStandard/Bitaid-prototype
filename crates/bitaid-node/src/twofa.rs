//! Opt-in network 2FA enforcement (Spec Appendix B.4, PR #62).
//!
//! Any responder or arbitrator may enrol an independent second factor under `registry_case()`
//! using one of three device kinds across four wire schemes:
//! - YubiKey (FIDO2 NFC/USB, blind tap): `fido2-es256` (P-256) or `fido2-eddsa` (Ed25519).
//! - Hardware wallet (screen, signed message): `btc-message` (BIP-137 over short human text
//!   containing the action digest; verdict commits stay blind until `VerdictReveal`).
//! - Spare phone / tablet in offline Bitaid 2FA Signer Mode (screen, QR/USB/optional BT):
//!   `bip340` (secp256k1 Schnorr, device-local key that recomputes the digest from displayed fields).
//!
//! Security invariants:
//! 1. While enrolled, a bare `Msg::TwoFaEnrol` MUST be ignored (no overwrite by identity key alone).
//! 2. Removing or replacing an active 2FA key requires `Msg::TwoFaRemove` authenticated by the
//!    current 2FA key (in its enrolled scheme) OR the identity's pre-registered cold key (`W_op`
//!    via BIP-340), bound to `enrol_height`.
//! 3. Only `cold_key` explicitly bound inside `TwoFaEnrol` or chain-anchored pre-enrolment
//!    (`height <= enrol_height`) timed messages (`SeatOffer` / `RelockRequest`) may authorize cold recovery.

use crate::wire::{self, Ballot, Class, Envelope, Msg, Severity};
use base64::engine::general_purpose::{STANDARD as B64_STD, URL_SAFE_NO_PAD as B64_URL};
use base64::Engine;
use bitaid_core::hashes::tagged;
use bitcoin::address::NetworkUnchecked;
use bitcoin::secp256k1::ecdsa::{RecoverableSignature, RecoveryId};
use bitcoin::secp256k1::{
    schnorr, Keypair, Message, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey,
};
use bitcoin::sign_message::signed_msg_hash;
use bitcoin::{Address, AddressType, CompressedPublicKey, Network, PublicKey as BtcPublicKey};
use ciborium::Value as CborVal;
use ed25519_dalek::{
    Signature as EdSignature, Signer as _, SigningKey as EdSigningKey,
    VerifyingKey as EdVerifyingKey,
};
use p256::ecdsa::{
    signature::Signer as _, signature::Verifier as _, Signature as P256Sig,
    SigningKey as P256SigningKey, VerifyingKey as P256VerifyingKey,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::str::FromStr;

pub const DEFAULT_FIDO2_RP_ID: &str = "bitaid";

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TwoFaAction {
    Accept,
    SeatOffer,
    VerdictCommit,
}

impl TwoFaAction {
    pub fn kind_str(self) -> &'static str {
        match self {
            Self::Accept => "accept",
            Self::SeatOffer => "seat",
            Self::VerdictCommit => "verdict",
        }
    }

    pub fn kind_bytes(self) -> &'static [u8] {
        self.kind_str().as_bytes()
    }
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash, Serialize, Deserialize)]
pub enum TwoFaScheme {
    #[serde(rename = "fido2-es256")]
    Fido2Es256,
    #[serde(rename = "fido2-eddsa")]
    Fido2Eddsa,
    #[serde(rename = "btc-message")]
    BtcMessage,
    #[serde(rename = "bip340")]
    Bip340,
}

impl TwoFaScheme {
    pub fn as_str(self) -> &'static str {
        match self {
            Self::Fido2Es256 => "fido2-es256",
            Self::Fido2Eddsa => "fido2-eddsa",
            Self::BtcMessage => "btc-message",
            Self::Bip340 => "bip340",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "fido2-es256" => Some(Self::Fido2Es256),
            "fido2-eddsa" => Some(Self::Fido2Eddsa),
            "btc-message" => Some(Self::BtcMessage),
            "bip340" | "" => Some(Self::Bip340),
            _ => None,
        }
    }

    pub fn is_fido2(self) -> bool {
        matches!(self, Self::Fido2Es256 | Self::Fido2Eddsa)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum BtcMessageTarget {
    CompressedPubkey(PublicKey),
    Address(String),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TwoFaKey {
    Bip340(XOnlyPublicKey),
    Fido2Es256 {
        sec1_uncompressed: [u8; 65],
        rp_id: String,
        credential_id: Option<String>,
    },
    Fido2Eddsa {
        pubkey: [u8; 32],
        rp_id: String,
        credential_id: Option<String>,
    },
    BtcMessage {
        target: BtcMessageTarget,
        derivation_path: Option<String>,
    },
}

impl TwoFaKey {
    pub fn scheme(&self) -> TwoFaScheme {
        match self {
            Self::Bip340(_) => TwoFaScheme::Bip340,
            Self::Fido2Es256 { .. } => TwoFaScheme::Fido2Es256,
            Self::Fido2Eddsa { .. } => TwoFaScheme::Fido2Eddsa,
            Self::BtcMessage { .. } => TwoFaScheme::BtcMessage,
        }
    }

    pub fn rp_id(&self) -> Option<&str> {
        match self {
            Self::Fido2Es256 { rp_id, .. } | Self::Fido2Eddsa { rp_id, .. } => Some(rp_id),
            _ => None,
        }
    }

    pub fn credential_id(&self) -> Option<&str> {
        match self {
            Self::Fido2Es256 { credential_id, .. } | Self::Fido2Eddsa { credential_id, .. } => {
                credential_id.as_deref()
            }
            _ => None,
        }
    }

    pub fn derivation_path(&self) -> Option<&str> {
        match self {
            Self::BtcMessage {
                derivation_path, ..
            } => derivation_path.as_deref(),
            _ => None,
        }
    }

    pub fn canonical_bytes(&self) -> Vec<u8> {
        match self {
            Self::Bip340(xo) => xo.serialize().to_vec(),
            Self::Fido2Es256 {
                sec1_uncompressed,
                rp_id,
                credential_id,
            } => {
                let mut v = Vec::new();
                v.extend_from_slice(sec1_uncompressed);
                v.push(0);
                v.extend_from_slice(rp_id.as_bytes());
                if let Some(cid) = credential_id {
                    v.push(0);
                    v.extend_from_slice(cid.as_bytes());
                }
                v
            }
            Self::Fido2Eddsa {
                pubkey,
                rp_id,
                credential_id,
            } => {
                let mut v = Vec::new();
                v.extend_from_slice(pubkey);
                v.push(0);
                v.extend_from_slice(rp_id.as_bytes());
                if let Some(cid) = credential_id {
                    v.push(0);
                    v.extend_from_slice(cid.as_bytes());
                }
                v
            }
            Self::BtcMessage { target, .. } => match target {
                BtcMessageTarget::CompressedPubkey(pk) => pk.serialize().to_vec(),
                BtcMessageTarget::Address(addr) => addr.as_bytes().to_vec(),
            },
        }
    }

    pub fn from_wire(
        scheme: &str,
        raw_pubkey: &str,
        credential_id: Option<&str>,
        rp_id: Option<&str>,
        derivation_path: Option<&str>,
    ) -> Option<Self> {
        let sc = TwoFaScheme::parse(scheme)?;
        let raw = raw_pubkey.trim();
        if raw.is_empty() {
            return None;
        }
        let cid = credential_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        let rp = rp_id
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .unwrap_or(DEFAULT_FIDO2_RP_ID);
        if rp.len() > 128
            || rp
                .bytes()
                .any(|b| b.is_ascii_control() || b.is_ascii_whitespace())
        {
            return None;
        }
        let rp = rp.to_string();
        let dpath = derivation_path
            .map(str::trim)
            .filter(|s| !s.is_empty())
            .map(|s| s.to_string());
        match sc {
            TwoFaScheme::Bip340 => Some(Self::Bip340(wire::xonly(raw)?)),
            TwoFaScheme::Fido2Es256 => {
                let sec1 = parse_p256_pubkey_hex(raw)?;
                P256VerifyingKey::from_sec1_bytes(&sec1).ok()?;
                Some(Self::Fido2Es256 {
                    sec1_uncompressed: sec1,
                    rp_id: rp,
                    credential_id: cid,
                })
            }
            TwoFaScheme::Fido2Eddsa => {
                let pk = parse_ed25519_pubkey_hex(raw)?;
                EdVerifyingKey::from_bytes(&pk).ok()?;
                Some(Self::Fido2Eddsa {
                    pubkey: pk,
                    rp_id: rp,
                    credential_id: cid,
                })
            }
            TwoFaScheme::BtcMessage => {
                let target = parse_btc_message_target(raw)?;
                Some(Self::BtcMessage {
                    target,
                    derivation_path: dpath,
                })
            }
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFaEnrollment {
    pub key: TwoFaKey,
    pub scheme: TwoFaScheme,
    pub pubkey_raw: String,
    pub enrol_height: u32,
    pub cold_key: Option<XOnlyPublicKey>,
}

// ---------------------------------------------------------------------------
// COSE_Key CBOR helpers (RFC 9052 / CTAP2) for YubiKey P-256 and Ed25519
// ---------------------------------------------------------------------------

fn cbor_i128(v: &CborVal) -> Option<i128> {
    match v {
        CborVal::Integer(i) => Some(i128::from(*i)),
        _ => None,
    }
}

fn cbor_bytes(v: &CborVal) -> Option<&[u8]> {
    match v {
        CborVal::Bytes(b) => Some(b.as_slice()),
        _ => None,
    }
}

fn cose_find<'a>(map: &'a [(CborVal, CborVal)], key: i128) -> Option<&'a CborVal> {
    map.iter()
        .find(|(k, _)| cbor_i128(k) == Some(key))
        .map(|(_, v)| v)
}

/// Decodes a P-256 COSE_Key (`kty=2 EC2`, `crv=1 P-256`, `alg=-7 ES256`) into 65-byte SEC1 uncompressed.
pub fn parse_cose_es256(cose_bytes: &[u8]) -> Option<[u8; 65]> {
    let val: CborVal = ciborium::from_reader(cose_bytes).ok()?;
    let CborVal::Map(ref entries) = val else {
        return None;
    };
    if cbor_i128(cose_find(entries, 1)?)? != 2 {
        return None; // kty != EC2
    }
    if let Some(alg) = cose_find(entries, 3).and_then(cbor_i128) {
        if alg != -7 {
            return None; // alg != ES256
        }
    }
    if cbor_i128(cose_find(entries, -1)?)? != 1 {
        return None; // crv != P-256
    }
    let x = cbor_bytes(cose_find(entries, -2)?)?;
    let y = cbor_bytes(cose_find(entries, -3)?)?;
    if x.len() != 32 || y.len() != 32 {
        return None;
    }
    let mut out = [0u8; 65];
    out[0] = 0x04;
    out[1..33].copy_from_slice(x);
    out[33..65].copy_from_slice(y);
    P256VerifyingKey::from_sec1_bytes(&out).ok()?;
    Some(out)
}

/// Encodes a 65-byte uncompressed P-256 SEC1 key as a canonical CTAP2 COSE_Key CBOR map.
pub fn encode_cose_es256(sec1_uncompressed: &[u8; 65]) -> Vec<u8> {
    let map = CborVal::Map(vec![
        (CborVal::Integer(1.into()), CborVal::Integer(2.into())),
        (CborVal::Integer(3.into()), CborVal::Integer((-7).into())),
        (CborVal::Integer((-1).into()), CborVal::Integer(1.into())),
        (
            CborVal::Integer((-2).into()),
            CborVal::Bytes(sec1_uncompressed[1..33].to_vec()),
        ),
        (
            CborVal::Integer((-3).into()),
            CborVal::Bytes(sec1_uncompressed[33..65].to_vec()),
        ),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("encode COSE ES256");
    out
}

/// Decodes an Ed25519 COSE_Key (`kty=1 OKP`, `crv=6 Ed25519`, `alg=-8 EdDSA`) into 32-byte public key.
pub fn parse_cose_eddsa(cose_bytes: &[u8]) -> Option<[u8; 32]> {
    let val: CborVal = ciborium::from_reader(cose_bytes).ok()?;
    let CborVal::Map(ref entries) = val else {
        return None;
    };
    if cbor_i128(cose_find(entries, 1)?)? != 1 {
        return None; // kty != OKP
    }
    if let Some(alg) = cose_find(entries, 3).and_then(cbor_i128) {
        if alg != -8 {
            return None; // alg != EdDSA
        }
    }
    if cbor_i128(cose_find(entries, -1)?)? != 6 {
        return None; // crv != Ed25519
    }
    let x = cbor_bytes(cose_find(entries, -2)?)?;
    if x.len() != 32 {
        return None;
    }
    let arr: [u8; 32] = x.try_into().ok()?;
    EdVerifyingKey::from_bytes(&arr).ok()?;
    Some(arr)
}

/// Encodes a 32-byte Ed25519 public key as a canonical CTAP2 COSE_Key CBOR map.
pub fn encode_cose_eddsa(pk: &[u8; 32]) -> Vec<u8> {
    let map = CborVal::Map(vec![
        (CborVal::Integer(1.into()), CborVal::Integer(1.into())),
        (CborVal::Integer(3.into()), CborVal::Integer((-8).into())),
        (CborVal::Integer((-1).into()), CborVal::Integer(6.into())),
        (CborVal::Integer((-2).into()), CborVal::Bytes(pk.to_vec())),
    ]);
    let mut out = Vec::new();
    ciborium::into_writer(&map, &mut out).expect("encode COSE EdDSA");
    out
}

fn parse_p256_pubkey_hex(raw: &str) -> Option<[u8; 65]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    if bytes.len() == 65 && bytes[0] == 0x04 {
        let vk = P256VerifyingKey::from_sec1_bytes(&bytes).ok()?;
        let pt = vk.to_encoded_point(false);
        return pt.as_bytes().try_into().ok();
    }
    if bytes.len() == 33 && (bytes[0] == 0x02 || bytes[0] == 0x03) {
        let vk = P256VerifyingKey::from_sec1_bytes(&bytes).ok()?;
        let pt = vk.to_encoded_point(false);
        return pt.as_bytes().try_into().ok();
    }
    parse_cose_es256(&bytes)
}

fn parse_ed25519_pubkey_hex(raw: &str) -> Option<[u8; 32]> {
    let bytes = hex::decode(raw.trim()).ok()?;
    if bytes.len() == 32 {
        let arr: [u8; 32] = bytes.try_into().ok()?;
        EdVerifyingKey::from_bytes(&arr).ok()?;
        return Some(arr);
    }
    parse_cose_eddsa(&bytes)
}

fn parse_btc_message_target(raw: &str) -> Option<BtcMessageTarget> {
    let t = raw.trim();
    if t.len() == 66 {
        if let Ok(bytes) = hex::decode(t) {
            if let Ok(pk) = PublicKey::from_slice(&bytes) {
                return Some(BtcMessageTarget::CompressedPubkey(pk));
            }
        }
    }
    let unchecked = Address::<NetworkUnchecked>::from_str(t).ok()?;
    let addr = unchecked.assume_checked();
    match addr.address_type() {
        Some(AddressType::P2pkh | AddressType::P2wpkh | AddressType::P2sh) => {
            Some(BtcMessageTarget::Address(t.to_string()))
        }
        _ => None,
    }
}

// ---------------------------------------------------------------------------
// FIDO2 / CTAP2 assertion encoding & verification
// ---------------------------------------------------------------------------

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct Fido2Assertion {
    /// Hex or base64(url) encoded WebAuthn/CTAP2 authenticatorData (>= 37 bytes).
    pub authenticator_data: String,
    /// WebAuthn clientDataJSON (UTF-8 JSON string containing `"challenge"` base64url).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_json: Option<String>,
    /// Direct CTAP2 32-byte clientDataHash (64-hex) when invoking hardware NFC/USB directly.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub client_data_hash: Option<String>,
    /// Hex or base64(url) encoded signature (DER or 64-byte raw for ES256; 64-byte for EdDSA).
    pub signature: String,
}

fn decode_flexible_bytes(s: &str) -> Option<Vec<u8>> {
    let t = s.trim();
    if t.is_empty() {
        return None;
    }
    if t.len() % 2 == 0 && t.bytes().all(|b| b.is_ascii_hexdigit()) {
        if let Ok(v) = hex::decode(t) {
            return Some(v);
        }
    }
    B64_URL
        .decode(t.trim_end_matches('='))
        .ok()
        .or_else(|| B64_STD.decode(t).ok())
}

pub fn verify_fido2_assertion(
    key: &TwoFaKey,
    expected_digest: &[u8; 32],
    sig_payload: &str,
) -> bool {
    let Ok(a) = serde_json::from_str::<Fido2Assertion>(sig_payload.trim()) else {
        return false;
    };
    let Some(rp_id) = key.rp_id() else {
        return false;
    };
    let Some(auth_data) = decode_flexible_bytes(&a.authenticator_data) else {
        return false;
    };
    // RP ID hash (32B) + flags (1B) + signCount (4B) = minimum 37 bytes.
    if auth_data.len() < 37 {
        return false;
    }
    let expected_rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    if auth_data[0..32] != expected_rp_hash {
        return false;
    }
    // User Presence (UP, bit 0) is mandatory; signature counter is ignored per §B.4.
    if (auth_data[32] & 0x01) == 0 {
        return false;
    }
    let cdh: [u8; 32] = match (&a.client_data_json, &a.client_data_hash) {
        (Some(cdj), None) => {
            let Ok(v) = serde_json::from_str::<serde_json::Value>(cdj) else {
                return false;
            };
            if v.get("type").and_then(|x| x.as_str()) != Some("webauthn.get") {
                return false;
            }
            let Some(ch_b64) = v.get("challenge").and_then(|x| x.as_str()) else {
                return false;
            };
            let Some(ch_bytes) = decode_flexible_bytes(ch_b64) else {
                return false;
            };
            if ch_bytes.as_slice() != expected_digest {
                return false;
            }
            Sha256::digest(cdj.as_bytes()).into()
        }
        (None, Some(cdh_s)) => {
            let Some(cdh_bytes) = decode_flexible_bytes(cdh_s) else {
                return false;
            };
            if cdh_bytes.as_slice() != expected_digest {
                return false;
            }
            *expected_digest
        }
        _ => return false,
    };
    let Some(sig_bytes) = decode_flexible_bytes(&a.signature) else {
        return false;
    };
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&cdh);

    match key {
        TwoFaKey::Fido2Es256 {
            sec1_uncompressed, ..
        } => {
            let Ok(vk) = P256VerifyingKey::from_sec1_bytes(sec1_uncompressed) else {
                return false;
            };
            let parsed_sig = P256Sig::from_der(&sig_bytes)
                .ok()
                .or_else(|| P256Sig::from_slice(&sig_bytes).ok());
            let Some(sig) = parsed_sig else {
                return false;
            };
            let norm = sig.normalize_s().unwrap_or(sig);
            vk.verify(&signed, &norm).is_ok()
        }
        TwoFaKey::Fido2Eddsa { pubkey, .. } => {
            let Ok(vk) = EdVerifyingKey::from_bytes(pubkey) else {
                return false;
            };
            let Ok(sig) = EdSignature::from_slice(&sig_bytes) else {
                return false;
            };
            vk.verify_strict(&signed, &sig).is_ok()
        }
        _ => false,
    }
}

pub fn build_fido2_auth_data(rp_id: &str, flags: u8, sign_count: u32) -> Vec<u8> {
    let rp_hash: [u8; 32] = Sha256::digest(rp_id.as_bytes()).into();
    let mut auth = Vec::with_capacity(37);
    auth.extend_from_slice(&rp_hash);
    auth.push(flags);
    auth.extend_from_slice(&sign_count.to_be_bytes());
    auth
}

/// Builds a WebAuthn ES256 assertion JSON fixture/client signature over `digest`.
pub fn sign_fido2_es256_webauthn(
    sk: &P256SigningKey,
    rp_id: &str,
    digest: &[u8; 32],
    flags: u8,
) -> String {
    let auth_data = build_fido2_auth_data(rp_id, flags, 1);
    let challenge = B64_URL.encode(digest);
    let cdj = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": format!("https://{rp_id}"),
    })
    .to_string();
    let cdh: [u8; 32] = Sha256::digest(cdj.as_bytes()).into();
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&cdh);
    let sig: P256Sig = sk.sign(&signed);
    let der = sig.to_der();
    serde_json::to_string(&Fido2Assertion {
        authenticator_data: hex::encode(auth_data),
        client_data_json: Some(cdj),
        client_data_hash: None,
        signature: hex::encode(der.as_bytes()),
    })
    .unwrap()
}

/// Builds a direct CTAP2 ES256 assertion JSON over `client_data_hash = digest`.
pub fn sign_fido2_es256_ctap(
    sk: &P256SigningKey,
    rp_id: &str,
    digest: &[u8; 32],
    flags: u8,
) -> String {
    let auth_data = build_fido2_auth_data(rp_id, flags, 1);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(digest);
    let sig: P256Sig = sk.sign(&signed);
    let der = sig.to_der();
    serde_json::to_string(&Fido2Assertion {
        authenticator_data: hex::encode(auth_data),
        client_data_json: None,
        client_data_hash: Some(hex::encode(digest)),
        signature: hex::encode(der.as_bytes()),
    })
    .unwrap()
}

/// Builds a WebAuthn Ed25519 assertion JSON fixture/client signature over `digest`.
pub fn sign_fido2_eddsa_webauthn(
    sk: &EdSigningKey,
    rp_id: &str,
    digest: &[u8; 32],
    flags: u8,
) -> String {
    let auth_data = build_fido2_auth_data(rp_id, flags, 1);
    let challenge = B64_URL.encode(digest);
    let cdj = serde_json::json!({
        "type": "webauthn.get",
        "challenge": challenge,
        "origin": format!("https://{rp_id}"),
    })
    .to_string();
    let cdh: [u8; 32] = Sha256::digest(cdj.as_bytes()).into();
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(&cdh);
    let sig: EdSignature = sk.sign(&signed);
    serde_json::to_string(&Fido2Assertion {
        authenticator_data: hex::encode(auth_data),
        client_data_json: Some(cdj),
        client_data_hash: None,
        signature: hex::encode(sig.to_bytes()),
    })
    .unwrap()
}

/// Builds a direct CTAP2 Ed25519 assertion JSON over `client_data_hash = digest`.
pub fn sign_fido2_eddsa_ctap(
    sk: &EdSigningKey,
    rp_id: &str,
    digest: &[u8; 32],
    flags: u8,
) -> String {
    let auth_data = build_fido2_auth_data(rp_id, flags, 1);
    let mut signed = Vec::with_capacity(auth_data.len() + 32);
    signed.extend_from_slice(&auth_data);
    signed.extend_from_slice(digest);
    let sig: EdSignature = sk.sign(&signed);
    serde_json::to_string(&Fido2Assertion {
        authenticator_data: hex::encode(auth_data),
        client_data_json: None,
        client_data_hash: Some(hex::encode(digest)),
        signature: hex::encode(sig.to_bytes()),
    })
    .unwrap()
}

// ---------------------------------------------------------------------------
// Hardware wallet `btc-message` (BIP-137) signed text helpers
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum BtcMsgAddrKind {
    P2pkhUncompressed,
    P2pkhCompressed,
    P2shP2wpkh,
    P2wpkh,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct BtcMessagePayload {
    pub text: String,
    pub sig: String,
}

pub fn format_ballot_words(ballot: &Ballot) -> String {
    let mut parts: Vec<String> = Vec::new();
    let mut faults = ballot.faults.clone();
    faults.sort_by_key(|f| (f.seat, f.severity, f.harmed));
    let mut acts = ballot.acts.clone();
    acts.sort_by_key(|a| a.seat);
    let mut act_seats: Vec<u8> = acts.iter().map(|a| a.seat).collect();
    act_seats.sort_unstable();
    let mut fault_by_seat: HashMap<u8, Vec<Severity>> = HashMap::new();
    for f in &faults {
        fault_by_seat.entry(f.seat).or_default().push(f.severity);
    }
    for act in &acts {
        let cls = match act.class {
            Class::Intervention => "intervention",
            Class::Documentation => "doc",
            Class::None => "none",
            Class::Present => "present",
        };
        let mut seat_s = format!("R{}:{cls}", act.seat as usize + 1);
        if let Some(sevs) = fault_by_seat.get(&act.seat) {
            for s in sevs {
                let sw = match s {
                    Severity::Lapse => "lapse",
                    Severity::Misconduct => "misconduct",
                    Severity::GrossNegligence => "gross-negligence",
                    Severity::Bannable => "bannable",
                };
                seat_s.push('+');
                seat_s.push_str(sw);
            }
        }
        parts.push(seat_s);
    }
    for f in &faults {
        if act_seats.binary_search(&f.seat).is_err() {
            let sw = match f.severity {
                Severity::Lapse => "lapse",
                Severity::Misconduct => "misconduct",
                Severity::GrossNegligence => "gross-negligence",
                Severity::Bannable => "bannable",
            };
            parts.push(format!("R{}:{sw}", f.seat as usize + 1));
        }
        if let Some(h) = f.harmed {
            parts.push(format!("harmed:R{}", h as usize + 1));
        }
    }
    parts.push(if ballot.outcome_achieved {
        "out:ok".into()
    } else {
        "out:no".into()
    });
    parts.push(if ballot.misuse {
        "caller:misuse".into()
    } else {
        "caller:none".into()
    });
    parts.join(" ")
}

fn fmt_dist_short(dist_m: Option<u32>) -> String {
    match dist_m {
        Some(m) if m >= 1000 => format!("{:.1}km", m as f64 / 1000.0),
        Some(m) => format!("{m}m"),
        None => "?m".to_string(),
    }
}

pub fn btc_accept_text(
    case_id: &str,
    dist_m: Option<u32>,
    reward_sats: u64,
    bond_sats: u64,
    digest: &[u8; 32],
) -> String {
    let cid = crate::pre(case_id, 8);
    let dist_s = fmt_dist_short(dist_m);
    let d_hex = hex::encode(digest);
    let d16 = crate::pre(&d_hex, 16);
    format!("BITAID ACCEPT case:{cid} {dist_s} reward:{reward_sats} bond:{bond_sats} d:{d16}")
}

pub fn btc_seat_text(case_id: &str, tier: u32, stake_sats: u64, digest: &[u8; 32]) -> String {
    let cid = crate::pre(case_id, 8);
    let d_hex = hex::encode(digest);
    let d16 = crate::pre(&d_hex, 16);
    format!("BITAID SEAT case:{cid} tier:{tier} stake:{stake_sats} d:{d16}")
}

pub fn btc_verdict_text(case_id: &str, tier: u32, ballot: &Ballot, digest: &[u8; 32]) -> String {
    let cid = crate::pre(case_id, 8);
    let words = format_ballot_words(ballot);
    let d_hex = hex::encode(digest);
    let d16 = crate::pre(&d_hex, 16);
    format!("BITAID VERDICT case:{cid} tier:{tier} {words} d:{d16}")
}

pub fn btc_enrol_text(
    identity: &XOnlyPublicKey,
    cold_key: Option<&XOnlyPublicKey>,
    digest: &[u8; 32],
) -> String {
    let id_hex = hex::encode(identity.serialize());
    let id8 = crate::pre(&id_hex, 8);
    let d_hex = hex::encode(digest);
    let d16 = crate::pre(&d_hex, 16);
    match cold_key {
        Some(ck) => {
            let ck_hex = hex::encode(ck.serialize());
            let ck8 = crate::pre(&ck_hex, 8);
            format!("BITAID 2FA ENROL id:{id8} cold:{ck8} d:{d16}")
        }
        None => format!("BITAID 2FA ENROL id:{id8} d:{d16}"),
    }
}

pub fn btc_remove_text(
    identity: &XOnlyPublicKey,
    enrol_height: u32,
    new_key: Option<&str>,
    digest: &[u8; 32],
) -> String {
    let id_hex = hex::encode(identity.serialize());
    let id8 = crate::pre(&id_hex, 8);
    let d_hex = hex::encode(digest);
    let d16 = crate::pre(&d_hex, 16);
    match new_key.map(str::trim).filter(|s| !s.is_empty()) {
        Some(nk) => format!(
            "BITAID 2FA REPLACE id:{id8} h:{enrol_height} new:{} d:{d16}",
            crate::pre(nk, 12)
        ),
        None => format!("BITAID 2FA REMOVE id:{id8} h:{enrol_height} d:{d16}"),
    }
}

pub fn sign_btc_message(sk: &SecretKey, text: &str, kind: BtcMsgAddrKind) -> String {
    let secp = Secp256k1::new();
    let msg_hash = signed_msg_hash(text);
    let msg = Message::from_digest(*msg_hash.as_ref());
    let rsig = secp.sign_ecdsa_recoverable(&msg, sk);
    let (recid, raw) = rsig.serialize_compact();
    let base = match kind {
        BtcMsgAddrKind::P2pkhUncompressed => 27u8,
        BtcMsgAddrKind::P2pkhCompressed => 31u8,
        BtcMsgAddrKind::P2shP2wpkh => 35u8,
        BtcMsgAddrKind::P2wpkh => 39u8,
    };
    let mut out = [0u8; 65];
    out[0] = base + recid.to_i32() as u8;
    out[1..65].copy_from_slice(&raw);
    B64_STD.encode(out)
}

fn parse_btc_compact_sig(sig_str: &str) -> Option<(u8, RecoverableSignature)> {
    let t = sig_str.trim();
    if t.is_empty() {
        return None;
    }
    let bytes = B64_STD.decode(t).ok().or_else(|| hex::decode(t).ok())?;
    if bytes.len() != 65 {
        return None;
    }
    let header = bytes[0];
    if !(27..=42).contains(&header) {
        return None;
    }
    let recid = RecoveryId::from_i32(((header - 27) & 0x03) as i32).ok()?;
    let rsig = RecoverableSignature::from_compact(&bytes[1..65], recid).ok()?;
    Some((header, rsig))
}

pub fn verify_btc_message_sig(target: &BtcMessageTarget, text: &str, sig_b64: &str) -> bool {
    let Some((header, rsig)) = parse_btc_compact_sig(sig_b64) else {
        return false;
    };
    let secp = Secp256k1::verification_only();
    let msg_hash = signed_msg_hash(text);
    let msg = Message::from_digest(*msg_hash.as_ref());
    let Ok(recovered) = secp.recover_ecdsa(&msg, &rsig) else {
        return false;
    };
    let compressed = header >= 31;
    match target {
        BtcMessageTarget::CompressedPubkey(expected) => compressed && recovered == *expected,
        BtcMessageTarget::Address(addr_str) => {
            let Ok(unchecked) = Address::<NetworkUnchecked>::from_str(addr_str.trim()) else {
                return false;
            };
            let addr = unchecked.assume_checked();
            let spk = addr.script_pubkey();
            let comp = CompressedPublicKey(recovered);
            let btc_pk = BtcPublicKey {
                compressed,
                inner: recovered,
            };
            match addr.address_type() {
                Some(AddressType::P2pkh) => {
                    header <= 34 && Address::p2pkh(btc_pk, Network::Bitcoin).script_pubkey() == spk
                }
                Some(AddressType::P2wpkh) => {
                    compressed
                        && ((31..=34).contains(&header) || (39..=42).contains(&header))
                        && Address::p2wpkh(&comp, Network::Bitcoin).script_pubkey() == spk
                }
                Some(AddressType::P2sh) => {
                    compressed
                        && (31..=38).contains(&header)
                        && Address::p2shwpkh(&comp, Network::Bitcoin).script_pubkey() == spk
                }
                _ => false,
            }
        }
    }
}

fn btc_text_digest_ok(text: &str, expected_digest: &[u8; 32]) -> bool {
    if text.is_empty() || text.len() > 256 {
        return false;
    }
    if !text.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
        return false;
    }
    let full = hex::encode(expected_digest);
    text.ends_with(&format!(" d:{}", &full[..16]))
        || text.ends_with(&format!(" d:{}", &full[..32]))
        || text.ends_with(&format!(" d:{full}"))
}

fn verify_btc_action_payload(
    target: &BtcMessageTarget,
    msg: &Msg,
    expected_digest: &[u8; 32],
    sig_str: &str,
) -> bool {
    let trimmed = sig_str.trim();
    match msg {
        Msg::Accept { case_id, .. } => {
            let Ok(p) = serde_json::from_str::<BtcMessagePayload>(trimmed) else {
                return false;
            };
            let prefix = format!("BITAID ACCEPT case:{} ", crate::pre(case_id, 8));
            p.text.starts_with(&prefix)
                && btc_text_digest_ok(&p.text, expected_digest)
                && verify_btc_message_sig(target, &p.text, &p.sig)
        }
        Msg::SeatOffer {
            case_id,
            tier,
            bond_value,
            ..
        } => {
            if let Ok(p) = serde_json::from_str::<BtcMessagePayload>(trimmed) {
                let prefix = format!("BITAID SEAT case:{} tier:{tier} ", crate::pre(case_id, 8));
                return p.text.starts_with(&prefix)
                    && btc_text_digest_ok(&p.text, expected_digest)
                    && verify_btc_message_sig(target, &p.text, &p.sig);
            }
            let text = btc_seat_text(case_id, *tier, *bond_value, expected_digest);
            verify_btc_message_sig(target, &text, trimmed)
        }
        Msg::VerdictCommit { .. } => {
            // VerdictCommit stays BLIND on the wire (§10.4): `twofa_sig` is ONLY the 65-byte
            // recoverable BIP-137 signature here; full text verification happens at `VerdictReveal`.
            parse_btc_compact_sig(trimmed).is_some()
        }
        _ => false,
    }
}

// ---------------------------------------------------------------------------
// Core enrolment, removal, action digest & multi-scheme verification
// ---------------------------------------------------------------------------

/// Tagged BIP-340 digest signed by a `bip340` 2FA key to prove possession & bind identity (+ cold key).
pub fn enrol_digest(
    identity: &XOnlyPublicKey,
    twofa_pubkey: &XOnlyPublicKey,
    cold_key: Option<&XOnlyPublicKey>,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(if cold_key.is_some() { 96 } else { 64 });
    buf.extend_from_slice(&identity.serialize());
    buf.extend_from_slice(&twofa_pubkey.serialize());
    if let Some(ck) = cold_key {
        buf.extend_from_slice(&ck.serialize());
    }
    tagged("Bitaid/2fa-enrol", &buf)
}

/// Scheme-aware enrolment challenge over `tagged("Bitaid/2fa-enrol", ...)`.
/// For `TwoFaKey::Bip340`, returns the exact bytes of `enrol_digest`.
pub fn enrol_digest_key(
    identity: &XOnlyPublicKey,
    key: &TwoFaKey,
    cold_key: Option<&XOnlyPublicKey>,
) -> [u8; 32] {
    if let TwoFaKey::Bip340(pk) = key {
        return enrol_digest(identity, pk, cold_key);
    }
    let key_bytes = key.canonical_bytes();
    let s = key.scheme().as_str().as_bytes();
    let mut buf = Vec::with_capacity(32 + s.len() + key_bytes.len() + 34);
    buf.extend_from_slice(&identity.serialize());
    buf.extend_from_slice(s);
    buf.push(0);
    buf.extend_from_slice(&key_bytes);
    if let Some(ck) = cold_key {
        buf.extend_from_slice(&ck.serialize());
    }
    tagged("Bitaid/2fa-enrol", &buf)
}

/// Tagged BIP-340 digest for removing/replacing a `bip340` 2FA key.
pub fn remove_digest(
    identity: &XOnlyPublicKey,
    current_twofa: &XOnlyPublicKey,
    new_twofa: Option<&XOnlyPublicKey>,
    enrol_height: u32,
) -> [u8; 32] {
    let mut buf = Vec::with_capacity(if new_twofa.is_some() { 100 } else { 68 });
    buf.extend_from_slice(&identity.serialize());
    buf.extend_from_slice(&current_twofa.serialize());
    if let Some(nk) = new_twofa {
        buf.extend_from_slice(&nk.serialize());
    }
    buf.extend_from_slice(&enrol_height.to_le_bytes());
    tagged("Bitaid/2fa-remove", &buf)
}

/// Scheme-aware removal/replacement digest for any enrolled 2FA key or recovery `W_op`.
pub fn remove_digest_key(
    identity: &XOnlyPublicKey,
    cur: &TwoFaKey,
    new_key: Option<&TwoFaKey>,
    enrol_height: u32,
) -> [u8; 32] {
    if let TwoFaKey::Bip340(cur_pk) = cur {
        match new_key {
            None => return remove_digest(identity, cur_pk, None, enrol_height),
            Some(TwoFaKey::Bip340(new_pk)) => {
                return remove_digest(identity, cur_pk, Some(new_pk), enrol_height)
            }
            Some(_) => {}
        }
    }
    let cur_s = cur.scheme().as_str().as_bytes();
    let cur_b = cur.canonical_bytes();
    let mut buf = Vec::with_capacity(64 + cur_s.len() + cur_b.len());
    buf.extend_from_slice(&identity.serialize());
    buf.extend_from_slice(cur_s);
    buf.push(0);
    buf.extend_from_slice(&cur_b);
    if let Some(nk) = new_key {
        buf.push(1);
        buf.extend_from_slice(nk.scheme().as_str().as_bytes());
        buf.push(0);
        buf.extend_from_slice(&nk.canonical_bytes());
    } else {
        buf.push(0);
    }
    buf.extend_from_slice(&enrol_height.to_le_bytes());
    tagged("Bitaid/2fa-remove", &buf)
}

/// Strips `twofa_sig` from `Accept`, `SeatOffer`, or `VerdictCommit` and computes
/// `tagged("Bitaid/2fa", case_id || kind || sha256(cbor(msg_without_twofa_sig)))`.
pub fn action_digest(msg: &Msg) -> Option<[u8; 32]> {
    let (case_id_hex, action, stripped) = match msg {
        Msg::Accept {
            case_id,
            musig_key,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            mode,
            claimed_eta_secs,
            lat,
            lon,
            accuracy_m,
            offered_packages,
            ..
        } => (
            case_id,
            TwoFaAction::Accept,
            Msg::Accept {
                case_id: case_id.clone(),
                musig_key: musig_key.clone(),
                bond: bond.clone(),
                bond_scoped: bond_scoped.clone(),
                bond_cold: bond_cold.clone(),
                bond_fallback: *bond_fallback,
                bond_scoped_keys: bond_scoped_keys.clone(),
                bond_scoped_threshold: *bond_scoped_threshold,
                payout_spk: payout_spk.clone(),
                mode: mode.clone(),
                claimed_eta_secs: *claimed_eta_secs,
                lat: *lat,
                lon: *lon,
                accuracy_m: *accuracy_m,
                offered_packages: offered_packages.clone(),
                twofa_sig: None,
            },
        ),
        Msg::SeatOffer {
            case_id,
            tier,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            bond_value,
            payout_spk,
            ..
        } => (
            case_id,
            TwoFaAction::SeatOffer,
            Msg::SeatOffer {
                case_id: case_id.clone(),
                tier: *tier,
                bond: bond.clone(),
                bond_scoped: bond_scoped.clone(),
                bond_cold: bond_cold.clone(),
                bond_fallback: *bond_fallback,
                bond_scoped_keys: bond_scoped_keys.clone(),
                bond_scoped_threshold: *bond_scoped_threshold,
                bond_value: *bond_value,
                payout_spk: payout_spk.clone(),
                twofa_sig: None,
            },
        ),
        Msg::VerdictCommit {
            case_id,
            tier,
            commitment,
            ..
        } => (
            case_id,
            TwoFaAction::VerdictCommit,
            Msg::VerdictCommit {
                case_id: case_id.clone(),
                tier: *tier,
                commitment: commitment.clone(),
                twofa_sig: None,
            },
        ),
        _ => return None,
    };
    let cid = wire::h32(case_id_hex)?;
    let mut encoded = Vec::new();
    ciborium::into_writer(&stripped, &mut encoded).ok()?;
    let msg_hash: [u8; 32] = Sha256::digest(&encoded).into();
    let kind = action.kind_bytes();
    let mut buf = Vec::with_capacity(32 + kind.len() + 32);
    buf.extend_from_slice(&cid);
    buf.extend_from_slice(kind);
    buf.extend_from_slice(&msg_hash);
    Some(tagged("Bitaid/2fa", &buf))
}

pub fn sign_digest_hex(kp: &Keypair, digest: &[u8; 32]) -> String {
    let secp = Secp256k1::new();
    let sig = secp.sign_schnorr(&Message::from_digest(*digest), kp);
    hex::encode(sig.as_ref())
}

pub fn sign_enrol(
    twofa_kp: &Keypair,
    identity: &XOnlyPublicKey,
    cold_key: Option<&XOnlyPublicKey>,
) -> String {
    let twofa_xo = twofa_kp.x_only_public_key().0;
    let d = enrol_digest(identity, &twofa_xo, cold_key);
    sign_digest_hex(twofa_kp, &d)
}

pub fn sign_remove(
    auth_kp: &Keypair,
    identity: &XOnlyPublicKey,
    current_twofa: &XOnlyPublicKey,
    new_twofa: Option<&XOnlyPublicKey>,
    enrol_height: u32,
) -> String {
    let d = remove_digest(identity, current_twofa, new_twofa, enrol_height);
    sign_digest_hex(auth_kp, &d)
}

pub fn sign_msg(twofa_kp: &Keypair, msg: &Msg) -> Option<String> {
    let d = action_digest(msg)?;
    Some(sign_digest_hex(twofa_kp, &d))
}

pub fn verify_sig_with_pubkey(pk: &XOnlyPublicKey, digest: &[u8; 32], sig_hex: &str) -> bool {
    let Ok(bytes) = hex::decode(sig_hex.trim()) else {
        return false;
    };
    let Ok(sig) = schnorr::Signature::from_slice(&bytes) else {
        return false;
    };
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(*digest), pk)
        .is_ok()
}

pub fn verify_enrol_proof(
    identity: &XOnlyPublicKey,
    key: &TwoFaKey,
    cold_key: Option<&XOnlyPublicKey>,
    proof: &str,
) -> bool {
    let d = enrol_digest_key(identity, key, cold_key);
    match key {
        TwoFaKey::Bip340(pk) => verify_sig_with_pubkey(pk, &d, proof),
        TwoFaKey::Fido2Es256 { .. } | TwoFaKey::Fido2Eddsa { .. } => {
            verify_fido2_assertion(key, &d, proof)
        }
        TwoFaKey::BtcMessage { target, .. } => {
            let t = proof.trim();
            if let Ok(p) = serde_json::from_str::<BtcMessagePayload>(t) {
                let prefix = format!(
                    "BITAID 2FA ENROL id:{} ",
                    crate::pre(&hex::encode(identity.serialize()), 8)
                );
                return p.text.starts_with(&prefix)
                    && btc_text_digest_ok(&p.text, &d)
                    && verify_btc_message_sig(target, &p.text, &p.sig);
            }
            let text = btc_enrol_text(identity, cold_key, &d);
            verify_btc_message_sig(target, &text, t)
        }
    }
}

pub fn verify_remove_auth(
    identity: &XOnlyPublicKey,
    cur: &TwoFaKey,
    new_key: Option<&TwoFaKey>,
    enrol_height: u32,
    cold_key: Option<&XOnlyPublicKey>,
    auth: &str,
) -> bool {
    let d = remove_digest_key(identity, cur, new_key, enrol_height);
    if cold_key.is_some_and(|ck| verify_sig_with_pubkey(ck, &d, auth)) {
        return true;
    }
    match cur {
        TwoFaKey::Bip340(pk) => verify_sig_with_pubkey(pk, &d, auth),
        TwoFaKey::Fido2Es256 { .. } | TwoFaKey::Fido2Eddsa { .. } => {
            verify_fido2_assertion(cur, &d, auth)
        }
        TwoFaKey::BtcMessage { target, .. } => {
            let t = auth.trim();
            if let Ok(p) = serde_json::from_str::<BtcMessagePayload>(t) {
                let id_hex = hex::encode(identity.serialize());
                let id8 = crate::pre(&id_hex, 8);
                let ok_prefix = p.text.starts_with(&format!("BITAID 2FA REMOVE id:{id8} "))
                    || p.text.starts_with(&format!("BITAID 2FA REPLACE id:{id8} "));
                return ok_prefix
                    && btc_text_digest_ok(&p.text, &d)
                    && verify_btc_message_sig(target, &p.text, &p.sig);
            }
            let new_hint = new_key.map(|nk| hex::encode(nk.canonical_bytes()));
            let text = btc_remove_text(identity, enrol_height, new_hint.as_deref(), &d);
            verify_btc_message_sig(target, &text, t)
        }
    }
}

pub fn verify_key_digest_for_msg(
    key: &TwoFaKey,
    msg: &Msg,
    digest: &[u8; 32],
    sig_str: &str,
) -> bool {
    match key {
        TwoFaKey::Bip340(pk) => verify_sig_with_pubkey(pk, digest, sig_str),
        TwoFaKey::Fido2Es256 { .. } | TwoFaKey::Fido2Eddsa { .. } => {
            verify_fido2_assertion(key, digest, sig_str)
        }
        TwoFaKey::BtcMessage { target, .. } => {
            verify_btc_action_payload(target, msg, digest, sig_str)
        }
    }
}

/// Verifies `Accept` 2FA signature in `case::check_roster` across all enrolled schemes.
pub fn verify_accept_sig(key: &TwoFaKey, case_id: &str, digest: &[u8; 32], sig_str: &str) -> bool {
    match key {
        TwoFaKey::Bip340(pk) => verify_sig_with_pubkey(pk, digest, sig_str),
        TwoFaKey::Fido2Es256 { .. } | TwoFaKey::Fido2Eddsa { .. } => {
            verify_fido2_assertion(key, digest, sig_str)
        }
        TwoFaKey::BtcMessage { target, .. } => {
            let Ok(p) = serde_json::from_str::<BtcMessagePayload>(sig_str.trim()) else {
                return false;
            };
            let prefix = format!("BITAID ACCEPT case:{} ", crate::pre(case_id, 8));
            p.text.starts_with(&prefix)
                && btc_text_digest_ok(&p.text, digest)
                && verify_btc_message_sig(target, &p.text, &p.sig)
        }
    }
}

pub fn attach_sig(msg: Msg, sig_str: String) -> Msg {
    match msg {
        Msg::Accept {
            case_id,
            musig_key,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            mode,
            claimed_eta_secs,
            lat,
            lon,
            accuracy_m,
            offered_packages,
            ..
        } => Msg::Accept {
            case_id,
            musig_key,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            mode,
            claimed_eta_secs,
            lat,
            lon,
            accuracy_m,
            offered_packages,
            twofa_sig: Some(sig_str),
        },
        Msg::SeatOffer {
            case_id,
            tier,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            bond_value,
            payout_spk,
            ..
        } => Msg::SeatOffer {
            case_id,
            tier,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            bond_value,
            payout_spk,
            twofa_sig: Some(sig_str),
        },
        Msg::VerdictCommit {
            case_id,
            tier,
            commitment,
            ..
        } => Msg::VerdictCommit {
            case_id,
            tier,
            commitment,
            twofa_sig: Some(sig_str),
        },
        other => other,
    }
}

pub fn msg_sig(msg: &Msg) -> Option<&str> {
    match msg {
        Msg::Accept { twofa_sig, .. }
        | Msg::SeatOffer { twofa_sig, .. }
        | Msg::VerdictCommit { twofa_sig, .. } => twofa_sig.as_deref(),
        _ => None,
    }
}

/// Human-readable 2FA prompt for `Msg::Accept` (§B.4, PR #62).
pub fn display_prompt_for_accept(
    scheme: Option<TwoFaScheme>,
    case_id: &str,
    dist_m: Option<u32>,
    reward_sats: u64,
    bond_sats: u64,
    digest: &[u8; 32],
) -> String {
    let cid = crate::pre(case_id, 8);
    if matches!(scheme, Some(s) if s.is_fido2()) {
        return format!(
            "Tap your security key to accept case:{cid} ({}, bond:{bond_sats}sat). Note: FIDO2 tap has no screen and does not display case details.",
            fmt_dist_short(dist_m)
        );
    }
    btc_accept_text(case_id, dist_m, reward_sats, bond_sats, digest)
}

pub fn display_prompt_for_seat(
    scheme: Option<TwoFaScheme>,
    case_id: &str,
    tier: u32,
    stake_sats: u64,
    digest: &[u8; 32],
) -> String {
    let cid = crate::pre(case_id, 8);
    if matches!(scheme, Some(s) if s.is_fido2()) {
        return format!(
            "Tap your security key to offer arbitrator seat case:{cid} tier:{tier} stake:{stake_sats}."
        );
    }
    btc_seat_text(case_id, tier, stake_sats, digest)
}

pub fn display_prompt_for_verdict(
    scheme: Option<TwoFaScheme>,
    case_id: &str,
    tier: u32,
    ballot: &Ballot,
    digest: &[u8; 32],
) -> String {
    let cid = crate::pre(case_id, 8);
    if matches!(scheme, Some(s) if s.is_fido2()) {
        return format!("Tap your security key to commit verdict case:{cid} tier:{tier}.");
    }
    btc_verdict_text(case_id, tier, ballot, digest)
}

/// Finds a registered cold key (`W_op`) from anchored (timed) messages at or before `enrol_height`
/// so a lost 2FA device can be recovered by `W_op`, while blocking post-enrolment `bond_cold` injection.
fn pre_enrol_cold_key(
    hist: &[Envelope],
    identity: &str,
    enrol_height: u32,
) -> Option<XOnlyPublicKey> {
    let reg = crate::arb::registry_case();
    let mut best: Option<(u32, XOnlyPublicKey)> = None;
    for e in hist {
        if e.sender != identity || e.height > enrol_height {
            continue;
        }
        let cold_hex = match &e.msg {
            Msg::SeatOffer {
                case_id, bond_cold, ..
            } if *case_id == reg => Some(bond_cold.as_str()),
            Msg::RelockRequest {
                case_id, new_desc, ..
            } if *case_id == reg => Some(new_desc.cold_key.as_str()),
            _ => None,
        };
        if let Some(ch) = cold_hex {
            if let Some(ck) = wire::xonly(ch) {
                if best.is_none_or(|(bh, _)| e.height >= bh) {
                    best = Some((e.height, ck));
                }
            }
        }
    }
    best.map(|x| x.1)
}

/// Replays all anchored `TwoFaEnrol` / `TwoFaRemove` events for `identity` up to `at_height`.
pub fn active_key_at(hist: &[Envelope], identity: &str, at_height: u32) -> Option<TwoFaEnrollment> {
    let id_pk = wire::xonly(identity)?;
    let reg = crate::arb::registry_case();
    let mut events: Vec<(u32, u8, Vec<u8>, &Envelope)> = Vec::new();
    for e in hist {
        if e.sender != identity || e.height > at_height {
            continue;
        }
        let rank = match &e.msg {
            Msg::TwoFaEnrol { case_id, .. } if *case_id == reg => 0u8,
            Msg::TwoFaRemove { case_id, .. } if *case_id == reg => 1u8,
            _ => continue,
        };
        let mut raw = Vec::new();
        let _ = ciborium::into_writer(&e.msg, &mut raw);
        events.push((e.height, rank, raw, e));
    }
    events.sort_by(|a, b| (a.0, a.1, &a.2).cmp(&(b.0, b.1, &b.2)));

    let mut active: Option<TwoFaEnrollment> = None;
    for (h, _, _, e) in events {
        match &e.msg {
            Msg::TwoFaEnrol {
                scheme,
                twofa_pubkey,
                credential_id,
                rp_id,
                derivation_path,
                proof,
                cold_key,
                ..
            } => {
                // Security invariant 1: bare TwoFaEnrol NEVER overwrites an already-enrolled key.
                if active.is_some() {
                    continue;
                }
                let Some(key) = TwoFaKey::from_wire(
                    scheme,
                    twofa_pubkey,
                    credential_id.as_deref(),
                    rp_id.as_deref(),
                    derivation_path.as_deref(),
                ) else {
                    continue;
                };
                if matches!(key, TwoFaKey::Bip340(pk) if pk == id_pk)
                    || matches!(
                        key,
                        TwoFaKey::BtcMessage {
                            target: BtcMessageTarget::CompressedPubkey(pk),
                            ..
                        } if pk.x_only_public_key().0 == id_pk
                    )
                {
                    continue;
                }
                let cold_pk = match cold_key {
                    Some(ck_hex) => {
                        let Some(ck) = wire::xonly(ck_hex) else {
                            continue;
                        };
                        if ck == id_pk {
                            continue;
                        }
                        Some(ck)
                    }
                    None => None,
                };
                if !verify_enrol_proof(&id_pk, &key, cold_pk.as_ref(), proof) {
                    continue;
                }
                let resolved_cold = cold_pk.or_else(|| pre_enrol_cold_key(hist, identity, h));
                let parsed_scheme = key.scheme();
                active = Some(TwoFaEnrollment {
                    key,
                    scheme: parsed_scheme,
                    pubkey_raw: twofa_pubkey.trim().to_string(),
                    enrol_height: h,
                    cold_key: resolved_cold,
                });
            }
            Msg::TwoFaRemove {
                new_scheme,
                new_twofa_pubkey,
                new_credential_id,
                new_rp_id,
                new_derivation_path,
                enrol_height,
                auth,
                new_proof,
                ..
            } => {
                let Some(cur) = active.clone() else {
                    continue;
                };
                // Security invariant 2: bind to the current enrolment height to defeat replay.
                if *enrol_height != cur.enrol_height {
                    continue;
                }
                let new_key_opt = match new_twofa_pubkey
                    .as_deref()
                    .map(str::trim)
                    .filter(|s| !s.is_empty())
                {
                    Some(nk_raw) => {
                        let sc_str = new_scheme.as_deref().unwrap_or(cur.scheme.as_str());
                        let Some(nk) = TwoFaKey::from_wire(
                            sc_str,
                            nk_raw,
                            new_credential_id.as_deref(),
                            new_rp_id.as_deref(),
                            new_derivation_path.as_deref(),
                        ) else {
                            continue;
                        };
                        if matches!(nk, TwoFaKey::Bip340(pk) if pk == id_pk)
                            || matches!(
                                nk,
                                TwoFaKey::BtcMessage {
                                    target: BtcMessageTarget::CompressedPubkey(pk),
                                    ..
                                } if pk.x_only_public_key().0 == id_pk
                            )
                        {
                            continue;
                        }
                        Some((nk_raw.to_string(), nk))
                    }
                    None => None,
                };
                if !verify_remove_auth(
                    &id_pk,
                    &cur.key,
                    new_key_opt.as_ref().map(|x| &x.1),
                    *enrol_height,
                    cur.cold_key.as_ref(),
                    auth,
                ) {
                    continue;
                }
                if let Some((new_raw, new_key)) = new_key_opt {
                    let Some(np) = new_proof.as_deref() else {
                        continue;
                    };
                    if !verify_enrol_proof(&id_pk, &new_key, cur.cold_key.as_ref(), np) {
                        continue;
                    }
                    let new_sc = new_key.scheme();
                    active = Some(TwoFaEnrollment {
                        key: new_key,
                        scheme: new_sc,
                        pubkey_raw: new_raw,
                        enrol_height: h,
                        cold_key: cur.cold_key,
                    });
                } else {
                    active = None;
                }
            }
            _ => {}
        }
    }
    active
}

/// Computes all identities that currently have an active 2FA key as of `at_height`.
pub fn active_keys_at(hist: &[Envelope], at_height: u32) -> HashMap<String, TwoFaKey> {
    let reg = crate::arb::registry_case();
    let mut ids: Vec<String> = hist
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::TwoFaEnrol { case_id, .. } | Msg::TwoFaRemove { case_id, .. }
                if *case_id == reg && e.height <= at_height =>
            {
                Some(e.sender.clone())
            }
            _ => None,
        })
        .collect();
    ids.sort();
    ids.dedup();
    let mut out = HashMap::new();
    for id in ids {
        if let Some(en) = active_key_at(hist, &id, at_height) {
            out.insert(id, en.key);
        }
    }
    out
}

/// Checks whether `env` requires an opt-in 2FA signature as of `check_height`, and if so verifies it.
/// Skips `registry_case()` bond-registration `SeatOffer`s; enforces real-case `Accept`, `SeatOffer`,
/// and `VerdictCommit` (`btc-message` `VerdictCommit` does structural check here and full ballot-text
/// verification at `VerdictReveal` via [`verify_verdict_reveal_twofa`] to preserve §10.4 blinding).
pub fn verify_envelope(hist: &[Envelope], env: &Envelope, check_height: u32) -> Result<(), String> {
    match &env.msg {
        Msg::SeatOffer { case_id, .. } if *case_id == crate::arb::registry_case() => return Ok(()),
        Msg::Accept { .. } | Msg::SeatOffer { .. } | Msg::VerdictCommit { .. } => {}
        _ => return Ok(()),
    }
    let Some(en) = active_key_at(hist, &env.sender, check_height) else {
        return Ok(());
    };
    let Some(sig_str) = msg_sig(&env.msg).map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "missing required 2FA signature for {}",
            crate::pre(&env.sender, 8)
        ));
    };
    let Some(digest) = action_digest(&env.msg) else {
        return Err("cannot compute 2FA action digest".into());
    };
    if !verify_key_digest_for_msg(&en.key, &env.msg, &digest, sig_str) {
        return Err(format!(
            "invalid {} 2FA signature for {}",
            en.scheme.as_str(),
            crate::pre(&env.sender, 8)
        ));
    }
    Ok(())
}

/// Full reveal-time check for `btc-message` verdict commitments (§10.4 + PR #62 Addendum 1).
/// Rebuilds `BITAID VERDICT case:<id8> tier:<t> <ballot_words> d:<digest16>` from `reveal_env`'s
/// revealed `Ballot` and verifies `commit_env`'s recoverable BIP-137 signature against the key
/// enrolled at `commit_env.height`.
pub fn verify_verdict_reveal_twofa(
    hist: &[Envelope],
    commit_env: &Envelope,
    reveal_env: &Envelope,
) -> Result<(), String> {
    if commit_env.sender != reveal_env.sender {
        return Err("commit and reveal senders differ".into());
    }
    let (
        Msg::VerdictCommit {
            case_id: ccid,
            tier: ct,
            twofa_sig,
            ..
        },
        Msg::VerdictReveal {
            case_id: rcid,
            tier: rt,
            verdict,
            ..
        },
    ) = (&commit_env.msg, &reveal_env.msg)
    else {
        return Err("expected VerdictCommit and VerdictReveal".into());
    };
    if ccid != rcid || ct != rt {
        return Err("commit/reveal case or tier mismatch".into());
    }
    let Some(en) = active_key_at(hist, &commit_env.sender, commit_env.height) else {
        return Ok(());
    };
    let TwoFaKey::BtcMessage { ref target, .. } = en.key else {
        return Ok(());
    };
    let Some(sig_str) = twofa_sig
        .as_deref()
        .map(str::trim)
        .filter(|s| !s.is_empty())
    else {
        return Err("missing btc-message 2FA signature on VerdictCommit".into());
    };
    let Some(digest) = action_digest(&commit_env.msg) else {
        return Err("cannot compute verdict 2FA digest".into());
    };
    let text = btc_verdict_text(ccid, *ct, verdict, &digest);
    if !verify_btc_message_sig(target, &text, sig_str) {
        return Err(format!(
            "invalid btc-message verdict 2FA signature for {}",
            crate::pre(&commit_env.sender, 8)
        ));
    }
    Ok(())
}

/// Wire/JNI helper computing the hex 2FA enrolment digest across any scheme.
pub fn enrol_digest_hex_wire(
    scheme: &str,
    identity_hex: &str,
    twofa_pubkey: &str,
    credential_id: &str,
    rp_id: &str,
    derivation_path: &str,
    cold_key_hex: &str,
) -> String {
    let Some(id_pk) = wire::xonly(identity_hex.trim()) else {
        return String::new();
    };
    let cid = Some(credential_id.trim()).filter(|s| !s.is_empty());
    let rp = Some(rp_id.trim()).filter(|s| !s.is_empty());
    let dp = Some(derivation_path.trim()).filter(|s| !s.is_empty());
    let Some(key) = TwoFaKey::from_wire(scheme, twofa_pubkey, cid, rp, dp) else {
        return String::new();
    };
    let ck_opt = if cold_key_hex.trim().is_empty() {
        None
    } else {
        let Some(ck) = wire::xonly(cold_key_hex.trim()) else {
            return String::new();
        };
        Some(ck)
    };
    hex::encode(enrol_digest_key(&id_pk, &key, ck_opt.as_ref()))
}

/// Wire/JNI helper computing the hex 2FA removal/replacement digest across any scheme.
#[allow(clippy::too_many_arguments)]
pub fn remove_digest_hex_wire(
    identity_hex: &str,
    cur_scheme: &str,
    cur_pubkey: &str,
    cur_credential_id: &str,
    cur_rp_id: &str,
    cur_derivation_path: &str,
    new_scheme: &str,
    new_pubkey: &str,
    new_credential_id: &str,
    new_rp_id: &str,
    new_derivation_path: &str,
    enrol_height: u32,
) -> String {
    let Some(id_pk) = wire::xonly(identity_hex.trim()) else {
        return String::new();
    };
    let Some(cur_key) = TwoFaKey::from_wire(
        cur_scheme,
        cur_pubkey,
        Some(cur_credential_id.trim()).filter(|s| !s.is_empty()),
        Some(cur_rp_id.trim()).filter(|s| !s.is_empty()),
        Some(cur_derivation_path.trim()).filter(|s| !s.is_empty()),
    ) else {
        return String::new();
    };
    let new_opt = if new_pubkey.trim().is_empty() {
        None
    } else {
        let sc = if new_scheme.trim().is_empty() {
            cur_key.scheme().as_str()
        } else {
            new_scheme.trim()
        };
        let Some(nk) = TwoFaKey::from_wire(
            sc,
            new_pubkey,
            Some(new_credential_id.trim()).filter(|s| !s.is_empty()),
            Some(new_rp_id.trim()).filter(|s| !s.is_empty()),
            Some(new_derivation_path.trim()).filter(|s| !s.is_empty()),
        ) else {
            return String::new();
        };
        Some(nk)
    };
    hex::encode(remove_digest_key(
        &id_pk,
        &cur_key,
        new_opt.as_ref(),
        enrol_height,
    ))
}

pub fn btc_enrol_text_wire(
    identity_hex: &str,
    twofa_pubkey: &str,
    derivation_path: &str,
    cold_key_hex: &str,
) -> String {
    let Some(id_pk) = wire::xonly(identity_hex.trim()) else {
        return String::new();
    };
    let dp = Some(derivation_path.trim()).filter(|s| !s.is_empty());
    let Some(key) = TwoFaKey::from_wire("btc-message", twofa_pubkey, None, None, dp) else {
        return String::new();
    };
    let ck_opt = if cold_key_hex.trim().is_empty() {
        None
    } else {
        wire::xonly(cold_key_hex.trim())
    };
    let d = enrol_digest_key(&id_pk, &key, ck_opt.as_ref());
    btc_enrol_text(&id_pk, ck_opt.as_ref(), &d)
}

pub fn btc_remove_text_wire(
    identity_hex: &str,
    cur_pubkey: &str,
    cur_derivation_path: &str,
    new_scheme: &str,
    new_pubkey: &str,
    enrol_height: u32,
) -> String {
    let Some(id_pk) = wire::xonly(identity_hex.trim()) else {
        return String::new();
    };
    let dp = Some(cur_derivation_path.trim()).filter(|s| !s.is_empty());
    let Some(cur_key) = TwoFaKey::from_wire("btc-message", cur_pubkey, None, None, dp) else {
        return String::new();
    };
    let new_key_opt = if new_pubkey.trim().is_empty() {
        None
    } else {
        let sc = if new_scheme.trim().is_empty() {
            "btc-message"
        } else {
            new_scheme.trim()
        };
        TwoFaKey::from_wire(sc, new_pubkey, None, None, None)
    };
    let d = remove_digest_key(&id_pk, &cur_key, new_key_opt.as_ref(), enrol_height);
    let hint = Some(new_pubkey.trim()).filter(|s| !s.is_empty());
    btc_remove_text(&id_pk, enrol_height, hint, &d)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn kp(seed: u8) -> Keypair {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn hex_pk(k: &Keypair) -> String {
        hex::encode(k.x_only_public_key().0.serialize())
    }

    fn sign_env(k: &Keypair, h: u32, msg: Msg) -> Envelope {
        wire::verify(&wire::sign(k, h, msg)).unwrap()
    }

    #[test]
    fn enrol_malware_protection_remove_replace_and_replay_protection() {
        let id = kp(1);
        let twofa1 = kp(2);
        let twofa2 = kp(3);
        let attacker = kp(4);
        let cold = kp(5);
        let reg = crate::arb::registry_case();
        let id_xo = id.x_only_public_key().0;
        let cold_xo = cold.x_only_public_key().0;

        let self_enrol = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&id),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&id, &id_xo, None),
                cold_key: None,
            },
        );
        assert!(active_key_at(&[self_enrol], &hex_pk(&id), 20).is_none());

        let enrol1 = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&twofa1),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&twofa1, &id_xo, Some(&cold_xo)),
                cold_key: Some(hex_pk(&cold)),
            },
        );
        let mut hist = vec![enrol1];
        assert!(active_key_at(&hist, &hex_pk(&id), 9).is_none());
        let act = active_key_at(&hist, &hex_pk(&id), 10).unwrap();
        assert_eq!(act.pubkey_raw, hex_pk(&twofa1));
        assert_eq!(act.enrol_height, 10);

        let bare_overwrite = sign_env(
            &id,
            12,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&attacker),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&attacker, &id_xo, None),
                cold_key: None,
            },
        );
        hist.push(bare_overwrite);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 15).unwrap().pubkey_raw,
            hex_pk(&twofa1)
        );

        let malware_rm = sign_env(
            &id,
            13,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_scheme: None,
                new_twofa_pubkey: None,
                new_credential_id: None,
                new_rp_id: None,
                new_derivation_path: None,
                enrol_height: 10,
                auth: sign_remove(&id, &id_xo, &twofa1.x_only_public_key().0, None, 10),
                new_proof: None,
            },
        );
        hist.push(malware_rm);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 15).unwrap().pubkey_raw,
            hex_pk(&twofa1)
        );

        let rm_by_twofa = sign_env(
            &id,
            16,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_scheme: None,
                new_twofa_pubkey: None,
                new_credential_id: None,
                new_rp_id: None,
                new_derivation_path: None,
                enrol_height: 10,
                auth: sign_remove(&twofa1, &id_xo, &twofa1.x_only_public_key().0, None, 10),
                new_proof: None,
            },
        );
        hist.push(rm_by_twofa.clone());
        assert!(active_key_at(&hist, &hex_pk(&id), 16).is_none());

        let re_enrol = sign_env(
            &id,
            20,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&twofa1),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&twofa1, &id_xo, Some(&cold_xo)),
                cold_key: Some(hex_pk(&cold)),
            },
        );
        let replay_rm = sign_env(&id, 21, rm_by_twofa.msg.clone());
        hist.push(re_enrol);
        hist.push(replay_rm);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 21).unwrap().enrol_height,
            20
        );

        let replace_by_cold = sign_env(
            &id,
            25,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_scheme: Some("bip340".into()),
                new_twofa_pubkey: Some(hex_pk(&twofa2)),
                new_credential_id: None,
                new_rp_id: None,
                new_derivation_path: None,
                enrol_height: 20,
                auth: sign_remove(
                    &cold,
                    &id_xo,
                    &twofa1.x_only_public_key().0,
                    Some(&twofa2.x_only_public_key().0),
                    20,
                ),
                new_proof: Some(sign_enrol(&twofa2, &id_xo, Some(&cold_xo))),
            },
        );
        hist.push(replace_by_cold);
        let act2 = active_key_at(&hist, &hex_pk(&id), 25).unwrap();
        assert_eq!(act2.pubkey_raw, hex_pk(&twofa2));
        assert_eq!(act2.enrol_height, 25);

        let rm_by_cold = sign_env(
            &id,
            30,
            Msg::TwoFaRemove {
                case_id: reg,
                new_scheme: None,
                new_twofa_pubkey: None,
                new_credential_id: None,
                new_rp_id: None,
                new_derivation_path: None,
                enrol_height: 25,
                auth: sign_remove(&cold, &id_xo, &twofa2.x_only_public_key().0, None, 25),
                new_proof: None,
            },
        );
        hist.push(rm_by_cold);
        assert!(active_key_at(&hist, &hex_pk(&id), 30).is_none());
    }

    #[test]
    fn post_enrolment_cold_key_on_seat_offer_cannot_authorize_removal() {
        let id = kp(11);
        let twofa1 = kp(12);
        let fake_cold = kp(13);
        let reg = crate::arb::registry_case();
        let id_xo = id.x_only_public_key().0;

        let enrol = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&twofa1),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&twofa1, &id_xo, None),
                cold_key: None,
            },
        );
        let post_offer = sign_env(
            &id,
            12,
            Msg::SeatOffer {
                case_id: reg.clone(),
                tier: 0,
                bond: format!("{}:0", "aa".repeat(32)),
                bond_scoped: hex_pk(&id),
                bond_cold: hex_pk(&fake_cold),
                bond_fallback: 1000,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: 10_000_000,
                payout_spk: "0014".to_string() + &"11".repeat(20),
                twofa_sig: None,
            },
        );
        let rm_with_fake = sign_env(
            &id,
            15,
            Msg::TwoFaRemove {
                case_id: reg,
                new_scheme: None,
                new_twofa_pubkey: None,
                new_credential_id: None,
                new_rp_id: None,
                new_derivation_path: None,
                enrol_height: 10,
                auth: sign_remove(&fake_cold, &id_xo, &twofa1.x_only_public_key().0, None, 10),
                new_proof: None,
            },
        );
        let hist = vec![enrol, post_offer, rm_with_fake];
        assert!(active_key_at(&hist, &hex_pk(&id), 20).is_some());
    }

    #[test]
    fn action_digest_and_verify_envelope_across_accept_seat_and_verdict() {
        let id = kp(21);
        let twofa = kp(22);
        let other = kp(23);
        let reg = crate::arb::registry_case();
        let case_id = "cc".repeat(32);
        let enrol = sign_env(
            &id,
            5,
            Msg::TwoFaEnrol {
                case_id: reg,
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&twofa),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: sign_enrol(&twofa, &id.x_only_public_key().0, None),
                cold_key: None,
            },
        );
        let hist = vec![enrol];

        let acc_unsigned = Msg::Accept {
            case_id: case_id.clone(),
            musig_key: "02".to_string() + &"11".repeat(32),
            bond: format!("{}:0", "22".repeat(32)),
            bond_scoped: hex_pk(&id),
            bond_cold: hex_pk(&kp(24)),
            bond_fallback: 500,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            payout_spk: "0014".to_string() + &"33".repeat(20),
            mode: "walk".into(),
            claimed_eta_secs: 60,
            lat: Some(13.7),
            lon: Some(-89.2),
            accuracy_m: Some(10.0),
            offered_packages: vec![],
            twofa_sig: None,
        };
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_unsigned.clone()), 10).is_err());
        let bad_sig = sign_msg(&other, &acc_unsigned).unwrap();
        let acc_bad = attach_sig(acc_unsigned.clone(), bad_sig);
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_bad), 10).is_err());
        let good_sig = sign_msg(&twofa, &acc_unsigned).unwrap();
        let acc_good = attach_sig(acc_unsigned, good_sig);
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_good), 10).is_ok());

        let seat_unsigned = Msg::SeatOffer {
            case_id: case_id.clone(),
            tier: 1,
            bond: format!("{}:0", "44".repeat(32)),
            bond_scoped: hex_pk(&id),
            bond_cold: hex_pk(&kp(24)),
            bond_fallback: 500,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: 10_000_000,
            payout_spk: "0014".to_string() + &"33".repeat(20),
            twofa_sig: None,
        };
        assert!(verify_envelope(&hist, &sign_env(&id, 10, seat_unsigned.clone()), 10).is_err());
        let seat_good = attach_sig(
            seat_unsigned.clone(),
            sign_msg(&twofa, &seat_unsigned).unwrap(),
        );
        assert!(verify_envelope(&hist, &sign_env(&id, 10, seat_good), 10).is_ok());

        let vc_unsigned = Msg::VerdictCommit {
            case_id,
            tier: 1,
            commitment: "dd".repeat(32),
            twofa_sig: None,
        };
        assert!(verify_envelope(&hist, &sign_env(&id, 10, vc_unsigned.clone()), 10).is_err());
        let vc_good = attach_sig(vc_unsigned.clone(), sign_msg(&twofa, &vc_unsigned).unwrap());
        assert!(verify_envelope(&hist, &sign_env(&id, 10, vc_good), 10).is_ok());
        assert!(verify_envelope(&hist, &sign_env(&id, 4, vc_unsigned), 4).is_ok());
    }

    #[test]
    fn fido2_es256_and_eddsa_fixtures_and_missing_up_wrong_rp_refused() {
        let id = kp(31);
        let cold = kp(32);
        let id_xo = id.x_only_public_key().0;
        let cold_xo = cold.x_only_public_key().0;
        let reg = crate::arb::registry_case();
        let case_id = "ab".repeat(32);

        // --- Fixture A: fido2-es256 (P-256 COSE_Key) ---
        let p256_sk = P256SigningKey::from_slice(&[7u8; 32]).unwrap();
        let p256_pt = p256_sk.verifying_key().to_encoded_point(false);
        let sec1_65: [u8; 65] = p256_pt.as_bytes().try_into().unwrap();
        let cose_es256 = hex::encode(encode_cose_es256(&sec1_65));
        let key_es256 = TwoFaKey::from_wire(
            "fido2-es256",
            &cose_es256,
            Some("cred-es256"),
            Some("bitaid"),
            None,
        )
        .unwrap();
        let enrol_d_es = enrol_digest_key(&id_xo, &key_es256, Some(&cold_xo));
        let proof_es = sign_fido2_es256_webauthn(&p256_sk, "bitaid", &enrol_d_es, 0x01);
        let enrol_es = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "fido2-es256".into(),
                twofa_pubkey: cose_es256,
                credential_id: Some("cred-es256".into()),
                rp_id: Some("bitaid".into()),
                derivation_path: None,
                proof: proof_es,
                cold_key: Some(hex_pk(&cold)),
            },
        );
        let mut hist = vec![enrol_es];
        let acc = Msg::Accept {
            case_id: case_id.clone(),
            musig_key: "02".to_string() + &"11".repeat(32),
            bond: format!("{}:0", "22".repeat(32)),
            bond_scoped: hex_pk(&id),
            bond_cold: hex_pk(&cold),
            bond_fallback: 500,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            payout_spk: "0014".to_string() + &"33".repeat(20),
            mode: "walk".into(),
            claimed_eta_secs: 45,
            lat: Some(13.7),
            lon: Some(-89.2),
            accuracy_m: Some(5.0),
            offered_packages: vec![],
            twofa_sig: None,
        };
        let d_acc = action_digest(&acc).unwrap();

        // Missing UP flag (0x00) MUST fail.
        let no_up = sign_fido2_es256_ctap(&p256_sk, "bitaid", &d_acc, 0x00);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 12, attach_sig(acc.clone(), no_up)),
            12
        )
        .is_err());

        // Wrong RP ID MUST fail.
        let wrong_rp = sign_fido2_es256_webauthn(&p256_sk, "evil.example", &d_acc, 0x01);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 12, attach_sig(acc.clone(), wrong_rp)),
            12
        )
        .is_err());

        // Valid WebAuthn and direct CTAP2 assertions MUST pass.
        let ok_web = sign_fido2_es256_webauthn(&p256_sk, "bitaid", &d_acc, 0x05);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 12, attach_sig(acc.clone(), ok_web)),
            12
        )
        .is_ok());
        let ok_ctap = sign_fido2_es256_ctap(&p256_sk, "bitaid", &d_acc, 0x01);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 12, attach_sig(acc.clone(), ok_ctap)),
            12
        )
        .is_ok());

        // --- Fixture B: replace via cold key W_op into fido2-eddsa ---
        let ed_sk = EdSigningKey::from_bytes(&[9u8; 32]);
        let ed_pk = ed_sk.verifying_key().to_bytes();
        let cose_ed = hex::encode(encode_cose_eddsa(&ed_pk));
        let key_ed = TwoFaKey::from_wire(
            "fido2-eddsa",
            &cose_ed,
            Some("cred-ed"),
            Some("bitaid"),
            None,
        )
        .unwrap();
        let rm_d = remove_digest_key(&id_xo, &key_es256, Some(&key_ed), 10);
        let new_d = enrol_digest_key(&id_xo, &key_ed, Some(&cold_xo));
        let replace = sign_env(
            &id,
            20,
            Msg::TwoFaRemove {
                case_id: reg,
                new_scheme: Some("fido2-eddsa".into()),
                new_twofa_pubkey: Some(cose_ed),
                new_credential_id: Some("cred-ed".into()),
                new_rp_id: Some("bitaid".into()),
                new_derivation_path: None,
                enrol_height: 10,
                auth: sign_digest_hex(&cold, &rm_d),
                new_proof: Some(sign_fido2_eddsa_ctap(&ed_sk, "bitaid", &new_d, 0x01)),
            },
        );
        hist.push(replace);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 20).unwrap().scheme,
            TwoFaScheme::Fido2Eddsa
        );

        let ed_no_up = sign_fido2_eddsa_ctap(&ed_sk, "bitaid", &d_acc, 0x00);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 21, attach_sig(acc.clone(), ed_no_up)),
            21
        )
        .is_err());
        let ed_wrong_rp = sign_fido2_eddsa_webauthn(&ed_sk, "other", &d_acc, 0x01);
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 21, attach_sig(acc.clone(), ed_wrong_rp)),
            21
        )
        .is_err());
        let ed_ok = sign_fido2_eddsa_webauthn(&ed_sk, "bitaid", &d_acc, 0x01);
        assert!(verify_envelope(&hist, &sign_env(&id, 21, attach_sig(acc, ed_ok)), 21).is_ok());
    }

    #[test]
    fn btc_message_accept_seat_and_blind_verdict_reveal_verified() {
        let id = kp(41);
        let hww_sk = SecretKey::from_slice(&[42u8; 32]).unwrap();
        let secp = Secp256k1::new();
        let hww_pk = PublicKey::from_secret_key(&secp, &hww_sk);
        let comp = CompressedPublicKey(hww_pk);
        let addr_wpkh = Address::p2wpkh(&comp, Network::Signet).to_string();
        let reg = crate::arb::registry_case();
        let case_id = "de".repeat(32);
        let id_xo = id.x_only_public_key().0;

        let key_addr = TwoFaKey::from_wire(
            "btc-message",
            &addr_wpkh,
            None,
            None,
            Some("m/84'/1'/0'/0/0"),
        )
        .unwrap();
        let d_enrol = enrol_digest_key(&id_xo, &key_addr, None);
        let enrol_text = btc_enrol_text(&id_xo, None, &d_enrol);
        let enrol_sig = sign_btc_message(&hww_sk, &enrol_text, BtcMsgAddrKind::P2wpkh);
        let enrol = sign_env(
            &id,
            5,
            Msg::TwoFaEnrol {
                case_id: reg,
                scheme: "btc-message".into(),
                twofa_pubkey: addr_wpkh,
                credential_id: None,
                rp_id: None,
                derivation_path: Some("m/84'/1'/0'/0/0".into()),
                proof: enrol_sig,
                cold_key: None,
            },
        );
        let hist = vec![enrol];
        assert!(active_key_at(&hist, &hex_pk(&id), 5).is_some());

        // Accept with human text + digest
        let acc = Msg::Accept {
            case_id: case_id.clone(),
            musig_key: "02".to_string() + &"11".repeat(32),
            bond: format!("{}:0", "22".repeat(32)),
            bond_scoped: hex_pk(&id),
            bond_cold: hex_pk(&kp(43)),
            bond_fallback: 500,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            payout_spk: "0014".to_string() + &"33".repeat(20),
            mode: "walk".into(),
            claimed_eta_secs: 60,
            lat: Some(13.7),
            lon: Some(-89.2),
            accuracy_m: Some(8.0),
            offered_packages: vec![],
            twofa_sig: None,
        };
        let d_acc = action_digest(&acc).unwrap();
        let acc_text = btc_accept_text(&case_id, Some(420), 20_000, 2_000_000, &d_acc);
        let acc_sig = sign_btc_message(&hww_sk, &acc_text, BtcMsgAddrKind::P2wpkh);
        let ok_payload = serde_json::to_string(&BtcMessagePayload {
            text: acc_text.clone(),
            sig: acc_sig,
        })
        .unwrap();
        assert!(verify_envelope(
            &hist,
            &sign_env(&id, 10, attach_sig(acc.clone(), ok_payload)),
            10
        )
        .is_ok());

        // Tampered digest in signed text fails even with valid HWW signature over wrong text.
        let mut wrong_d = d_acc;
        wrong_d[0] ^= 0xff;
        let bad_text = btc_accept_text(&case_id, Some(420), 20_000, 2_000_000, &wrong_d);
        let bad_payload = serde_json::to_string(&BtcMessagePayload {
            text: bad_text,
            sig: sign_btc_message(&hww_sk, &acc_text, BtcMsgAddrKind::P2wpkh),
        })
        .unwrap();
        assert!(
            verify_envelope(&hist, &sign_env(&id, 10, attach_sig(acc, bad_payload)), 10).is_err()
        );

        // Blind VerdictCommit + reveal-time ballot-words verification.
        let ballot = Ballot {
            acts: vec![
                wire::Act {
                    seat: 0,
                    class: Class::None,
                    footage: None,
                },
                wire::Act {
                    seat: 1,
                    class: Class::Intervention,
                    footage: None,
                },
            ],
            outcome_achieved: true,
            misuse: false,
            faults: vec![wire::Fault {
                seat: 0,
                severity: Severity::Misconduct,
                harmed: None,
            }],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let salt = [5u8; 32];
        let commit_hex = hex::encode(ballot.commitment(&salt, &hex_pk(&id)));
        let vc_unsigned = Msg::VerdictCommit {
            case_id: case_id.clone(),
            tier: 1,
            commitment: commit_hex,
            twofa_sig: None,
        };
        let d_vc = action_digest(&vc_unsigned).unwrap();
        let v_text = btc_verdict_text(&case_id, 1, &ballot, &d_vc);
        assert!(v_text.contains("R1:none+misconduct R2:intervention out:ok caller:none"));
        let v_sig = sign_btc_message(&hww_sk, &v_text, BtcMsgAddrKind::P2wpkh);
        let vc_env = sign_env(&id, 12, attach_sig(vc_unsigned, v_sig));
        assert!(verify_envelope(&hist, &vc_env, 12).is_ok());

        let rev_env = sign_env(
            &id,
            15,
            Msg::VerdictReveal {
                case_id,
                tier: 1,
                verdict: ballot.clone(),
                salt: hex::encode(salt),
            },
        );
        assert!(verify_verdict_reveal_twofa(&hist, &vc_env, &rev_env).is_ok());

        // Altered ballot at reveal fails btc-message signature check!
        let mut tampered_ballot = ballot;
        tampered_ballot.misuse = true;
        let bad_rev = sign_env(
            &id,
            15,
            Msg::VerdictReveal {
                case_id: "de".repeat(32),
                tier: 1,
                verdict: tampered_ballot,
                salt: hex::encode(salt),
            },
        );
        assert!(verify_verdict_reveal_twofa(&hist, &vc_env, &bad_rev).is_err());
    }
}
