//! Offline spare-phone / tablet 2FA Signer Mode & QR frame codec (Spec §B.4, PR #62 Addendum 2).
//!
//! A spare device runs in offline "2FA Signer Mode" inside the Bitaid app (Wi-Fi and cellular data
//! disabled), holds its own non-exportable `bip340` key, and **recomputes the action digest from
//! the exact fields it displays** before signing — refusing any tampered digest or mismatched payload.
//! Transport order: QR both ways (single or multi-part `B2FA1:` animated frames), USB cable, BT.

use crate::twofa;
use crate::wire::{Ballot, Msg};
use base64::engine::general_purpose::URL_SAFE_NO_PAD as B64_URL;
use base64::Engine;
use bitcoin::secp256k1::Keypair;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::BTreeMap;

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct SignerRequest {
    pub v: u8,
    pub kind: String,
    pub case_id: String,
    pub digest: String,
    pub payload: SignerPayload,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "type")]
pub enum SignerPayload {
    #[serde(rename = "accept")]
    Accept {
        msg: Msg,
        dist_m: Option<u32>,
        reward_sats: u64,
        bond_sats: u64,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lat: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        lon: Option<f64>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cell: Option<String>,
    },
    #[serde(rename = "seat")]
    Seat {
        msg: Msg,
        tier: u32,
        stake_sats: u64,
    },
    #[serde(rename = "verdict")]
    Verdict {
        case_id: String,
        tier: u32,
        voter: String,
        salt_hex: String,
        ballot: Ballot,
    },
    #[serde(rename = "enrol")]
    Enrol {
        identity_hex: String,
        twofa_pubkey_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cold_key_hex: Option<String>,
    },
    #[serde(rename = "remove")]
    Remove {
        identity_hex: String,
        current_twofa_hex: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_twofa_hex: Option<String>,
        enrol_height: u32,
    },
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct VerifiedSignerSummary {
    pub kind: String,
    pub case_id: String,
    pub digest_hex: String,
    pub headline: String,
    pub details: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lat: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lon: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub dist_m: Option<u32>,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SignerResponse {
    pub v: u8,
    pub kind: String,
    pub case_id: String,
    pub digest: String,
    pub pubkey_hex: String,
    pub sig_hex: String,
}

fn digest_bytes_and_summary(
    req: &SignerRequest,
) -> Result<([u8; 32], VerifiedSignerSummary), String> {
    if req.v != 1 {
        return Err(format!("unsupported signer request version {}", req.v));
    }
    let cid_norm = req.case_id.trim().to_lowercase();
    let kind_norm = req.kind.trim().to_lowercase();
    match &req.payload {
        SignerPayload::Accept {
            msg,
            dist_m,
            reward_sats,
            bond_sats,
            lat,
            lon,
            cell,
        } => {
            if kind_norm != "accept" {
                return Err("request kind does not match accept payload".into());
            }
            let Msg::Accept {
                case_id: ref mc,
                lat: m_lat,
                lon: m_lon,
                mode,
                claimed_eta_secs,
                ..
            } = msg
            else {
                return Err("accept payload does not contain Msg::Accept".into());
            };
            if mc.to_lowercase() != cid_norm {
                return Err("accept payload case_id mismatch".into());
            }
            let digest = twofa::action_digest(msg)
                .ok_or_else(|| "cannot recompute accept 2FA digest".to_string())?;
            let digest_hex = hex::encode(digest);
            let dist_str = match dist_m {
                Some(m) if *m >= 1000 => format!("{:.1} km", *m as f64 / 1000.0),
                Some(m) => format!("{m} m"),
                None => "unknown distance".into(),
            };
            let mut details = vec![
                format!("Distance: {dist_str} (mode: {mode}, ETA {claimed_eta_secs}s)"),
                format!("Reward: {reward_sats} sats · At-risk bond: {bond_sats} sats"),
            ];
            let show_lat = lat.or(*m_lat);
            let show_lon = lon.or(*m_lon);
            if let (Some(la), Some(lo)) = (show_lat, show_lon) {
                details.push(format!("Location: {la:.5}, {lo:.5}"));
            }
            if let Some(c) = cell.as_deref().filter(|s| !s.is_empty()) {
                details.push(format!("H3 cell: {c}"));
            }
            Ok((
                digest,
                VerifiedSignerSummary {
                    kind: "accept".into(),
                    case_id: cid_norm.clone(),
                    digest_hex: digest_hex.clone(),
                    headline: format!("Accept emergency case {}", crate::pre(&cid_norm, 12)),
                    details,
                    lat: show_lat,
                    lon: show_lon,
                    dist_m: *dist_m,
                },
            ))
        }
        SignerPayload::Seat {
            msg,
            tier,
            stake_sats,
        } => {
            if kind_norm != "seat" {
                return Err("request kind does not match seat payload".into());
            }
            let Msg::SeatOffer {
                case_id: ref mc,
                tier: mt,
                bond_value,
                ..
            } = msg
            else {
                return Err("seat payload does not contain Msg::SeatOffer".into());
            };
            if mc.to_lowercase() != cid_norm || *mt != *tier {
                return Err("seat payload case_id or tier mismatch".into());
            }
            if *stake_sats != *bond_value {
                return Err("displayed stake differs from signed SeatOffer bond_value".into());
            }
            let digest = twofa::action_digest(msg)
                .ok_or_else(|| "cannot recompute seat 2FA digest".to_string())?;
            let digest_hex = hex::encode(digest);
            Ok((
                digest,
                VerifiedSignerSummary {
                    kind: "seat".into(),
                    case_id: cid_norm.clone(),
                    digest_hex,
                    headline: format!(
                        "Offer arbitrator seat on {} (tier {})",
                        crate::pre(&cid_norm, 12),
                        tier
                    ),
                    details: vec![
                        format!("Tier: {tier}"),
                        format!("Stake bonded: {stake_sats} sats"),
                    ],
                    lat: None,
                    lon: None,
                    dist_m: None,
                },
            ))
        }
        SignerPayload::Verdict {
            case_id: vc,
            tier,
            voter,
            salt_hex,
            ballot,
        } => {
            if kind_norm != "verdict" {
                return Err("request kind does not match verdict payload".into());
            }
            if vc.to_lowercase() != cid_norm {
                return Err("verdict payload case_id mismatch".into());
            }
            let salt_bytes =
                hex::decode(salt_hex.trim()).map_err(|_| "invalid verdict salt hex".to_string())?;
            let salt: [u8; 32] = salt_bytes
                .try_into()
                .map_err(|_| "verdict salt must be 32 bytes".to_string())?;
            let commit_hex = hex::encode(ballot.commitment(&salt, &voter.trim().to_lowercase()));
            let vc_msg = Msg::VerdictCommit {
                case_id: vc.clone(),
                tier: *tier,
                commitment: commit_hex.clone(),
                twofa_sig: None,
            };
            let digest = twofa::action_digest(&vc_msg)
                .ok_or_else(|| "cannot recompute verdict 2FA digest".to_string())?;
            let digest_hex = hex::encode(digest);
            let words = twofa::format_ballot_words(ballot);
            Ok((
                digest,
                VerifiedSignerSummary {
                    kind: "verdict".into(),
                    case_id: cid_norm.clone(),
                    digest_hex,
                    headline: format!(
                        "Commit arbitrator verdict on {} (tier {})",
                        crate::pre(&cid_norm, 12),
                        tier
                    ),
                    details: vec![
                        format!("Verdict: {words}"),
                        format!("Commitment: {}", crate::pre(&commit_hex, 16)),
                    ],
                    lat: None,
                    lon: None,
                    dist_m: None,
                },
            ))
        }
        SignerPayload::Enrol {
            identity_hex,
            twofa_pubkey_hex,
            cold_key_hex,
        } => {
            if kind_norm != "enrol" {
                return Err("request kind does not match enrol payload".into());
            }
            let id_pk = crate::wire::xonly(identity_hex)
                .ok_or_else(|| "invalid identity pubkey".to_string())?;
            let tf_pk = crate::wire::xonly(twofa_pubkey_hex)
                .ok_or_else(|| "invalid 2FA pubkey".to_string())?;
            let ck_pk = match cold_key_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(s) => Some(
                    crate::wire::xonly(s).ok_or_else(|| "invalid cold recovery key".to_string())?,
                ),
                None => None,
            };
            let digest = twofa::enrol_digest(&id_pk, &tf_pk, ck_pk.as_ref());
            let digest_hex = hex::encode(digest);
            Ok((
                digest,
                VerifiedSignerSummary {
                    kind: "enrol".into(),
                    case_id: cid_norm,
                    digest_hex,
                    headline: format!("Enrol 2FA signer for {}", crate::pre(identity_hex, 12)),
                    details: vec![
                        format!("2FA key: {}", crate::pre(twofa_pubkey_hex, 16)),
                        format!(
                            "Cold recovery: {}",
                            cold_key_hex
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("none pinned")
                        ),
                    ],
                    lat: None,
                    lon: None,
                    dist_m: None,
                },
            ))
        }
        SignerPayload::Remove {
            identity_hex,
            current_twofa_hex,
            new_twofa_hex,
            enrol_height,
        } => {
            if kind_norm != "remove" {
                return Err("request kind does not match remove payload".into());
            }
            let id_pk = crate::wire::xonly(identity_hex)
                .ok_or_else(|| "invalid identity pubkey".to_string())?;
            let cur_pk = crate::wire::xonly(current_twofa_hex)
                .ok_or_else(|| "invalid current 2FA pubkey".to_string())?;
            let new_pk = match new_twofa_hex
                .as_deref()
                .map(str::trim)
                .filter(|s| !s.is_empty())
            {
                Some(s) => Some(
                    crate::wire::xonly(s)
                        .ok_or_else(|| "invalid replacement 2FA pubkey".to_string())?,
                ),
                None => None,
            };
            let digest = twofa::remove_digest(&id_pk, &cur_pk, new_pk.as_ref(), *enrol_height);
            let digest_hex = hex::encode(digest);
            Ok((
                digest,
                VerifiedSignerSummary {
                    kind: "remove".into(),
                    case_id: cid_norm,
                    digest_hex,
                    headline: format!("Remove/replace 2FA on {}", crate::pre(identity_hex, 12)),
                    details: vec![
                        format!("Enrolment block: #{enrol_height}"),
                        format!(
                            "Replacement key: {}",
                            new_twofa_hex
                                .as_deref()
                                .filter(|s| !s.is_empty())
                                .unwrap_or("remove completely")
                        ),
                    ],
                    lat: None,
                    lon: None,
                    dist_m: None,
                },
            ))
        }
    }
}

/// Recomputes the exact digest from the displayed fields and **refuses** if `req.digest` does not match.
pub fn verify_and_summarize_request(req: &SignerRequest) -> Result<VerifiedSignerSummary, String> {
    let (recomputed, summary) = digest_bytes_and_summary(req)?;
    let got = req.digest.trim().to_lowercase();
    let expected = hex::encode(recomputed);
    if got != expected {
        return Err(format!(
            "REFUSED: digest mismatch (phone sent {}, displayed fields hash to {})",
            crate::pre(&got, 16),
            crate::pre(&expected, 16)
        ));
    }
    Ok(summary)
}

/// Recomputes and verifies the request digest before signing with the signer device's BIP-340 key.
pub fn sign_verified_request(kp: &Keypair, req: &SignerRequest) -> Result<SignerResponse, String> {
    let summary = verify_and_summarize_request(req)?;
    let (digest, _) = digest_bytes_and_summary(req)?;
    let sig_hex = twofa::sign_digest_hex(kp, &digest);
    Ok(SignerResponse {
        v: 1,
        kind: summary.kind,
        case_id: summary.case_id,
        digest: summary.digest_hex,
        pubkey_hex: hex::encode(kp.x_only_public_key().0.serialize()),
        sig_hex,
    })
}

// ---------------------------------------------------------------------------
// Single / Multi-part animated QR codec (`B2FA1:<sess4hex>:<idx>/<total>:<b64url>`)
// ---------------------------------------------------------------------------

pub const DEFAULT_QR_CHUNK_CHARS: usize = 640;

pub fn encode_qr_frames(bytes: &[u8], max_chunk_chars: usize) -> Vec<String> {
    let b64 = B64_URL.encode(bytes);
    let sess: [u8; 32] = Sha256::digest(bytes).into();
    let sess_hex = hex::encode(&sess[..2]);
    let chunk_sz = max_chunk_chars.max(48);
    let chunks: Vec<&[u8]> = if b64.is_empty() {
        vec![&b""[..]]
    } else {
        b64.as_bytes().chunks(chunk_sz).collect()
    };
    let total = chunks.len();
    chunks
        .into_iter()
        .enumerate()
        .map(|(i, ch)| {
            let s = std::str::from_utf8(ch).unwrap_or_default();
            format!("B2FA1:{sess_hex}:{}/{total}:{s}", i + 1)
        })
        .collect()
}

#[derive(Clone, Debug, Default)]
pub struct QrReassembler {
    session: Option<String>,
    total: Option<usize>,
    parts: BTreeMap<usize, String>,
}

impl QrReassembler {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn received_count(&self) -> usize {
        self.parts.len()
    }

    pub fn total_count(&self) -> Option<usize> {
        self.total
    }

    pub fn push(&mut self, frame: &str) -> Result<Option<Vec<u8>>, String> {
        let trimmed = frame.trim();
        let rest = trimmed
            .strip_prefix("B2FA1:")
            .ok_or_else(|| "not a B2FA1 QR frame".to_string())?;
        let mut iter = rest.splitn(3, ':');
        let sess = iter
            .next()
            .filter(|s| s.len() == 4 && s.bytes().all(|b| b.is_ascii_hexdigit()))
            .ok_or_else(|| "invalid B2FA1 session tag".to_string())?;
        let part_spec = iter
            .next()
            .ok_or_else(|| "missing B2FA1 part index".to_string())?;
        let data = iter
            .next()
            .ok_or_else(|| "missing B2FA1 payload".to_string())?;
        let (idx_s, tot_s) = part_spec
            .split_once('/')
            .ok_or_else(|| "invalid B2FA1 part ratio".to_string())?;
        let idx: usize = idx_s
            .parse()
            .map_err(|_| "invalid B2FA1 frame index".to_string())?;
        let tot: usize = tot_s
            .parse()
            .map_err(|_| "invalid B2FA1 total frames".to_string())?;
        if tot == 0 || idx == 0 || idx > tot {
            return Err("B2FA1 frame index out of range".into());
        }
        if let Some(prev_sess) = &self.session {
            if prev_sess != sess || self.total != Some(tot) {
                return Err("QR frame belongs to a different transfer session".into());
            }
        } else {
            self.session = Some(sess.to_string());
            self.total = Some(tot);
        }
        if let Some(existing) = self.parts.get(&idx) {
            if existing != data {
                return Err("conflicting duplicate B2FA1 QR frame".into());
            }
        } else {
            self.parts.insert(idx, data.to_string());
        }
        if self.parts.len() < tot {
            return Ok(None);
        }
        let mut b64 = String::new();
        for i in 1..=tot {
            let p = self
                .parts
                .get(&i)
                .ok_or_else(|| format!("missing B2FA1 part {i}/{tot}"))?;
            b64.push_str(p);
        }
        let decoded = B64_URL
            .decode(&b64)
            .map_err(|_| "corrupt B2FA1 base64 payload".to_string())?;
        let check: [u8; 32] = Sha256::digest(&decoded).into();
        if hex::encode(&check[..2]) != sess {
            return Err("B2FA1 session checksum mismatch".into());
        }
        Ok(Some(decoded))
    }
}

pub fn encode_request_qr(
    req: &SignerRequest,
    max_chunk_chars: usize,
) -> Result<Vec<String>, String> {
    let bytes = serde_json::to_vec(req).map_err(|e| e.to_string())?;
    Ok(encode_qr_frames(&bytes, max_chunk_chars))
}

pub fn decode_request_qr(frames: &[String]) -> Result<SignerRequest, String> {
    let mut r = QrReassembler::new();
    let mut finished = None;
    for f in frames {
        if let Some(raw) = r.push(f)? {
            finished = Some(raw);
            break;
        }
    }
    let raw = finished.ok_or_else(|| "incomplete QR request frames".to_string())?;
    serde_json::from_slice(&raw).map_err(|e| format!("invalid SignerRequest JSON: {e}"))
}

pub fn encode_response_qr(
    resp: &SignerResponse,
    max_chunk_chars: usize,
) -> Result<Vec<String>, String> {
    let bytes = serde_json::to_vec(resp).map_err(|e| e.to_string())?;
    Ok(encode_qr_frames(&bytes, max_chunk_chars))
}

pub fn decode_response_qr(frames: &[String]) -> Result<SignerResponse, String> {
    let mut r = QrReassembler::new();
    let mut finished = None;
    for f in frames {
        if let Some(raw) = r.push(f)? {
            finished = Some(raw);
            break;
        }
    }
    let raw = finished.ok_or_else(|| "incomplete QR response frames".to_string())?;
    serde_json::from_slice(&raw).map_err(|e| format!("invalid SignerResponse JSON: {e}"))
}

pub fn generate_or_derive_key_json(secret_hex_or_empty: &str) -> String {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    let secp = Secp256k1::new();
    let sk = if secret_hex_or_empty.trim().is_empty() {
        SecretKey::new(&mut rand::thread_rng())
    } else {
        let Ok(bytes) = hex::decode(secret_hex_or_empty.trim()) else {
            return serde_json::json!({"ok": false, "error": "invalid secret hex"}).to_string();
        };
        let Ok(sk) = SecretKey::from_slice(&bytes) else {
            return serde_json::json!({"ok": false, "error": "secret must be valid 32-byte key"})
                .to_string();
        };
        sk
    };
    let kp = Keypair::from_secret_key(&secp, &sk);
    serde_json::json!({
        "ok": true,
        "secret_hex": hex::encode(sk.secret_bytes()),
        "pubkey_hex": hex::encode(kp.x_only_public_key().0.serialize()),
    })
    .to_string()
}

pub fn verify_request_json(request_json: &str) -> String {
    let req: SignerRequest = match serde_json::from_str(request_json.trim()) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("invalid request JSON: {e}")})
                .to_string()
        }
    };
    match verify_and_summarize_request(&req) {
        Ok(summary) => serde_json::json!({"ok": true, "summary": summary}).to_string(),
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

pub fn sign_request_json(secret_hex: &str, request_json: &str) -> String {
    use bitcoin::secp256k1::{Secp256k1, SecretKey};
    let Ok(sk_bytes) = hex::decode(secret_hex.trim()) else {
        return serde_json::json!({"ok": false, "error": "invalid signer secret hex"}).to_string();
    };
    let Ok(sk) = SecretKey::from_slice(&sk_bytes) else {
        return serde_json::json!({"ok": false, "error": "invalid signer secret key"}).to_string();
    };
    let kp = Keypair::from_secret_key(&Secp256k1::new(), &sk);
    let req: SignerRequest = match serde_json::from_str(request_json.trim()) {
        Ok(r) => r,
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("invalid request JSON: {e}")})
                .to_string()
        }
    };
    match sign_verified_request(&kp, &req) {
        Ok(resp) => {
            let frames = encode_response_qr(&resp, DEFAULT_QR_CHUNK_CHARS).unwrap_or_default();
            let response_json = serde_json::to_string(&resp).unwrap_or_default();
            serde_json::json!({
                "ok": true,
                "response": resp,
                "response_json": response_json,
                "response_qr_frames": frames,
            })
            .to_string()
        }
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

pub fn encode_request_qr_json(request_json: &str, max_chunk_chars: usize) -> String {
    let req: SignerRequest = match serde_json::from_str(request_json.trim()) {
        Ok(r) => r,
        Err(_) => return "[]".into(),
    };
    let frames = encode_request_qr(&req, max_chunk_chars).unwrap_or_default();
    serde_json::to_string(&frames).unwrap_or_else(|_| "[]".into())
}

pub fn decode_request_qr_json(frames_json: &str) -> String {
    let frames: Vec<String> = match serde_json::from_str(frames_json.trim()) {
        Ok(f) => f,
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("invalid frames JSON: {e}")})
                .to_string()
        }
    };
    let req = match decode_request_qr(&frames) {
        Ok(r) => r,
        Err(e) => return serde_json::json!({"ok": false, "error": e}).to_string(),
    };
    match verify_and_summarize_request(&req) {
        Ok(summary) => serde_json::json!({
            "ok": true,
            "request_json": serde_json::to_string(&req).unwrap_or_default(),
            "summary": summary,
        })
        .to_string(),
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

pub fn decode_response_qr_json(frames_json: &str) -> String {
    let frames: Vec<String> = match serde_json::from_str(frames_json.trim()) {
        Ok(f) => f,
        Err(e) => {
            return serde_json::json!({"ok": false, "error": format!("invalid frames JSON: {e}")})
                .to_string()
        }
    };
    match decode_response_qr(&frames) {
        Ok(resp) => serde_json::json!({"ok": true, "response": resp}).to_string(),
        Err(e) => serde_json::json!({"ok": false, "error": e}).to_string(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::wire::{self, Act, Class, Fault, Severity};
    use bitcoin::secp256k1::{Secp256k1, SecretKey};

    fn kp(seed: u8) -> Keypair {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn hex_pk(k: &Keypair) -> String {
        hex::encode(k.x_only_public_key().0.serialize())
    }

    #[test]
    fn digest_recomputed_from_displayed_fields_and_tampered_refused() {
        let id = kp(1);
        let signer = kp(2);
        let reg = crate::arb::registry_case();
        let case_id = "ef".repeat(32);

        let enrol = wire::verify(&wire::sign(
            &id,
            5,
            Msg::TwoFaEnrol {
                case_id: reg,
                scheme: "bip340".into(),
                twofa_pubkey: hex_pk(&signer),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: twofa::sign_enrol(&signer, &id.x_only_public_key().0, None),
                cold_key: None,
            },
        ))
        .unwrap();
        let hist = vec![enrol];

        // 1. Accept request: recomputed digest matches and verifies end-to-end.
        let acc_msg = Msg::Accept {
            case_id: case_id.clone(),
            musig_key: "02".to_string() + &"11".repeat(32),
            bond: format!("{}:0", "22".repeat(32)),
            bond_scoped: hex_pk(&id),
            bond_cold: hex_pk(&kp(3)),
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
        let acc_digest = twofa::action_digest(&acc_msg).unwrap();
        let acc_req = SignerRequest {
            v: 1,
            kind: "accept".into(),
            case_id: case_id.clone(),
            digest: hex::encode(acc_digest),
            payload: SignerPayload::Accept {
                msg: acc_msg.clone(),
                dist_m: Some(420),
                reward_sats: 20_000,
                bond_sats: 2_000_000,
                lat: Some(13.7),
                lon: Some(-89.2),
                cell: Some("8866441103fffff".into()),
            },
        };
        let resp = sign_verified_request(&signer, &acc_req).unwrap();
        let acc_env = wire::verify(&wire::sign(
            &id,
            10,
            twofa::attach_sig(acc_msg, resp.sig_hex),
        ))
        .unwrap();
        assert!(twofa::verify_envelope(&hist, &acc_env, 10).is_ok());

        // Tampered digest on Accept MUST be refused before signing!
        let mut bad_acc_req = acc_req.clone();
        bad_acc_req.digest = "00".repeat(32);
        assert!(sign_verified_request(&signer, &bad_acc_req).is_err());

        // 2. Verdict request: tampering ballot fields while keeping old digest MUST be refused.
        let ballot = Ballot {
            acts: vec![
                Act {
                    seat: 0,
                    class: Class::None,
                    footage: None,
                },
                Act {
                    seat: 1,
                    class: Class::Intervention,
                    footage: None,
                },
            ],
            outcome_achieved: true,
            misuse: false,
            faults: vec![Fault {
                seat: 0,
                severity: Severity::Misconduct,
                harmed: None,
            }],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let salt = [9u8; 32];
        let vc_msg = Msg::VerdictCommit {
            case_id: case_id.clone(),
            tier: 1,
            commitment: hex::encode(ballot.commitment(&salt, &hex_pk(&id))),
            twofa_sig: None,
        };
        let vc_digest = twofa::action_digest(&vc_msg).unwrap();
        let v_req = SignerRequest {
            v: 1,
            kind: "verdict".into(),
            case_id: case_id.clone(),
            digest: hex::encode(vc_digest),
            payload: SignerPayload::Verdict {
                case_id,
                tier: 1,
                voter: hex_pk(&id),
                salt_hex: hex::encode(salt),
                ballot: ballot.clone(),
            },
        };
        let v_sum = verify_and_summarize_request(&v_req).unwrap();
        assert!(v_sum.details[0].contains("R1:none+misconduct R2:intervention"));
        let v_resp = sign_verified_request(&signer, &v_req).unwrap();
        let vc_env = wire::verify(&wire::sign(
            &id,
            12,
            twofa::attach_sig(vc_msg, v_resp.sig_hex),
        ))
        .unwrap();
        assert!(twofa::verify_envelope(&hist, &vc_env, 12).is_ok());

        let mut tampered_v_req = v_req;
        if let SignerPayload::Verdict { ref mut ballot, .. } = tampered_v_req.payload {
            ballot.misuse = true;
        }
        assert!(sign_verified_request(&signer, &tampered_v_req).is_err());
    }

    #[test]
    fn qr_encode_decode_single_and_multipart_animated_round_trip() {
        let signer = kp(7);
        let id = kp(8);
        let ballot = Ballot {
            acts: vec![
                Act {
                    seat: 0,
                    class: Class::Intervention,
                    footage: None,
                },
                Act {
                    seat: 1,
                    class: Class::Documentation,
                    footage: None,
                },
            ],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let salt = [4u8; 32];
        let case_id = "ab".repeat(32);
        let vc_msg = Msg::VerdictCommit {
            case_id: case_id.clone(),
            tier: 1,
            commitment: hex::encode(ballot.commitment(&salt, &hex_pk(&id))),
            twofa_sig: None,
        };
        let req = SignerRequest {
            v: 1,
            kind: "verdict".into(),
            case_id,
            digest: hex::encode(twofa::action_digest(&vc_msg).unwrap()),
            payload: SignerPayload::Verdict {
                case_id: "ab".repeat(32),
                tier: 1,
                voter: hex_pk(&id),
                salt_hex: hex::encode(salt),
                ballot,
            },
        };

        // Multi-part animated QR request (small chunk size forces multiple frames).
        let frames = encode_request_qr(&req, 90).unwrap();
        assert!(frames.len() >= 3);

        // Out-of-order + duplicate frame reassembly MUST succeed.
        let mut reordered = vec![frames[2].clone(), frames[0].clone(), frames[0].clone()];
        for f in frames.iter().skip(1) {
            reordered.push(f.clone());
        }
        let decoded_req = decode_request_qr(&reordered).unwrap();
        assert_eq!(decoded_req, req);

        // Single-frame response QR round trip.
        let resp = sign_verified_request(&signer, &decoded_req).unwrap();
        let resp_frames = encode_response_qr(&resp, DEFAULT_QR_CHUNK_CHARS).unwrap();
        assert_eq!(resp_frames.len(), 1);
        let decoded_resp = decode_response_qr(&resp_frames).unwrap();
        assert_eq!(decoded_resp, resp);

        // Incomplete / wrong-session frames MUST fail cleanly.
        assert!(decode_request_qr(&frames[..frames.len() - 1]).is_err());
    }
}
