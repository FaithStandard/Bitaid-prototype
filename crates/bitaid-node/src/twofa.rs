//! Opt-in network 2FA enforcement (Spec Appendix B.4, PR #62).
//!
//! Any responder or arbitrator may enrol an independent BIP-340 2FA public key (such as a hardware
//! wallet or TapSigner NFC card) via an anchored `Msg::TwoFaEnrol` under `registry_case()`.
//! Once enrolled, peers, rosters, panels, and chain replays count `Msg::Accept`, `Msg::SeatOffer`,
//! and `Msg::VerdictCommit` from that identity ONLY when accompanied by a valid BIP-340 signature
//! from the active 2FA key over `tagged("Bitaid/2fa", case_id || kind || sha256(msg_without_twofa_sig))`.
//!
//! Security invariants:
//! 1. While enrolled, a bare `Msg::TwoFaEnrol` MUST be ignored (no overwrite by identity key alone).
//! 2. Removing or replacing an active 2FA key requires `Msg::TwoFaRemove` authenticated by the
//!    current 2FA key OR the identity's pre-registered cold key (`W_op`), bound to `enrol_height`.
//! 3. Only `cold_key` explicitly bound inside `TwoFaEnrol.proof` or chain-anchored pre-enrolment
//!    (`height <= enrol_height`) timed messages (`SeatOffer` / `RelockRequest`) may authorize cold recovery.

use crate::wire::{self, Envelope, Msg};
use bitaid_core::hashes::tagged;
use bitcoin::secp256k1::{schnorr, Keypair, Message, Secp256k1, XOnlyPublicKey};
use sha2::{Digest, Sha256};
use std::collections::HashMap;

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

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TwoFaEnrollment {
    pub pubkey: XOnlyPublicKey,
    pub pubkey_hex: String,
    pub enrol_height: u32,
    pub cold_key: Option<XOnlyPublicKey>,
}

/// Tagged BIP-340 digest signed by the 2FA key itself to prove possession & bind identity (+ optional cold key).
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

/// Tagged BIP-340 digest signed by the current 2FA key OR registered cold key (`W_op`) to remove/replace 2FA.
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

pub fn attach_sig(msg: Msg, sig_hex: String) -> Msg {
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
            twofa_sig: Some(sig_hex),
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
            twofa_sig: Some(sig_hex),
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
            twofa_sig: Some(sig_hex),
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

/// Human-readable hardware wallet / NFC tap prompt for `Msg::Accept` (§B.4, PR #62).
pub fn display_prompt_for_accept(case_id: &str, dist_m: Option<u32>, bond_sats: u64) -> String {
    let cid = crate::pre(case_id, 12);
    let dist_s = match dist_m {
        Some(m) if m >= 1000 => format!("{:.1}km", m as f64 / 1000.0),
        Some(m) => format!("{m}m"),
        None => "?m".to_string(),
    };
    format!("BITAID ACCEPT case:{cid} {dist_s} bond:{bond_sats}sat")
}

pub fn display_prompt_for_seat(case_id: &str, tier: u32, bond_sats: u64) -> String {
    let cid = crate::pre(case_id, 12);
    format!("BITAID SEAT case:{cid} tier:{tier} bond:{bond_sats}sat")
}

pub fn display_prompt_for_verdict(case_id: &str, tier: u32, commitment: &str) -> String {
    let cid = crate::pre(case_id, 12);
    let cm = crate::pre(commitment, 12);
    format!("BITAID VERDICT case:{cid} tier:{tier} commit:{cm}")
}

/// Finds a registered cold key (`W_op`) from anchored (timed) messages at or before `enrol_height`
/// so a lost 2FA card can be recovered by `W_op`, while blocking post-enrolment `bond_cold` injection.
fn pre_enrol_cold_key(hist: &[Envelope], identity: &str, enrol_height: u32) -> Option<XOnlyPublicKey> {
    let reg = crate::arb::registry_case();
    let mut best: Option<(u32, XOnlyPublicKey)> = None;
    for e in hist {
        if e.sender != identity || e.height > enrol_height {
            continue;
        }
        let cold_hex = match &e.msg {
            Msg::SeatOffer { case_id, bond_cold, .. } if *case_id == reg => Some(bond_cold.as_str()),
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
                twofa_pubkey,
                proof,
                cold_key,
                ..
            } => {
                // Security invariant 1: bare TwoFaEnrol NEVER overwrites an already-enrolled key.
                if active.is_some() {
                    continue;
                }
                let Some(twofa_pk) = wire::xonly(twofa_pubkey) else {
                    continue;
                };
                if twofa_pk == id_pk {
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
                let d = enrol_digest(&id_pk, &twofa_pk, cold_pk.as_ref());
                if !verify_sig_with_pubkey(&twofa_pk, &d, proof) {
                    continue;
                }
                let resolved_cold = cold_pk.or_else(|| pre_enrol_cold_key(hist, identity, h));
                active = Some(TwoFaEnrollment {
                    pubkey: twofa_pk,
                    pubkey_hex: twofa_pubkey.to_lowercase(),
                    enrol_height: h,
                    cold_key: resolved_cold,
                });
            }
            Msg::TwoFaRemove {
                new_twofa_pubkey,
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
                let new_pk_opt = match new_twofa_pubkey {
                    Some(nk_hex) => {
                        let Some(nk) = wire::xonly(nk_hex) else {
                            continue;
                        };
                        if nk == id_pk {
                            continue;
                        }
                        Some((nk_hex.to_lowercase(), nk))
                    }
                    None => None,
                };
                let d = remove_digest(
                    &id_pk,
                    &cur.pubkey,
                    new_pk_opt.as_ref().map(|x| &x.1),
                    *enrol_height,
                );
                let authed_by_cur = verify_sig_with_pubkey(&cur.pubkey, &d, auth);
                let authed_by_cold = cur
                    .cold_key
                    .as_ref()
                    .is_some_and(|ck| verify_sig_with_pubkey(ck, &d, auth));
                if !authed_by_cur && !authed_by_cold {
                    continue;
                }
                if let Some((new_hex, new_pk)) = new_pk_opt {
                    let Some(np) = new_proof.as_deref() else {
                        continue;
                    };
                    let nd = enrol_digest(&id_pk, &new_pk, cur.cold_key.as_ref());
                    if !verify_sig_with_pubkey(&new_pk, &nd, np) {
                        continue;
                    }
                    active = Some(TwoFaEnrollment {
                        pubkey: new_pk,
                        pubkey_hex: new_hex,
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

/// Computes all identities that currently have an active 2FA public key as of `at_height`.
pub fn active_keys_at(hist: &[Envelope], at_height: u32) -> HashMap<String, XOnlyPublicKey> {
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
            out.insert(id, en.pubkey);
        }
    }
    out
}

/// Checks whether `env` requires an opt-in 2FA signature as of `check_height`, and if so verifies it.
/// Skips `registry_case()` bond-registration `SeatOffer`s; enforces real-case `Accept`, `SeatOffer`,
/// and `VerdictCommit`.
pub fn verify_envelope(hist: &[Envelope], env: &Envelope, check_height: u32) -> Result<(), String> {
    match &env.msg {
        Msg::SeatOffer { case_id, .. } if *case_id == crate::arb::registry_case() => return Ok(()),
        Msg::Accept { .. } | Msg::SeatOffer { .. } | Msg::VerdictCommit { .. } => {}
        _ => return Ok(()),
    }
    let Some(en) = active_key_at(hist, &env.sender, check_height) else {
        return Ok(());
    };
    let Some(sig_hex) = msg_sig(&env.msg).map(str::trim).filter(|s| !s.is_empty()) else {
        return Err(format!(
            "missing required 2FA signature for {}",
            crate::pre(&env.sender, 8)
        ));
    };
    let Some(digest) = action_digest(&env.msg) else {
        return Err("cannot compute 2FA action digest".into());
    };
    if !verify_sig_with_pubkey(&en.pubkey, &digest, sig_hex) {
        return Err(format!(
            "invalid 2FA signature for {}",
            crate::pre(&env.sender, 8)
        ));
    }
    Ok(())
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

        // Enrolling same key as identity is refused.
        let self_enrol = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                twofa_pubkey: hex_pk(&id),
                proof: sign_enrol(&id, &id_xo, None),
                cold_key: None,
            },
        );
        assert!(active_key_at(&[self_enrol], &hex_pk(&id), 20).is_none());

        // Valid enrolment at height 10 pinning cold key.
        let enrol1 = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                twofa_pubkey: hex_pk(&twofa1),
                proof: sign_enrol(&twofa1, &id_xo, Some(&cold_xo)),
                cold_key: Some(hex_pk(&cold)),
            },
        );
        let mut hist = vec![enrol1];
        assert!(active_key_at(&hist, &hex_pk(&id), 9).is_none());
        let act = active_key_at(&hist, &hex_pk(&id), 10).unwrap();
        assert_eq!(act.pubkey_hex, hex_pk(&twofa1));
        assert_eq!(act.enrol_height, 10);

        // Malware overwrite via bare TwoFaEnrol with identity key is ignored.
        let bare_overwrite = sign_env(
            &id,
            12,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                twofa_pubkey: hex_pk(&attacker),
                proof: sign_enrol(&attacker, &id_xo, None),
                cold_key: None,
            },
        );
        hist.push(bare_overwrite);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 15).unwrap().pubkey_hex,
            hex_pk(&twofa1)
        );

        // Malware TwoFaRemove signed by identity key alone is ignored.
        let malware_rm = sign_env(
            &id,
            13,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_twofa_pubkey: None,
                enrol_height: 10,
                auth: sign_remove(&id, &id_xo, &twofa1.x_only_public_key().0, None, 10),
                new_proof: None,
            },
        );
        hist.push(malware_rm);
        assert_eq!(
            active_key_at(&hist, &hex_pk(&id), 15).unwrap().pubkey_hex,
            hex_pk(&twofa1)
        );

        // Current 2FA key can remove 2FA at height 16.
        let rm_by_twofa = sign_env(
            &id,
            16,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_twofa_pubkey: None,
                enrol_height: 10,
                auth: sign_remove(&twofa1, &id_xo, &twofa1.x_only_public_key().0, None, 10),
                new_proof: None,
            },
        );
        hist.push(rm_by_twofa.clone());
        assert!(active_key_at(&hist, &hex_pk(&id), 16).is_none());

        // Re-enrol at height 20 with same card twofa1; old height-10 removal must NOT replay!
        let re_enrol = sign_env(
            &id,
            20,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                twofa_pubkey: hex_pk(&twofa1),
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

        // Cold key can replace twofa1 -> twofa2 (even if card is lost).
        let replace_by_cold = sign_env(
            &id,
            25,
            Msg::TwoFaRemove {
                case_id: reg.clone(),
                new_twofa_pubkey: Some(hex_pk(&twofa2)),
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
        assert_eq!(act2.pubkey_hex, hex_pk(&twofa2));
        assert_eq!(act2.enrol_height, 25);

        // Cold key can also remove completely at height 30.
        let rm_by_cold = sign_env(
            &id,
            30,
            Msg::TwoFaRemove {
                case_id: reg,
                new_twofa_pubkey: None,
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

        // Enrol WITHOUT pinning cold_key and without any pre-enrolment anchored bond.
        let enrol = sign_env(
            &id,
            10,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                twofa_pubkey: hex_pk(&twofa1),
                proof: sign_enrol(&twofa1, &id_xo, None),
                cold_key: None,
            },
        );
        // Attacker later posts SeatOffer in registry naming fake_cold.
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
                new_twofa_pubkey: None,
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
                twofa_pubkey: hex_pk(&twofa),
                proof: sign_enrol(&twofa, &id.x_only_public_key().0, None),
                cold_key: None,
            },
        );
        let hist = vec![enrol];

        // 1. Accept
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
            twofa_sig: None,
        };
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_unsigned.clone()), 10).is_err());
        let bad_sig = sign_msg(&other, &acc_unsigned).unwrap();
        let acc_bad = attach_sig(acc_unsigned.clone(), bad_sig);
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_bad), 10).is_err());
        let good_sig = sign_msg(&twofa, &acc_unsigned).unwrap();
        let acc_good = attach_sig(acc_unsigned, good_sig);
        assert!(verify_envelope(&hist, &sign_env(&id, 10, acc_good), 10).is_ok());

        // 2. SeatOffer + VerdictCommit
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
        let seat_good = attach_sig(seat_unsigned.clone(), sign_msg(&twofa, &seat_unsigned).unwrap());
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

        // Before enrolment (height 4), signature not required.
        assert!(verify_envelope(&hist, &sign_env(&id, 4, vc_unsigned), 4).is_ok());
    }
}
