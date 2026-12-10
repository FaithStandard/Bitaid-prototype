//! Home Node 2-of-2 co-signing policy loader & enforcer (Spec §7.1 / Appendix B.4, PR #56).
//!
//! Reads `~/.bitaid-home/policy.json` (or `BITAID_POLICY_FILE`), evaluates responder & caller
//! co-sign requests against cumulative exposure caps, active hours, area radius, chain-log match,
//! and opt-in roster 2FA, and emits structured `co-sign approved:` / `co-sign refused:` audit lines
//! consumed by the Home Node dashboard (`core-app/bitaid_core_app.py`).

use serde::{Deserialize, Serialize};
use std::collections::{HashSet, VecDeque};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default)]
pub struct HomePolicy {
    pub cosign_mode: String,
    pub caller_key_policy: String,
    pub twofa_tier: String,
    #[serde(default)]
    pub twofa_pubkey: String,
    pub max_open_cases: u32,
    pub max_24h_noshow_sats: u64,
    pub min_offer_sats: u64,
    pub max_amount_sats: u64,
    #[serde(default)]
    pub area_lat: Option<f64>,
    #[serde(default)]
    pub area_lon: Option<f64>,
    pub area_radius_km: f64,
    pub hours_start: String,
    pub hours_end: String,
    pub require_log_match: bool,
}

impl Default for HomePolicy {
    fn default() -> Self {
        Self {
            cosign_mode: "auto_within_limits".to_string(),
            caller_key_policy: "2of3".to_string(),
            twofa_tier: "none".to_string(),
            twofa_pubkey: String::new(),
            max_open_cases: 1,
            max_24h_noshow_sats: 1_000_000,
            min_offer_sats: 0,
            max_amount_sats: 1_000_000,
            area_lat: None,
            area_lon: None,
            area_radius_km: 15.0,
            hours_start: "00:00".to_string(),
            hours_end: "23:59".to_string(),
            require_log_match: true,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CoSignRole {
    Responder,
    Caller,
}

#[derive(Debug, Clone)]
pub struct CoSignRequest {
    pub case_id: String,
    pub role: CoSignRole,
    /// Responder no-show stake exposure for this case (sats).
    pub noshow_sats: u64,
    /// Responder offer / reward+bounty (sats).
    pub offer_sats: u64,
    /// Caller total alert spend ceiling check (sats).
    pub caller_amount_sats: u64,
    /// Distance from home anchor in km (None if unknown).
    pub distance_km: Option<f64>,
    /// Local minute of day `0..1440` (HH*60 + MM).
    pub minute_of_day: u16,
    /// Current UNIX timestamp in seconds.
    pub now_secs: u64,
    /// Whether the case is verified in the Home Node's own chain/gossip log.
    pub has_log_match: bool,
    /// True only at roster co-sign (2FA never runs on Accept).
    pub is_roster_commit: bool,
    /// Whether an NFC / HWW `SignMessage` attestation was attached.
    pub has_2fa_attestation: bool,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum CoSignDecision {
    Approved,
    Refused(String),
}

impl CoSignDecision {
    pub fn audit_line(&self, case_id: &str, summary: &str) -> String {
        let short = crate::pre(case_id, 12);
        match self {
            Self::Approved => format!("co-sign approved: case={short} {summary}"),
            Self::Refused(reason) => format!("co-sign refused: case={short} reason={reason}"),
        }
    }
}

/// Tracks open cases and rolling 24h cumulative no-show exposure in memory.
#[derive(Debug, Default)]
pub struct PolicyTracker {
    open_cases: HashSet<String>,
    recent_noshow: VecDeque<(u64, u64)>, // (timestamp_secs, sats)
}

impl PolicyTracker {
    pub fn new() -> Self {
        Self::default()
    }

    fn prune_24h(&mut self, now_secs: u64) {
        let cutoff = now_secs.saturating_sub(86_400);
        while let Some(&(ts, _)) = self.recent_noshow.front() {
            if ts < cutoff {
                self.recent_noshow.pop_front();
            } else {
                break;
            }
        }
    }

    pub fn rolling_24h_noshow_sats(&mut self, now_secs: u64) -> u64 {
        self.prune_24h(now_secs);
        self.recent_noshow.iter().map(|(_, s)| *s).sum()
    }

    pub fn record_open_case(&mut self, case_id: &str, noshow_sats: u64, now_secs: u64) {
        self.prune_24h(now_secs);
        if self.open_cases.insert(case_id.to_string()) && noshow_sats > 0 {
            self.recent_noshow.push_back((now_secs, noshow_sats));
        }
    }

    pub fn close_case(&mut self, case_id: &str) {
        self.open_cases.remove(case_id);
    }

    pub fn open_case_count(&self) -> usize {
        self.open_cases.len()
    }

    /// Evaluates a co-sign request against `policy` and updates tracker on approval.
    pub fn evaluate(&mut self, policy: &HomePolicy, req: &CoSignRequest) -> CoSignDecision {
        if policy.cosign_mode.eq_ignore_ascii_case("manual")
            || policy.cosign_mode.eq_ignore_ascii_case("manual_confirm")
        {
            return CoSignDecision::Refused("manual approval mode enabled".to_string());
        }
        if policy.require_log_match && !req.has_log_match {
            return CoSignDecision::Refused("case not verified in Home Node chain/gossip log".to_string());
        }
        if !in_active_hours(req.minute_of_day, &policy.hours_start, &policy.hours_end) {
            return CoSignDecision::Refused(format!(
                "outside active hours ({}–{})",
                policy.hours_start, policy.hours_end
            ));
        }
        // Fail closed: with an area limit set, a request without a distance is refused, so a
        // tampered phone can't skip the check by leaving it out. The distance must come from the
        // Core's own view (the alert's cell in the log vs the home area), never from the phone.
        if policy.area_radius_km > 0.0 {
            match req.distance_km {
                Some(d_km) if d_km.is_finite() && d_km <= policy.area_radius_km => {}
                Some(d_km) if d_km.is_finite() => {
                    return CoSignDecision::Refused(format!(
                        "distance {:.1} km exceeds area limit {:.1} km",
                        d_km, policy.area_radius_km
                    ));
                }
                _ => return CoSignDecision::Refused("no distance to check against the area limit".into()),
            }
        }

        match req.role {
            CoSignRole::Responder => {
                let already_open = self.open_cases.contains(&req.case_id);
                if !already_open && self.open_cases.len() as u32 >= policy.max_open_cases {
                    return CoSignDecision::Refused(format!(
                        "max_open_cases limit reached ({}/{})",
                        self.open_cases.len(),
                        policy.max_open_cases
                    ));
                }
                let used_24h = self.rolling_24h_noshow_sats(req.now_secs);
                if !already_open && used_24h.saturating_add(req.noshow_sats) > policy.max_24h_noshow_sats {
                    return CoSignDecision::Refused(format!(
                        "24h no-show exposure cap exceeded ({} + {} > {} sats)",
                        used_24h, req.noshow_sats, policy.max_24h_noshow_sats
                    ));
                }
                if policy.min_offer_sats > 0 && req.offer_sats < policy.min_offer_sats {
                    return CoSignDecision::Refused(format!(
                        "offer {} sats below minimum {} sats",
                        req.offer_sats, policy.min_offer_sats
                    ));
                }
                // Opt-in 2FA runs ONLY at roster commit — never on Accept.
                if req.is_roster_commit
                    && !policy.twofa_tier.eq_ignore_ascii_case("none")
                    && !req.has_2fa_attestation
                {
                    return CoSignDecision::Refused(format!(
                        "2FA ({}) confirmation required at roster commit",
                        policy.twofa_tier
                    ));
                }
                self.record_open_case(&req.case_id, req.noshow_sats, req.now_secs);
                CoSignDecision::Approved
            }
            CoSignRole::Caller => {
                if req.caller_amount_sats > policy.max_amount_sats {
                    return CoSignDecision::Refused(format!(
                        "caller alert {} sats exceeds ceiling {} sats",
                        req.caller_amount_sats, policy.max_amount_sats
                    ));
                }
                CoSignDecision::Approved
            }
        }
    }
}

pub fn policy_path_from_env() -> Option<PathBuf> {
    if let Ok(p) = crate::config::var("BITAID_POLICY_FILE") {
        let trimmed = p.trim();
        if !trimmed.is_empty() {
            return Some(PathBuf::from(trimmed));
        }
    }
    std::env::var_os("HOME").map(|h| PathBuf::from(h).join(".bitaid-home").join("policy.json"))
}

pub fn load_policy(path: &Path) -> Option<HomePolicy> {
    let txt = std::fs::read_to_string(path).ok()?;
    serde_json::from_str::<HomePolicy>(&txt).ok()
}

pub fn load_policy_from_env() -> HomePolicy {
    policy_path_from_env()
        .and_then(|p| load_policy(&p))
        .unwrap_or_default()
}

fn parse_hhmm(s: &str) -> Option<u16> {
    let (h, m) = s.trim().split_once(':')?;
    let hh: u16 = h.parse().ok()?;
    let mm: u16 = m.parse().ok()?;
    if hh < 24 && mm < 60 {
        Some(hh * 60 + mm)
    } else {
        None
    }
}

pub fn in_active_hours(minute_of_day: u16, start: &str, end: &str) -> bool {
    let (Some(s), Some(e)) = (parse_hhmm(start), parse_hhmm(end)) else {
        return true;
    };
    if s <= e {
        minute_of_day >= s && minute_of_day <= e
    } else {
        // Overnight window (e.g. 22:00..06:00)
        minute_of_day >= s || minute_of_day <= e
    }
}

/// Tagged BIP-340 digest signed by an enrolled 2FA device key to approve Home Node roster
/// forfeiture co-signing for `(case_id, sha256(roster_raw))`.
pub fn twofa_cosign_digest(case_id: &[u8; 32], roster_raw: &[u8]) -> [u8; 32] {
    use bitcoin::hashes::{sha256, Hash};
    let roster_hash = sha256::Hash::hash(roster_raw).to_byte_array();
    let mut buf = [0u8; 64];
    buf[..32].copy_from_slice(case_id);
    buf[32..].copy_from_slice(&roster_hash);
    bitaid_core::hashes::tagged("Bitaid/2fa-cosign", &buf)
}

/// Verifies a signed 2FA roster approval against `policy.twofa_pubkey` when a 2FA tier is active.
/// Refuses non-independent keys (matching `phone_sender` or `core_pubkey_hex`) and missing enrollment
/// keys; returns `Ok(true)` only when a valid BIP-340 Schnorr signature matches the enrolled key.
pub fn verify_twofa_cosign_sig(
    policy: &HomePolicy,
    case_id: &[u8; 32],
    roster_raw: &[u8],
    sig_hex: Option<&str>,
    phone_sender: &str,
    core_pubkey_hex: &str,
) -> Result<bool, String> {
    if policy.twofa_tier.eq_ignore_ascii_case("none") {
        return Ok(false);
    }
    let pk_trim = policy.twofa_pubkey.trim();
    let twofa_xo = crate::wire::xonly(pk_trim).ok_or_else(|| {
        format!(
            "2FA tier '{}' active without valid enrolled twofa_pubkey in policy.json",
            policy.twofa_tier
        )
    })?;
    if pk_trim.eq_ignore_ascii_case(phone_sender.trim())
        || pk_trim.eq_ignore_ascii_case(core_pubkey_hex.trim())
    {
        return Err("2FA pubkey must be independent from paired phone and Home Node keys".into());
    }
    let Some(raw_sig_hex) = sig_hex.map(str::trim).filter(|s| !s.is_empty()) else {
        return Ok(false);
    };
    let Ok(sig_bytes) = hex::decode(raw_sig_hex) else {
        return Ok(false);
    };
    let Ok(sig) = bitcoin::secp256k1::schnorr::Signature::from_slice(&sig_bytes) else {
        return Ok(false);
    };
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let msg = bitcoin::secp256k1::Message::from_digest(twofa_cosign_digest(case_id, roster_raw));
    Ok(secp.verify_schnorr(&sig, &msg, &twofa_xo).is_ok())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn base_req(case_id: &str) -> CoSignRequest {
        CoSignRequest {
            case_id: case_id.to_string(),
            role: CoSignRole::Responder,
            noshow_sats: 100_000,
            offer_sats: 300_000,
            caller_amount_sats: 0,
            distance_km: Some(3.2),
            minute_of_day: 12 * 60,
            now_secs: 1_700_000_000,
            has_log_match: true,
            is_roster_commit: false,
            has_2fa_attestation: false,
        }
    }

    #[test]
    fn responder_caps_enforced_and_24h_window_expires() {
        let pol = HomePolicy {
            max_open_cases: 1,
            max_24h_noshow_sats: 150_000,
            area_radius_km: 10.0,
            ..Default::default()
        };
        let mut tr = PolicyTracker::new();
        assert_eq!(tr.evaluate(&pol, &base_req("case-1")), CoSignDecision::Approved);
        // Second concurrent case blocked by max_open_cases
        let d2 = tr.evaluate(&pol, &base_req("case-2"));
        assert!(matches!(d2, CoSignDecision::Refused(ref r) if r.contains("max_open_cases")));
        // Close case-1, but 24h cumulative exposure still blocks another 100k sats (100k + 100k > 150k)
        tr.close_case("case-1");
        let d3 = tr.evaluate(&pol, &base_req("case-2"));
        assert!(matches!(d3, CoSignDecision::Refused(ref r) if r.contains("24h no-show")));
        // 25 hours later, rolling window has expired -> approved
        let mut req_later = base_req("case-2");
        req_later.now_secs += 90_000;
        assert_eq!(tr.evaluate(&pol, &req_later), CoSignDecision::Approved);
    }

    #[test]
    fn twofa_never_blocks_accept_only_roster_commit() {
        let pol = HomePolicy {
            twofa_tier: "nfc".to_string(),
            ..Default::default()
        };
        let mut tr = PolicyTracker::new();
        let mut req = base_req("case-accept");
        req.is_roster_commit = false;
        req.has_2fa_attestation = false;
        assert_eq!(tr.evaluate(&pol, &req), CoSignDecision::Approved);

        let mut roster_req = base_req("case-accept");
        roster_req.is_roster_commit = true;
        roster_req.has_2fa_attestation = false;
        let refused = tr.evaluate(&pol, &roster_req);
        assert!(matches!(refused, CoSignDecision::Refused(ref r) if r.contains("2FA")));

        roster_req.has_2fa_attestation = true;
        assert_eq!(tr.evaluate(&pol, &roster_req), CoSignDecision::Approved);
    }

    #[test]
    fn overnight_hours_and_area_radius_checked() {
        assert!(in_active_hours(23 * 60, "22:00", "06:00"));
        assert!(in_active_hours(3 * 60, "22:00", "06:00"));
        assert!(!in_active_hours(14 * 60, "22:00", "06:00"));

        let pol = HomePolicy {
            area_radius_km: 5.0,
            ..Default::default()
        };
        let mut tr = PolicyTracker::new();
        let mut far = base_req("case-far");
        far.distance_km = Some(12.4);
        assert!(matches!(tr.evaluate(&pol, &far), CoSignDecision::Refused(ref r) if r.contains("area limit")));
        let mut unknown = far.clone();
        unknown.distance_km = None;
        assert!(matches!(tr.evaluate(&pol, &unknown), CoSignDecision::Refused(ref r) if r.contains("no distance")));
        unknown.distance_km = Some(f64::NAN);
        assert!(matches!(tr.evaluate(&pol, &unknown), CoSignDecision::Refused(_)));
    }

    #[test]
    fn caller_per_alert_ceiling_and_audit_line_format() {
        let pol = HomePolicy {
            max_amount_sats: 500_000,
            ..Default::default()
        };
        let mut tr = PolicyTracker::new();
        let mut req = base_req("abcdef1234567890");
        req.role = CoSignRole::Caller;
        req.caller_amount_sats = 750_000;
        let dec = tr.evaluate(&pol, &req);
        assert!(matches!(dec, CoSignDecision::Refused(_)));
        let line = dec.audit_line(&req.case_id, "caller alert");
        assert!(line.starts_with("co-sign refused: case=abcdef123456 reason="));
    }

    #[test]
    fn signed_2fa_cosign_verification_checks_key_independence_and_digest() {
        use bitcoin::secp256k1::{Keypair, Message, Secp256k1};
        let secp = Secp256k1::new();
        let kp_2fa = Keypair::from_seckey_slice(&secp, &[0x31; 32]).unwrap();
        let kp_other = Keypair::from_seckey_slice(&secp, &[0x32; 32]).unwrap();
        let twofa_hex = hex::encode(kp_2fa.x_only_public_key().0.serialize());
        let phone_hex = "aa".repeat(32);
        let core_hex = "bb".repeat(32);
        let cid = [0x44u8; 32];
        let roster = b"roster-v0-bytes";
        let sig = secp.sign_schnorr(
            &Message::from_digest(twofa_cosign_digest(&cid, roster)),
            &kp_2fa,
        );
        let sig_hex = hex::encode(sig.as_ref());

        // Active 2FA tier with no key enrolled errors cleanly (fails closed).
        let no_key = HomePolicy { twofa_tier: "nfc".into(), ..Default::default() };
        assert!(verify_twofa_cosign_sig(&no_key, &cid, roster, Some(&sig_hex), &phone_hex, &core_hex).is_err());

        // Enrolled key matching phone or core is refused.
        let phone_dup = HomePolicy { twofa_tier: "nfc".into(), twofa_pubkey: phone_hex.clone(), ..Default::default() };
        assert!(verify_twofa_cosign_sig(&phone_dup, &cid, roster, Some(&sig_hex), &phone_hex, &core_hex).is_err());
        let core_dup = HomePolicy { twofa_tier: "hww".into(), twofa_pubkey: core_hex.clone(), ..Default::default() };
        assert!(verify_twofa_cosign_sig(&core_dup, &cid, roster, Some(&sig_hex), &phone_hex, &core_hex).is_err());

        // Independent enrolled key rejects missing/wrong sig/tampered roster, accepts exact sig.
        let pol = HomePolicy { twofa_tier: "nfc".into(), twofa_pubkey: twofa_hex, ..Default::default() };
        assert!(!verify_twofa_cosign_sig(&pol, &cid, roster, None, &phone_hex, &core_hex).unwrap());
        let wrong_sig = hex::encode(secp.sign_schnorr(&Message::from_digest(twofa_cosign_digest(&cid, roster)), &kp_other).as_ref());
        assert!(!verify_twofa_cosign_sig(&pol, &cid, roster, Some(&wrong_sig), &phone_hex, &core_hex).unwrap());
        assert!(!verify_twofa_cosign_sig(&pol, &cid, b"tampered-roster", Some(&sig_hex), &phone_hex, &core_hex).unwrap());
        assert!(verify_twofa_cosign_sig(&pol, &cid, roster, Some(&sig_hex), &phone_hex, &core_hex).unwrap());
    }
}
