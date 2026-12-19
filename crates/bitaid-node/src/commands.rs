//! What an app (M4) tells a running role: raise the alert, accept or decline an alert, vote, go off
//! duty. The binary sends none: its roles act on their flags as before. A role started with the
//! matching flag (`--ask-alert`, `--ask-accept`, `--ask-vote`) waits for the command instead.

use std::collections::HashMap;
use std::str::FromStr;
use std::sync::{Condvar, Mutex, OnceLock};
use std::time::{Duration, Instant};

#[derive(Clone, Debug, PartialEq)]
pub enum Command {
    /// the caller presses the alert, with the phone's position at that moment if it has one (the
    /// caller may have moved since the app opened)
    RaiseAlert { at: Option<(f64, f64)> },
    /// the responder takes the alert of this case
    Accept { case: String },
    /// the responder passes on it
    Decline { case: String },
    /// the attendee's ballot: the class it gives each seat in order, its own included (`I` intervened,
    /// `D` documented, `N` neither), one per seat; whether the outcome was achieved; whether it saw
    /// force misused. A ballot with the wrong number of seats is refused, and no ballot is cast
    Vote {
        case: String,
        classes: Vec<String>,
        achieved: bool,
        misuse: bool,
    },
    /// responder tapped "Release seat" before its deadline (§5.2), freeing the seat at 0 penalty
    ReleaseSeat { case: String, reason: String },
    /// stop listening for new alerts (a case already accepted runs to its end)
    OffDuty,
    /// live GPS position update while a responder is on duty (`at` is Unix epoch seconds)
    Position {
        lat: f64,
        lon: f64,
        accuracy_m: f32,
        at: u64,
        stationary_since_fix: bool,
    },
    /// caller one-tap triage poll answer, text note, audio hash, or duress signal
    CallerUpdate { kind: String, body: String },
    /// text post to the coordination room (seated + standby responders; <= 280 B; §5.2, PR #49)
    CoordPost { case: String, text: String },
    /// tactical scene channel button call (`hold`/`clear`/`contact`/`bang`/`taser`/`shots`/`challenge`/`assign`)
    SceneCall {
        case: String,
        call: String,
        detail: String,
    },
    /// downscaled camera still sent by caller on the tactical scene channel (`scene_key` only)
    SceneStill {
        case: String,
        camera: String,
        sha256: String,
        at_secs: u64,
        jpeg_b64: String,
    },
    /// short PTT voice clip (<= 15 s, <= 60 KB) on the tactical scene channel (`scene_key` only)
    SceneVoice {
        case: String,
        secs: u16,
        sha256: String,
        audio_b64: String,
    },
    /// finalized local 60 s recording segment queued for encrypted chunked BCAEN upload (§8)
    QueueEvidenceSegment {
        case: String,
        path: String,
        camera: String,
        sha256: String,
    },
    /// seated unit adding a standby/recruit/drone device to its seat mid-case (§5.2, PR #49)
    AddUnitMember {
        case: String,
        member_device_key: String,
        role: String,
    },
    /// caller normal-PIN cancellation ("I'm safe", §5.1 / §11.5, PR #50; never emitted on duress PIN)
    CancelAlert { case: String, reason: String },
    /// live update of responder auto-accept policy while on duty
    SetAutoAccept {
        enabled: bool,
        max_distance_m: u64,
        min_deposit: u64,
        min_reward: u64,
        min_bounty: u64,
    },
    /// seated responder manually claims arrival ("I'm here") with its current signed fix (§11.5)
    ClaimOnScene {
        case: String,
        lat: f64,
        lon: f64,
        accuracy_m: f32,
        at: u64,
    },
    /// User-supplied 2FA signature/assertion across YubiKey FIDO2, hardware wallet `btc-message`,
    /// or spare-phone `bip340` Signer Mode (§B.4, PR #62).
    TwoFaSignature {
        case: String,
        kind: String,
        sig_hex: String,
    },
    /// Enrol an independent opt-in 2FA key under `registry_case()` (§B.4, PR #62).
    EnrolTwoFa {
        scheme: String,
        twofa_pubkey: String,
        credential_id: Option<String>,
        rp_id: Option<String>,
        derivation_path: Option<String>,
        proof: String,
        cold_key: Option<String>,
    },
    /// Remove or replace the active opt-in 2FA key under `registry_case()` (§B.4, PR #62).
    RemoveTwoFa {
        new_scheme: Option<String>,
        new_twofa_pubkey: Option<String>,
        new_credential_id: Option<String>,
        new_rp_id: Option<String>,
        new_derivation_path: Option<String>,
        enrol_height: u32,
        auth: String,
        new_proof: Option<String>,
    },
}

static QUEUE: Mutex<Vec<Command>> = Mutex::new(Vec::new());
static READY: Condvar = Condvar::new();
/// Commands kept at most: an app that sends faster than a role takes loses the oldest, not memory.
const MAX_QUEUED: usize = 64;

fn queue() -> std::sync::MutexGuard<'static, Vec<Command>> {
    QUEUE.lock().unwrap_or_else(|e| e.into_inner())
}

/// The app sends a command; the role takes it when it reaches the point that waits for it.
pub fn send(c: Command) {
    let mut q = queue();
    if q.len() >= MAX_QUEUED {
        q.remove(0);
    }
    q.push(c);
    READY.notify_all();
}

static PAYOUT_OVERRIDES: OnceLock<Mutex<HashMap<String, String>>> = OnceLock::new();

fn payout_overrides() -> std::sync::MutexGuard<'static, HashMap<String, String>> {
    PAYOUT_OVERRIDES
        .get_or_init(|| Mutex::new(HashMap::new()))
        .lock()
        .unwrap_or_else(|e| e.into_inner())
}

/// Registers a reserved own-wallet payout address for `case` (or `""` as next-case fallback for
/// auto-accept) from the phone's `PayoutAddressQueue` (PR #56).
pub fn set_payout_address(case: String, address: String) {
    let addr = address.trim().to_string();
    let mut map = payout_overrides();
    if addr.is_empty() {
        map.remove(&case);
    } else {
        map.insert(case, addr);
    }
}

/// Consumes the reserved payout address for `case` (falling back to `""` wildcard if staged),
/// verifying it matches `expected_network` via `require_network` before converting to a Bitcoin
/// `ScriptBuf`. Returns `None` if absent, unparseable, or wrong network so a mainnet address can
/// never be pre-signed on signet/regtest (or vice versa) without ever blocking Accept.
pub fn take_payout_spk(
    case: &str,
    expected_network: bitcoin::Network,
) -> Option<bitcoin::ScriptBuf> {
    let addr = {
        let mut map = payout_overrides();
        map.remove(case).or_else(|| map.remove(""))
    }?;
    bitcoin::Address::from_str(&addr)
        .ok()?
        .require_network(expected_network)
        .ok()
        .map(|checked| checked.script_pubkey())
}

/// Drops every queued command: called when a role starts, so nothing left from an earlier role (an
/// OffDuty sent during a case, an answer that came after its prompt timed out) reaches the new one.
pub fn clear() {
    queue().clear();
    payout_overrides().clear();
}

/// Takes the first queued command that `want` accepts, waiting up to `timeout` for one.
pub fn take(timeout: Duration, want: impl Fn(&Command) -> bool) -> Option<Command> {
    let until = Instant::now() + timeout;
    let mut q = queue();
    loop {
        if let Some(i) = q.iter().position(&want) {
            return Some(q.remove(i));
        }
        let left = until.checked_duration_since(Instant::now())?;
        q = READY
            .wait_timeout(q, left)
            .unwrap_or_else(|e| e.into_inner())
            .0;
    }
}

/// Whether a command `want` accepts is queued, without taking it (OffDuty is looked at this way).
pub fn pending(want: impl Fn(&Command) -> bool) -> bool {
    queue().iter().any(want)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn take_waits_and_filters() {
        send(Command::Decline { case: "a".into() });
        let t = std::thread::spawn(|| {
            take(
                Duration::from_secs(5),
                |c| matches!(c, Command::Accept { case } if case == "b"),
            )
        });
        std::thread::sleep(Duration::from_millis(100));
        send(Command::Accept { case: "b".into() });
        assert_eq!(
            t.join().unwrap(),
            Some(Command::Accept { case: "b".into() })
        );
        assert!(pending(|c| matches!(c, Command::Decline { .. })));
        assert_eq!(
            take(Duration::from_millis(10), |c| matches!(
                c,
                Command::RaiseAlert { .. }
            )),
            None
        );
        clear();
        assert!(!pending(|_| true));
    }

    #[test]
    fn payout_override_exact_then_wildcard_and_invalid_rejected() {
        use bitcoin::hashes::Hash;
        let a_exact = bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([1u8; 20])),
            bitcoin::Network::Regtest,
        )
        .unwrap()
        .to_string();
        let a_wild = bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([2u8; 20])),
            bitcoin::Network::Regtest,
        )
        .unwrap()
        .to_string();
        let a_mainnet = bitcoin::Address::from_script(
            &bitcoin::ScriptBuf::new_p2wpkh(&bitcoin::WPubkeyHash::from_byte_array([3u8; 20])),
            bitcoin::Network::Bitcoin,
        )
        .unwrap()
        .to_string();
        set_payout_address("".into(), a_wild.clone());
        set_payout_address("case-payout-1".into(), a_exact.clone());
        let spk1 = take_payout_spk("case-payout-1", bitcoin::Network::Regtest)
            .expect("valid exact regtest address");
        assert!(spk1.is_p2wpkh());
        // Exact match consumed; second lookup falls back to wildcard
        let spk_wild = take_payout_spk("case-payout-2", bitcoin::Network::Regtest)
            .expect("valid wildcard regtest address");
        assert!(spk_wild.is_p2wpkh());
        assert_ne!(spk1, spk_wild);
        // Mainnet address MUST be refused on Regtest and Signet
        set_payout_address("case-payout-wrong-net".into(), a_mainnet.clone());
        assert_eq!(
            take_payout_spk("case-payout-wrong-net", bitcoin::Network::Regtest),
            None
        );
        set_payout_address("case-payout-wrong-net2".into(), a_mainnet);
        assert_eq!(
            take_payout_spk("case-payout-wrong-net2", bitcoin::Network::Signet),
            None
        );
        // Invalid address returns None (never blocks Accept)
        set_payout_address("case-payout-bad".into(), "not-a-bitcoin-address".into());
        assert_eq!(
            take_payout_spk("case-payout-bad", bitcoin::Network::Regtest),
            None
        );
    }
}
