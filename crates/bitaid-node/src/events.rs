//! What a running role reports, for an app that drives it (M4): every log line, every check with its
//! verdict, the role's summary, and a fatal end. The binary prints these; an app also receives them
//! through the sink it sets, so its screen never shows a role "on duty" after the role has died.

use std::sync::mpsc::Sender;
use std::sync::Mutex;

#[derive(Clone, Debug, PartialEq)]
#[non_exhaustive]
pub enum Event {
    /// a line of the role's log
    Log { node: String, text: String },
    /// a check the role made, passed or failed, with its detail
    Check {
        node: String,
        what: String,
        ok: bool,
        detail: String,
    },
    /// the role finished: its checks passed and failed
    Summary {
        node: String,
        passed: u32,
        failed: u32,
    },
    /// the role stopped on a fault (a panic in its thread): whatever the app showed is no longer true
    Fatal { node: String, text: String },
    /// a non-fatal security or operational warning (e.g. Core distrusted; signing disabled while alerts stay active)
    Warning { node: String, text: String },
    /// a valid in-reach alert arrived; sent before sealed Place round-trip so the app can wake GPS
    AlertIncoming { node: String, case: String },
    /// an alert in the responder's cells passed its checks: the app shows it, and with
    /// `--ask-accept` the role waits for Accept or Decline
    Alert {
        node: String,
        case: String,
        cell: String,
        deposit: u64,
        reward: u64,
        bounty: u64,
        intervener_pct: u8,
        distance_m: Option<u32>,
        position_age_secs: Option<u64>,
        my_lat: Option<f64>,
        my_lon: Option<f64>,
        target_lat: Option<f64>,
        target_lon: Option<f64>,
        window_secs: u64,
    },
    /// an early approximate alert prompt was withdrawn (e.g. exact location failed commitment check)
    AlertWithdrawn { node: String, case: String },
    /// an alert matched the responder's `--auto-accept` policy and was accepted without prompting
    AutoAccepted {
        node: String,
        case: String,
        cell: String,
        max_distance_m: u32,
        deposit: u64,
        reward: u64,
        bounty: u64,
        intervener_pct: u8,
    },
    /// the exact location, opened the moment it arrives (§13): what the responder drives to
    Location {
        node: String,
        case: String,
        lat: f64,
        lon: f64,
    },
    /// with `--ask-vote`, the role waits for the attendee's ballot on this case until the commit window closes
    BallotDue {
        node: String,
        case: String,
        seats: usize,
        my_seat: usize,
        remaining_blocks: u32,
        remaining_secs: u64,
    },
    /// updated remaining blocks/seconds for an open ballot prompt as new blocks arrive
    BallotTick {
        node: String,
        case: String,
        remaining_blocks: u32,
        remaining_secs: u64,
    },
    /// the ballot commit window closed without a vote (or after the prompt ended)
    BallotClosed { node: String, case: String },
    /// the responder passed on an alert: the user declined, or its joining window closed before an
    /// accept (an accept tapped after this is too late, and the app must not show the case as joined)
    AlertPassed {
        node: String,
        case: String,
        timed_out: bool,
    },
    /// the caller's pool is ready: with `--ask-alert` the role waits for RaiseAlert
    ReadyToAlert { node: String },
    /// the caller's alert is live on the network, with the current count of confirmed responders
    CallerActive {
        node: String,
        case: String,
        responders: usize,
    },
    /// a sealed live update from the caller (triage poll, text note, audio hash, or duress)
    CallerUpdate {
        node: String,
        case: String,
        kind: String,
        body: String,
    },
    /// the responder has found the pool, posted its bond and now listens for alerts in these cells:
    /// what an app shows as on duty (before it, the node is still connecting)
    Listening {
        node: String,
        home: String,
        cells: usize,
    },
    /// the responder moved and re-subscribed to a new H3 cell set (updates count without clearing case state)
    ListeningCells {
        node: String,
        home: String,
        cells: usize,
    },
    /// seat ranking outcome for a responder who accepted an alert (§5.2):
    /// status is "pending", "seated", "standby", or "released"
    SeatStatus {
        node: String,
        case: String,
        status: String,
        detail: String,
    },
    /// a decrypted message from the coordination room (seated + standby; §5.2, PR #49)
    CoordMessage {
        node: String,
        case: String,
        sender: String,
        text: String,
    },
    /// a decrypted tactical event from the scene channel (seated + UnitMembers + caller; §5.2, PR #49)
    SceneMessage {
        node: String,
        case: String,
        sender: String,
        kind: String,
        body: String,
    },
    /// a seated unit registered a delegated `UnitMember` device on the scene channel (§5.2, PR #49)
    UnitMemberAdded {
        node: String,
        case: String,
        seat: String,
        member_device_key: String,
        role: String,
    },
    /// a closer standby unit is waiting: pre-confirmation (`confirmed == false`) offers one-tap
    /// timely release; post-confirmation (`confirmed == true`) offers `UnitMember` sub-hire (§5.2, PR #49)
    CloserStandby {
        node: String,
        case: String,
        standby_pubkey: String,
        eta_band: u8,
        confirmed: bool,
    },
    /// caller cancelled the alert with their normal PIN (§11.5, PR #50)
    CaseCancelled {
        node: String,
        case: String,
        at_height: u32,
        reason: String,
    },
    /// a seated unit is Q5-verified on scene (<= 150 m + accuracy; §11.5)
    SeatOnScene {
        node: String,
        case: String,
        seat: String,
        on_scene_count: usize,
    },
    /// a majority of on-scene seated units called "resolved", or caller resolved after arrival (§9, §11.5)
    SceneResolved {
        node: String,
        case: String,
        at_height: u32,
    },
    /// effective auto-accept policy actually active on the running responder node
    AutoAcceptPolicy {
        node: String,
        enabled: bool,
        max_distance_m: u64,
    },
    /// live BCAEN chunked upload progress for caller's recorded segments (§8)
    EvidenceUploadStatus {
        node: String,
        case: String,
        chunks_uploaded: usize,
        chunks_pending: usize,
        segments_uploaded: usize,
        merkle_root: String,
    },
    /// external Taproot bond contract needs funding from the user's own wallet (zero RPC hot wallet)
    BondNeedsFunding {
        node: String,
        address: String,
        sats: u64,
        fallback_height: u32,
        fallback_descriptor: String,
    },
    /// Active opt-in 2FA requires a tap/signature from YubiKey FIDO2, hardware wallet (`btc-message`),
    /// or spare-phone offline 2FA Signer Mode (`bip340`) (§B.4, PR #62).
    TwoFaSignRequired {
        node: String,
        case: String,
        kind: String,
        scheme: String,
        digest_hex: String,
        display_text: String,
        credential_id: Option<String>,
        rp_id: Option<String>,
        signer_request_json: Option<String>,
    },
}

static SINK: Mutex<Option<Sender<Event>>> = Mutex::new(None);

/// Where the events go, besides the console: set once by the app before it starts a role.
pub fn set_sink(tx: Sender<Event>) {
    APP.store(true, std::sync::atomic::Ordering::Release);
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = Some(tx);
}

/// Set for good once an app attaches a sink: a thread left over from an earlier role must not
/// exit the app's process after the sink is cleared.
static APP: std::sync::atomic::AtomicBool = std::sync::atomic::AtomicBool::new(false);

/// Whether an app has ever attached a sink in this process (the binary never does).
pub fn attached() -> bool {
    APP.load(std::sync::atomic::Ordering::Acquire)
}

/// Drops the app's sink: once the events already sent are read, its receiver ends. For an app to
/// learn a role has ended after its last event, not before it (review of M4 steps 3-5).
pub fn clear_sink() {
    *SINK.lock().unwrap_or_else(|e| e.into_inner()) = None;
}

/// Sends an event to the app's sink, if one is set (the binary sets none).
pub fn emit(e: Event) {
    if let Some(tx) = SINK.lock().unwrap_or_else(|e| e.into_inner()).as_ref() {
        let _ = tx.send(e);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn sink_receives() {
        let (tx, rx) = std::sync::mpsc::channel();
        set_sink(tx);
        emit(Event::Log {
            node: "n".into(),
            text: "hello".into(),
        });
        assert_eq!(
            rx.recv().unwrap(),
            Event::Log {
                node: "n".into(),
                text: "hello".into()
            }
        );
    }
}
