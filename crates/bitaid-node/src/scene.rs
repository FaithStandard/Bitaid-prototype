//! Coordination room, tactical scene channel, unit sub-hires (`UnitMember`), and sourced-evidence
//! provenance rules (Specification §5.2, §11.5 — PR #49).
//!
//! Two strictly separated channels, both hashed to BCAEN (neither ephemeral):
//!   1. **Coordination room (`coord_key`)**: shared by all valid bonded `Accept`s (seated + standby).
//!      Text-only (<= 280 B), rate-limited (1 msg / 3 s, burst 5, max 60 / case). Enables standby
//!      units to offer themselves for sub-hire or seat handoff without leaking tactical comms.
//!   2. **Tactical scene channel (`scene_key` / `case_key`)**: restricted to seated units, their
//!      delegated `UnitMember` devices (max 8 per seat, traffic charged to parent seat's bucket),
//!      and the caller. Carries live coarse positions, tactical button calls, fallback voice
//!      (<= 15 s, 1 / 20 s, seated + caller only), and the scene directory.

use bitaid_core::hashes::tagged;
use std::collections::{HashMap, HashSet};

/// Max plaintext byte length for coordination room and tactical text messages.
pub const COORD_TEXT_MAX_BYTES: usize = 280;
/// Minimum sustained interval between text posts per sender/seat bucket (seconds).
pub const COORD_MIN_INTERVAL_SECS: u64 = 3;
/// Token-bucket burst allowance for text posts.
pub const COORD_BURST: u32 = 5;
/// Hard cap on coordination/text posts per sender/seat per case.
pub const COORD_MAX_PER_CASE: u32 = 60;
/// Max voice clip duration on the tactical scene channel (seconds).
pub const VOICE_MAX_SECS: u16 = 15;
/// Max plaintext JSON+base64 byte length for a <= 15 s voice clip on the tactical scene channel.
pub const VOICE_MAX_BYTES: usize = 60_000;
/// Minimum interval between voice clips per seated unit / caller (seconds).
pub const VOICE_MIN_INTERVAL_SECS: u64 = 20;
/// Max plaintext JSON+base64 byte length for a downscaled JPEG still on the tactical scene channel.
pub const STILL_MAX_BYTES: usize = 60_000;
/// Minimum interval between stills per sender/seat bucket (seconds).
pub const STILL_MIN_INTERVAL_SECS: u64 = 15;
/// Hard cap on stills per sender/seat per case.
pub const STILL_MAX_PER_CASE: u32 = 20;
/// Minimum interval between signed `"pos"` updates per seat bucket (seconds).
pub const POS_MIN_INTERVAL_SECS: u64 = 8;
/// Hard cap on signed `"pos"` updates per seat per case (1 hour at 10 s).
pub const POS_MAX_PER_CASE: u32 = 360;
/// Max delegated `UnitMember` devices a single seated unit may add per case.
pub const MAX_UNIT_MEMBERS_PER_SEAT: usize = 8;
/// Hard cap on client-reported GPS accuracy (metres) used in Q5 speed and on-scene radius checks.
/// Fixes worse than this are rejected from on-scene status so a client cannot claim `accuracy_m = 1e6`.
/// Maximum horizontal GPS accuracy radius accepted for automatic Q5 arrival checks (metres).
pub const MAX_POS_ACCURACY_M: f32 = 100.0;
/// Maximum allowed clock skew (seconds) between a fix's self-reported `at_secs` and node receive time.
pub const MAX_POS_CLOCK_SKEW_SECS: u64 = 30;

/// Priority short tactical button calls on the scene channel (§5.2).
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SceneCall {
    Hold,
    Clear,
    Contact,
    Bang,
    Taser,
    Shots,
    Challenge,
    Assign,
    Resolved,
}

impl SceneCall {
    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_ascii_lowercase().as_str() {
            "hold" => Some(Self::Hold),
            "clear" => Some(Self::Clear),
            "contact" => Some(Self::Contact),
            "bang" => Some(Self::Bang),
            "taser" => Some(Self::Taser),
            "shots" => Some(Self::Shots),
            "challenge" => Some(Self::Challenge),
            "assign" => Some(Self::Assign),
            "resolved" => Some(Self::Resolved),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Hold => "hold",
            Self::Clear => "clear",
            Self::Contact => "contact",
            Self::Bang => "bang",
            Self::Taser => "taser",
            Self::Shots => "shots",
            Self::Challenge => "challenge",
            Self::Assign => "assign",
            Self::Resolved => "resolved",
        }
    }

    /// Safety-critical calls delivered ahead of normal traffic (§5.2).
    pub fn is_priority(self) -> bool {
        matches!(
            self,
            Self::Hold | Self::Challenge | Self::Shots | Self::Bang | Self::Taser
        )
    }
}

/// Encrypts a coordination-room or tactical-scene payload with a 32-byte symmetric channel key
/// (`coord_key` or `scene_key`), binding `case_id/channel_tag` as AAD and prefixing a random
/// 12-byte nonce. Returns hex-encoded `nonce || ciphertext`.
pub fn seal_channel(key: &[u8; 32], case_id: &str, channel_tag: &str, plaintext: &[u8]) -> String {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let nonce_bytes: [u8; 12] = rand::random();
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = format!("{case_id}/{channel_tag}");
    let ct = cipher
        .encrypt(
            Nonce::from_slice(&nonce_bytes),
            Payload {
                msg: plaintext,
                aad: aad.as_bytes(),
            },
        )
        .expect("chacha20poly1305 encrypt");
    let mut out = Vec::with_capacity(12 + ct.len());
    out.extend_from_slice(&nonce_bytes);
    out.extend_from_slice(&ct);
    hex::encode(out)
}

/// Decrypts a hex-encoded `nonce || ciphertext` produced by `seal_channel`.
pub fn open_channel(
    key: &[u8; 32],
    case_id: &str,
    channel_tag: &str,
    hex_ct: &str,
) -> Option<Vec<u8>> {
    use chacha20poly1305::aead::{Aead, KeyInit, Payload};
    use chacha20poly1305::{ChaCha20Poly1305, Nonce};
    let raw = hex::decode(hex_ct).ok()?;
    if raw.len() < 12 + 16 {
        return None;
    }
    let cipher = ChaCha20Poly1305::new(key.into());
    let aad = format!("{case_id}/{channel_tag}");
    cipher
        .decrypt(
            Nonce::from_slice(&raw[..12]),
            Payload {
                msg: &raw[12..],
                aad: aad.as_bytes(),
            },
        )
        .ok()
}

/// Deterministic BCAEN transcript hash for either the coordination room (`"coord"`) or the
/// tactical scene channel (`"scene"`).
pub fn transcript_hash(
    channel_tag: &str,
    case_id: &str,
    entries: &[(u64, &str, &[u8])],
) -> [u8; 32] {
    let mut buf = Vec::new();
    buf.extend_from_slice(channel_tag.as_bytes());
    buf.push(0);
    buf.extend_from_slice(case_id.as_bytes());
    buf.push(0);
    for (seq, sender, payload) in entries {
        buf.extend_from_slice(&seq.to_le_bytes());
        buf.extend_from_slice(&(sender.len() as u32).to_le_bytes());
        buf.extend_from_slice(sender.as_bytes());
        buf.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        buf.extend_from_slice(payload);
    }
    tagged("Bitaid/transcript", &buf)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct UnitMemberRecord {
    pub seat_key: String,
    pub member_device_key: String,
    pub note_hash: String,
    pub role: String,
    /// Monotonic archivist/scene-channel receipt sequence number (never self-reported height).
    pub receipt_seq: u64,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum RegisterMemberResult {
    Registered,
    DuplicateSameSeat,
    SeatCapExceeded,
    /// Device was already registered to another seat in this case: attributed to neither & flagged.
    SeatConflict,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum FootageAttribution {
    /// Own seat device or delegated `UnitMember` whose delegation note preceded upload and was
    /// committed in the footage manifest: counts for Q1 attendance and Q2/Q3.
    UnitFootage,
    /// Footage filmed/uploaded before delegation, missing note commitment, or explicitly declared
    /// as third-party sourced evidence: never proves Q1, may earn Q2 documentation credit.
    SourcedOnly,
    /// Device was claimed by two different seats in this case: attributed to neither & flagged.
    Conflicted,
}

/// Per-case registry of delegated `UnitMember` devices (§5.2, PR #49).
#[derive(Clone, Debug, Default)]
pub struct UnitMemberRegistry {
    by_seat: HashMap<String, Vec<UnitMemberRecord>>,
    by_device: HashMap<String, String>,
    conflicted_devices: HashSet<String>,
}

impl UnitMemberRegistry {
    pub fn register(
        &mut self,
        seat_key: &str,
        member_device_key: &str,
        note_hash: &str,
        role: &str,
        receipt_seq: u64,
    ) -> RegisterMemberResult {
        if self.conflicted_devices.contains(member_device_key) {
            return RegisterMemberResult::SeatConflict;
        }
        if let Some(existing_seat) = self.by_device.get(member_device_key) {
            if existing_seat == seat_key {
                return RegisterMemberResult::DuplicateSameSeat;
            }
            // One device, one seat per case: conflict revokes attribution from both seats.
            let prev = existing_seat.clone();
            self.by_device.remove(member_device_key);
            if let Some(list) = self.by_seat.get_mut(&prev) {
                list.retain(|r| r.member_device_key != member_device_key);
            }
            self.conflicted_devices
                .insert(member_device_key.to_string());
            return RegisterMemberResult::SeatConflict;
        }
        let list = self.by_seat.entry(seat_key.to_string()).or_default();
        if list.len() >= MAX_UNIT_MEMBERS_PER_SEAT {
            return RegisterMemberResult::SeatCapExceeded;
        }
        list.push(UnitMemberRecord {
            seat_key: seat_key.to_string(),
            member_device_key: member_device_key.to_string(),
            note_hash: note_hash.to_string(),
            role: role.to_string(),
            receipt_seq,
        });
        self.by_device
            .insert(member_device_key.to_string(), seat_key.to_string());
        RegisterMemberResult::Registered
    }

    /// Returns the parent seat key for `device_key` if delegated (and not conflicted).
    pub fn parent_seat(&self, device_key: &str) -> Option<&str> {
        if self.conflicted_devices.contains(device_key) {
            return None;
        }
        self.by_device.get(device_key).map(|s| s.as_str())
    }

    pub fn is_conflicted(&self, device_key: &str) -> bool {
        self.conflicted_devices.contains(device_key)
    }

    /// Determines whether an evidence upload from `uploader_key` counts as `UnitFootage`,
    /// `SourcedOnly`, or `Conflicted` under PR #49 (§5.2, §11.5).
    pub fn classify_evidence(
        &self,
        seat_key: &str,
        uploader_key: &str,
        source_declaration: Option<&str>,
        unit_member_note_hash: Option<&str>,
        upload_receipt_seq: u64,
    ) -> FootageAttribution {
        if self.conflicted_devices.contains(uploader_key) {
            return FootageAttribution::Conflicted;
        }
        if source_declaration.is_some() {
            return FootageAttribution::SourcedOnly;
        }
        if uploader_key == seat_key {
            return FootageAttribution::UnitFootage;
        }
        let Some(rec) = self
            .by_seat
            .get(seat_key)
            .and_then(|list| list.iter().find(|r| r.member_device_key == uploader_key))
        else {
            return FootageAttribution::SourcedOnly;
        };
        // Delegation must precede footage upload (by archivist receipt order) and the footage
        // manifest must commit to the UnitMember note hash.
        if unit_member_note_hash == Some(rec.note_hash.as_str())
            && rec.receipt_seq < upload_receipt_seq
        {
            FootageAttribution::UnitFootage
        } else {
            FootageAttribution::SourcedOnly
        }
    }
}

#[derive(Clone, Debug)]
struct SenderBucket {
    tokens: f64,
    last_ts: u64,
    total_posts: u32,
    last_voice_ts: Option<u64>,
    last_still_ts: Option<u64>,
    total_stills: u32,
    last_pos_ts: Option<u64>,
    total_pos: u32,
}

impl SenderBucket {
    fn new(now_ts: u64) -> Self {
        Self {
            tokens: COORD_BURST as f64,
            last_ts: now_ts,
            total_posts: 0,
            last_voice_ts: None,
            last_still_ts: None,
            total_stills: 0,
            last_pos_ts: None,
            total_pos: 0,
        }
    }

    fn take_text(&mut self, now_ts: u64) -> bool {
        if self.total_posts >= COORD_MAX_PER_CASE {
            return false;
        }
        let elapsed = now_ts.saturating_sub(self.last_ts) as f64;
        self.tokens =
            (self.tokens + elapsed / COORD_MIN_INTERVAL_SECS as f64).min(COORD_BURST as f64);
        self.last_ts = now_ts;
        if self.tokens < 1.0 {
            return false;
        }
        self.tokens -= 1.0;
        self.total_posts += 1;
        true
    }

    fn take_voice(&mut self, now_ts: u64) -> bool {
        if let Some(prev) = self.last_voice_ts {
            if now_ts.saturating_sub(prev) < VOICE_MIN_INTERVAL_SECS {
                return false;
            }
        }
        self.last_voice_ts = Some(now_ts);
        true
    }

    fn take_still(&mut self, now_ts: u64) -> bool {
        if self.total_stills >= STILL_MAX_PER_CASE {
            return false;
        }
        if let Some(prev) = self.last_still_ts {
            if now_ts.saturating_sub(prev) < STILL_MIN_INTERVAL_SECS {
                return false;
            }
        }
        self.last_still_ts = Some(now_ts);
        self.total_stills += 1;
        true
    }

    fn take_pos(&mut self, now_ts: u64) -> bool {
        if self.total_pos >= POS_MAX_PER_CASE {
            return false;
        }
        if let Some(prev) = self.last_pos_ts {
            if now_ts.saturating_sub(prev) < POS_MIN_INTERVAL_SECS {
                return false;
            }
        }
        self.last_pos_ts = Some(now_ts);
        self.total_pos += 1;
        true
    }
}

/// Relay and node-side enforcer for PR #49 coordination room & tactical scene channel limits.
/// Drops any message over size/rate limits, from unaccepted senders, or voice from standby units.
/// All `UnitMember` device traffic is charged to its parent seat's bucket.
#[derive(Clone, Debug, Default)]
pub struct ChannelRateLimiter {
    buckets: HashMap<String, SenderBucket>,
}

impl ChannelRateLimiter {
    /// Checks a coordination-room text post (`CoordPost`).
    /// `is_accepter` must be true only for senders with a valid signed `Accept` (or the caller).
    pub fn allow_coord_post(
        &mut self,
        sender: &str,
        is_accepter: bool,
        byte_len: usize,
        now_ts: u64,
    ) -> bool {
        if !is_accepter || byte_len == 0 || byte_len > COORD_TEXT_MAX_BYTES {
            return false;
        }
        let bucket = self
            .buckets
            .entry(sender.to_string())
            .or_insert_with(|| SenderBucket::new(now_ts));
        bucket.take_text(now_ts)
    }

    /// Checks a tactical scene channel event (`SceneEvent`).
    /// - `bucket_key` is the parent seat key for delegated `UnitMember` devices (so a seat cannot
    ///   multiply its quota by minting throwaway member keys), or `sender` for seats / caller.
    /// - `is_seated_or_caller` must be true for seated units, their registered `UnitMember`s, or
    ///   the caller; standby units are rejected.
    pub fn allow_scene_event(
        &mut self,
        bucket_key: &str,
        is_seated_or_caller: bool,
        kind: &str,
        byte_len: usize,
        voice_secs: u16,
        now_ts: u64,
    ) -> bool {
        if !is_seated_or_caller {
            return false;
        }
        if kind == "voice" {
            if voice_secs == 0
                || voice_secs > VOICE_MAX_SECS
                || byte_len == 0
                || byte_len > VOICE_MAX_BYTES
            {
                return false;
            }
            let bucket = self
                .buckets
                .entry(bucket_key.to_string())
                .or_insert_with(|| SenderBucket::new(now_ts));
            return bucket.take_voice(now_ts);
        }
        if kind == "still" {
            if byte_len == 0 || byte_len > STILL_MAX_BYTES {
                return false;
            }
            let bucket = self
                .buckets
                .entry(bucket_key.to_string())
                .or_insert_with(|| SenderBucket::new(now_ts));
            return bucket.take_still(now_ts);
        }
        if kind == "pos" {
            if byte_len == 0 || byte_len > COORD_TEXT_MAX_BYTES {
                return false;
            }
            let bucket = self
                .buckets
                .entry(bucket_key.to_string())
                .or_insert_with(|| SenderBucket::new(now_ts));
            return bucket.take_pos(now_ts);
        }
        // Priority tactical button calls (hold/challenge/shots/bang/taser) are small and bypass
        // text burst exhaustion, still capped at COORD_TEXT_MAX_BYTES.
        if SceneCall::parse(kind).is_some_and(|c| c.is_priority()) {
            return byte_len <= COORD_TEXT_MAX_BYTES;
        }
        if byte_len > COORD_TEXT_MAX_BYTES {
            return false;
        }
        let bucket = self
            .buckets
            .entry(bucket_key.to_string())
            .or_insert_with(|| SenderBucket::new(now_ts));
        bucket.take_text(now_ts)
    }
}

/// A signed coarse position update on the tactical scene channel (§5.2, §11.5, PR #50).
#[derive(Clone, Copy, Debug, PartialEq)]
pub struct SignedPos {
    pub lat: f64,
    pub lon: f64,
    pub accuracy_m: f32,
    pub at_secs: u64,
}

/// Deterministic Q5 maximum plausible travel speed per stated mode (m/s; §11.5, PR #50).
/// Tracks exceeding this speed between consecutive signed positions (beyond GPS accuracy margin)
/// are flagged as a false location under Q5.
pub fn max_speed_mps(mode: crate::seat_rank::TravelMode) -> f64 {
    match mode {
        crate::seat_rank::TravelMode::Walk => 2.5,
        crate::seat_rank::TravelMode::Bike => 8.0,
        crate::seat_rank::TravelMode::Car => 40.0,
    }
}

/// Great-circle distance in metres between two WGS-84 coordinates.
pub fn haversine_m(lat1: f64, lon1: f64, lat2: f64, lon2: f64) -> f64 {
    const R: f64 = 6_371_000.0;
    let d_lat = (lat2 - lat1).to_radians();
    let d_lon = (lon2 - lon1).to_radians();
    let a = (d_lat / 2.0).sin().powi(2)
        + lat1.to_radians().cos() * lat2.to_radians().cos() * (d_lon / 2.0).sin().powi(2);
    2.0 * R * a.sqrt().atan2((1.0 - a).max(0.0).sqrt())
}

#[derive(Clone, Copy, Debug, PartialEq)]
pub enum PosTrackVerdict {
    /// Physically plausible track closing on the alert point or already on scene: eligible for
    /// arrival-bounty cancellation split (§11.5, PR #50).
    EnRouteOrPresent,
    /// No closing movement toward the alert point (stationary or empty track).
    NotMoving,
    /// Consecutive signed positions exceeded the mode's max speed: false location claim under Q5.
    FalseLocation {
        segment_idx: usize,
        observed_mps: f64,
        limit_mps: f64,
    },
}

/// Deterministic verifier for a seated responder's signed en-route position track (§11.5, PR #50).
pub fn verify_position_track(
    mode: crate::seat_rank::TravelMode,
    alert_lat: f64,
    alert_lon: f64,
    track: &[SignedPos],
) -> PosTrackVerdict {
    if track.is_empty() {
        return PosTrackVerdict::NotMoving;
    }
    let limit = max_speed_mps(mode);
    for (idx, win) in track.windows(2).enumerate() {
        let (a, b) = (win[0], win[1]);
        let dt = b.at_secs.saturating_sub(a.at_secs).max(1) as f64;
        let dist = haversine_m(a.lat, a.lon, b.lat, b.lon);
        let acc_a = if a.accuracy_m.is_finite() {
            a.accuracy_m.clamp(0.0, MAX_POS_ACCURACY_M)
        } else {
            MAX_POS_ACCURACY_M
        };
        let acc_b = if b.accuracy_m.is_finite() {
            b.accuracy_m.clamp(0.0, MAX_POS_ACCURACY_M)
        } else {
            MAX_POS_ACCURACY_M
        };
        let tol = (acc_a + acc_b) as f64 + 25.0;
        let net_dist = (dist - tol).max(0.0);
        let speed = net_dist / dt;
        if speed > limit {
            return PosTrackVerdict::FalseLocation {
                segment_idx: idx,
                observed_mps: speed,
                limit_mps: limit,
            };
        }
    }
    // On scene if any plausible fix with acceptable accuracy (<= 100 m) is within 150 m
    // (never add self-reported accuracy to the arrival radius).
    if track.iter().any(|p| {
        p.accuracy_m.is_finite()
            && p.accuracy_m >= 0.0
            && p.accuracy_m <= MAX_POS_ACCURACY_M
            && haversine_m(p.lat, p.lon, alert_lat, alert_lon) <= 150.0
    }) {
        return PosTrackVerdict::EnRouteOrPresent;
    }
    // En route if distance to alert point closed by at least 30 m between first and last fix.
    if track.len() >= 2 {
        let d0 = haversine_m(track[0].lat, track[0].lon, alert_lat, alert_lon);
        let d1 = haversine_m(
            track[track.len() - 1].lat,
            track[track.len() - 1].lon,
            alert_lat,
            alert_lon,
        );
        if d0 - d1 >= 30.0 {
            return PosTrackVerdict::EnRouteOrPresent;
        }
    }
    PosTrackVerdict::NotMoving
}

/// Tracks `"resolved"` calls on the scene channel (§11.5, PR #50).
/// Only seated units verified **on the scene** via their Q5 `verify_position_track` (`EnRouteOrPresent`
/// and within arrival radius `150 m + accuracy_m`) may vote `resolved`. Self-declared calls (`clear`,
/// `contact`) are UI-only and never grant on-scene status. On multi-seat cases (`total_seats >= 2`),
/// at least 2 seated units must be on scene before a majority can start the endpoint clock (blocks
/// an early arriver from forming a unilateral "majority of 1").
#[derive(Clone, Debug, Default)]
pub struct ResolvedTracker {
    total_seats: usize,
    seat_modes: HashMap<String, crate::seat_rank::TravelMode>,
    tracks: HashMap<String, Vec<SignedPos>>,
    on_scene_seats: HashSet<String>,
    resolved_votes: HashSet<String>,
    resolved_at: Option<u32>,
}

impl ResolvedTracker {
    pub fn set_total_seats(&mut self, n: usize) {
        self.total_seats = n;
    }

    /// Seeds a seat's stated travel mode and initial position from its signed `Msg::Accept`,
    /// anchoring the Q5 track so a first fix "already at the scene" must be reachable from where
    /// the responder accepted, and per-fix `mode` claims are ignored.
    pub fn seed_accept(
        &mut self,
        seat_key: &str,
        mode: crate::seat_rank::TravelMode,
        accept_pos: Option<SignedPos>,
    ) {
        self.seat_modes.entry(seat_key.to_string()).or_insert(mode);
        if let Some(p) = accept_pos {
            let track = self.tracks.entry(seat_key.to_string()).or_default();
            if track.is_empty() {
                track.push(p);
            }
        }
    }

    /// Feeds a signed `pos` update from `seat_key` received at `recv_ts` and updates its
    /// Q5-verified on-scene status:
    /// - rejects fixes with `accuracy_m > MAX_POS_ACCURACY_M` (50 m) or non-finite values;
    /// - rejects fixes with `|at_secs - recv_ts| > MAX_POS_CLOCK_SKEW_SECS` (30 s);
    /// - uses the travel mode from `seed_accept` (never per-fix mode).
    /// Returns `true` if the seat is verified on scene.
    pub fn record_position(
        &mut self,
        seat_key: &str,
        pos: SignedPos,
        recv_ts: u64,
        alert_lat: f64,
        alert_lon: f64,
    ) -> bool {
        if !pos.lat.is_finite()
            || !pos.lon.is_finite()
            || !pos.accuracy_m.is_finite()
            || pos.accuracy_m < 0.0
            || pos.accuracy_m > MAX_POS_ACCURACY_M
        {
            return false;
        }
        if pos.at_secs.abs_diff(recv_ts) > MAX_POS_CLOCK_SKEW_SECS {
            return false;
        }
        let mode = self
            .seat_modes
            .get(seat_key)
            .copied()
            .unwrap_or(crate::seat_rank::TravelMode::Walk);
        let track = self.tracks.entry(seat_key.to_string()).or_default();
        track.push(pos);
        match verify_position_track(mode, alert_lat, alert_lon, track) {
            PosTrackVerdict::EnRouteOrPresent => {
                let d = haversine_m(pos.lat, pos.lon, alert_lat, alert_lon);
                if d <= 150.0 {
                    self.on_scene_seats.insert(seat_key.to_string());
                    return true;
                }
                false
            }
            PosTrackVerdict::FalseLocation { .. } => {
                // Q5 speed violation revokes on-scene status and any prior resolved vote
                self.on_scene_seats.remove(seat_key);
                self.resolved_votes.remove(seat_key);
                false
            }
            PosTrackVerdict::NotMoving => false,
        }
    }

    /// Records a `"resolved"` call from `seat_key` at `height`. Ignores calls from units not yet
    /// verified on scene via Q5 position track. Returns `Some(start_height)` once a majority of
    /// on-scene seated units agree (requiring at least `min(2, total_seats)` units on scene).
    pub fn record_resolved(&mut self, seat_key: &str, height: u32) -> Option<u32> {
        if let Some(h) = self.resolved_at {
            return Some(h);
        }
        if !self.on_scene_seats.contains(seat_key) {
            return None;
        }
        self.resolved_votes.insert(seat_key.to_string());
        let min_on_scene = if self.total_seats >= 2 { 2 } else { 1 };
        if self.on_scene_seats.len() >= min_on_scene
            && 2 * self.resolved_votes.len() > self.on_scene_seats.len()
        {
            self.resolved_at = Some(height);
            return Some(height);
        }
        None
    }

    pub fn resolved_at(&self) -> Option<u32> {
        self.resolved_at
    }

    pub fn on_scene_count(&self) -> usize {
        self.on_scene_seats.len()
    }

    pub fn is_on_scene(&self, seat_key: &str) -> bool {
        self.on_scene_seats.contains(seat_key)
    }

    /// Marks `seat_key` as on scene from a verified `Msg::OnScene` attestation.
    /// Returns `true` if this seat was newly added.
    pub fn mark_on_scene(&mut self, seat_key: &str) -> bool {
        self.on_scene_seats.insert(seat_key.to_string())
    }

    /// Marks the case resolved at `height` (e.g. from an anchored `Msg::Resolve`).
    pub fn mark_resolved(&mut self, height: u32) -> u32 {
        match self.resolved_at {
            Some(h) => {
                let m = h.min(height);
                self.resolved_at = Some(m);
                m
            }
            None => {
                self.resolved_at = Some(height);
                height
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rate_limiter_enforces_size_burst_cap_and_parent_seat_bucket() {
        let mut rl = ChannelRateLimiter::default();
        // Unaccepted sender rejected
        assert!(!rl.allow_coord_post("stranger", false, 20, 1000));
        // Over 280 bytes rejected
        assert!(!rl.allow_coord_post("r1", true, COORD_TEXT_MAX_BYTES + 1, 1000));
        // Burst of 5 allowed at t=1000, 6th rejected
        for _ in 0..COORD_BURST {
            assert!(rl.allow_coord_post("r1", true, 40, 1000));
        }
        assert!(!rl.allow_coord_post("r1", true, 40, 1000));
        // Refills 1 token after 3 s
        assert!(rl.allow_coord_post("r1", true, 40, 1003));
        assert!(!rl.allow_coord_post("r1", true, 40, 1003));

        // UnitMember traffic charged to parent seat's bucket ("r1") cannot bypass burst!
        assert!(!rl.allow_scene_event("r1", true, "clear", 40, 0, 1003));
        // Priority safety call ("hold") still gets through even when text bucket is empty
        assert!(rl.allow_scene_event("r1", true, "hold", 16, 0, 1003));

        // Voice: standby rejected, >15 s or 0/oversized bytes rejected, 1 per 20 s for seated/caller
        assert!(!rl.allow_scene_event("standby", false, "voice", 12_000, 10, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", 12_000, VOICE_MAX_SECS + 1, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", 0, 12, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", VOICE_MAX_BYTES + 1, 12, 1000));
        assert!(rl.allow_scene_event("r2", true, "voice", 12_000, 12, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", 8_000, 5, 1019));
        assert!(rl.allow_scene_event("r2", true, "voice", 8_000, 5, 1020));

        // Hard 60-post per-case cap
        let mut rl2 = ChannelRateLimiter::default();
        for i in 0..COORD_MAX_PER_CASE {
            assert!(rl2.allow_coord_post("r3", true, 10, 1000 + (i as u64) * 5));
        }
        assert!(!rl2.allow_coord_post("r3", true, 10, 5000));
    }

    #[test]
    fn unit_member_enforces_cap_one_seat_and_receipt_order() {
        let mut reg = UnitMemberRegistry::default();
        // Register up to 8 members for seat1; 9th rejected
        for i in 0..MAX_UNIT_MEMBERS_PER_SEAT {
            assert_eq!(
                reg.register(
                    "seat1",
                    &format!("dev{i}"),
                    &format!("note{i}"),
                    "drone",
                    10 + i as u64
                ),
                RegisterMemberResult::Registered
            );
        }
        assert_eq!(
            reg.register("seat1", "dev_extra", "note_extra", "drone", 30),
            RegisterMemberResult::SeatCapExceeded
        );

        // Precedence + manifest commitment check
        assert_eq!(
            reg.classify_evidence("seat1", "dev0", None, Some("note0"), 50),
            FootageAttribution::UnitFootage
        );
        // Filmed/uploaded BEFORE delegation note -> SourcedOnly
        assert_eq!(
            reg.classify_evidence("seat1", "dev0", None, Some("note0"), 5),
            FootageAttribution::SourcedOnly
        );
        // Missing/wrong note hash commitment -> SourcedOnly
        assert_eq!(
            reg.classify_evidence("seat1", "dev0", None, Some("wrong"), 50),
            FootageAttribution::SourcedOnly
        );
        // Explicit sourced declaration -> SourcedOnly even from seat itself
        assert_eq!(
            reg.classify_evidence("seat1", "seat1", Some("Shop CCTV 123 Main St"), None, 50),
            FootageAttribution::SourcedOnly
        );

        // One device, one seat per case: second seat claiming dev0 conflicts both
        assert_eq!(
            reg.register("seat2", "dev0", "note_s2", "recruit", 60),
            RegisterMemberResult::SeatConflict
        );
        assert!(reg.is_conflicted("dev0"));
        assert_eq!(reg.parent_seat("dev0"), None);
        assert_eq!(
            reg.classify_evidence("seat1", "dev0", None, Some("note0"), 70),
            FootageAttribution::Conflicted
        );
    }

    #[test]
    fn transcript_hash_is_deterministic_and_channel_separated() {
        let entries = vec![(1u64, "r1", b"2 min away on bike".as_slice())];
        let h_coord = transcript_hash("coord", "case1", &entries);
        let h_coord2 = transcript_hash("coord", "case1", &entries);
        let h_scene = transcript_hash("scene", "case1", &entries);
        assert_eq!(h_coord, h_coord2);
        assert_ne!(h_coord, h_scene);
    }

    #[test]
    fn channel_seal_open_roundtrips_and_rejects_wrong_channel_or_key() {
        let k_coord = [7u8; 32];
        let k_scene = [9u8; 32];
        let ct = seal_channel(&k_coord, "case42", "coord", b"2 min away on bike");
        assert_eq!(
            open_channel(&k_coord, "case42", "coord", &ct).as_deref(),
            Some(b"2 min away on bike".as_slice())
        );
        // Cross-channel AAD mismatch fails
        assert_eq!(open_channel(&k_coord, "case42", "scene", &ct), None);
        // Wrong key fails
        assert_eq!(open_channel(&k_scene, "case42", "coord", &ct), None);
    }

    #[test]
    fn q5_position_track_enforces_mode_speed_and_closing_motion() {
        use crate::seat_rank::TravelMode;
        let alert = (13.6920, -89.2170);
        // Walking responder moving ~40 m closer in 25 s (~1.6 m/s <= 2.5 m/s) -> EnRouteOrPresent
        let walk_ok = vec![
            SignedPos {
                lat: 13.6960,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000,
            },
            SignedPos {
                lat: 13.6956,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1025,
            },
        ];
        assert_eq!(
            verify_position_track(TravelMode::Walk, alert.0, alert.1, &walk_ok),
            PosTrackVerdict::EnRouteOrPresent
        );

        // Spoofed walker teleporting 300 m in 10 s (~25 m/s > 2.5 m/s) -> FalseLocation (Q5)
        let walk_spoof = vec![
            SignedPos {
                lat: 13.6960,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000,
            },
            SignedPos {
                lat: 13.6933,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1010,
            },
        ];
        assert!(matches!(
            verify_position_track(TravelMode::Walk, alert.0, alert.1, &walk_spoof),
            PosTrackVerdict::FalseLocation { .. }
        ));

        // Same jump in a car (300 m / 10 s = 30 m/s <= 40 m/s) -> EnRouteOrPresent
        assert_eq!(
            verify_position_track(TravelMode::Car, alert.0, alert.1, &walk_spoof),
            PosTrackVerdict::EnRouteOrPresent
        );

        // Stationary couch-sitter 500 m away -> NotMoving
        let couch = vec![
            SignedPos {
                lat: 13.6965,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000,
            },
            SignedPos {
                lat: 13.6965,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1040,
            },
        ];
        assert_eq!(
            verify_position_track(TravelMode::Walk, alert.0, alert.1, &couch),
            PosTrackVerdict::NotMoving
        );
    }

    #[test]
    fn resolved_tracker_requires_majority_of_on_scene_seats_only() {
        use crate::seat_rank::TravelMode;
        let alert = (13.6920, -89.2170);
        let mut rt = ResolvedTracker::default();
        rt.set_total_seats(3);

        // Seat with no verified GPS fix cannot vote resolved
        assert_eq!(rt.record_resolved("seat_no_gps", 100), None);

        // Uncapped accuracy_m (1e6) is rejected even at the alert point
        rt.seed_accept("seat_bad_acc", TravelMode::Walk, None);
        assert!(!rt.record_position(
            "seat_bad_acc",
            SignedPos {
                lat: alert.0,
                lon: alert.1,
                accuracy_m: 1_000_000.0,
                at_secs: 1000
            },
            1000,
            alert.0,
            alert.1,
        ));

        // Clock-skewed timestamp (>30 s off receive time) is rejected
        rt.seed_accept("seat_skew", TravelMode::Walk, None);
        assert!(!rt.record_position(
            "seat_skew",
            SignedPos {
                lat: alert.0,
                lon: alert.1,
                accuracy_m: 10.0,
                at_secs: 1500
            },
            1000,
            alert.0,
            alert.1,
        ));

        // Seeded Accept anchor prevents teleporting 500 m to the scene on the first fix
        rt.seed_accept(
            "seat_spoof",
            TravelMode::Walk,
            Some(SignedPos {
                lat: 13.6965,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000,
            }),
        );
        assert!(!rt.record_position(
            "seat_spoof",
            SignedPos {
                lat: alert.0,
                lon: alert.1,
                accuracy_m: 10.0,
                at_secs: 1005
            },
            1005,
            alert.0,
            alert.1,
        ));
        assert_eq!(rt.record_resolved("seat_spoof", 101), None);

        // seat1 arrives legitimately on scene — but cannot unilaterally form a "majority of 1"
        rt.seed_accept("seat1", TravelMode::Walk, None);
        assert!(rt.record_position(
            "seat1",
            SignedPos {
                lat: 13.6921,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000
            },
            1000,
            alert.0,
            alert.1,
        ));
        assert_eq!(rt.record_resolved("seat1", 101), None);

        // seat2 arrives legitimately on scene (Car mode from Accept) -> 2 on scene, both agree
        rt.seed_accept(
            "seat2",
            TravelMode::Car,
            Some(SignedPos {
                lat: 13.6940,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1000,
            }),
        );
        assert!(rt.record_position(
            "seat2",
            SignedPos {
                lat: 13.6922,
                lon: -89.2170,
                accuracy_m: 10.0,
                at_secs: 1020
            },
            1020,
            alert.0,
            alert.1,
        ));
        assert_eq!(rt.record_resolved("seat2", 102), Some(102));
        assert_eq!(rt.resolved_at(), Some(102));
    }

    #[test]
    fn scene_still_enforces_size_interval_cap_and_role() {
        let mut rl = ChannelRateLimiter::default();
        // Standby cannot send stills on the tactical scene channel
        assert!(!rl.allow_scene_event("standby1", false, "still", 12_000, 0, 1000));
        // Empty or oversized stills are rejected
        assert!(!rl.allow_scene_event("caller1", true, "still", 0, 0, 1000));
        assert!(!rl.allow_scene_event("caller1", true, "still", STILL_MAX_BYTES + 1, 0, 1000));
        // Valid still succeeds; second within STILL_MIN_INTERVAL_SECS is rejected
        assert!(rl.allow_scene_event("caller1", true, "still", 24_000, 0, 1000));
        assert!(!rl.allow_scene_event(
            "caller1",
            true,
            "still",
            24_000,
            0,
            1000 + STILL_MIN_INTERVAL_SECS - 1
        ));
        assert!(rl.allow_scene_event(
            "caller1",
            true,
            "still",
            24_000,
            0,
            1000 + STILL_MIN_INTERVAL_SECS
        ));
        // Exhaust remaining cap up to STILL_MAX_PER_CASE
        let mut t = 1000 + STILL_MIN_INTERVAL_SECS;
        for _ in 2..STILL_MAX_PER_CASE {
            t += STILL_MIN_INTERVAL_SECS;
            assert!(rl.allow_scene_event("caller1", true, "still", 10_000, 0, t));
        }
        // Past STILL_MAX_PER_CASE is rejected even after waiting
        assert!(!rl.allow_scene_event("caller1", true, "still", 10_000, 0, t + 600));
    }

    #[test]
    fn scene_pos_has_own_bucket_and_does_not_starve_text() {
        let mut rl = ChannelRateLimiter::default();
        assert!(!rl.allow_scene_event("standby1", false, "pos", 64, 0, 1000));
        assert!(rl.allow_scene_event("seat1", true, "pos", 64, 0, 1000));
        // Second pos within POS_MIN_INTERVAL_SECS is rejected
        assert!(!rl.allow_scene_event(
            "seat1",
            true,
            "pos",
            64,
            0,
            1000 + POS_MIN_INTERVAL_SECS - 1
        ));
        // 70 pos updates (more than COORD_MAX_PER_CASE=60) all succeed at 10 s cadence
        let mut t = 1000;
        for _ in 1..70 {
            t += 10;
            assert!(rl.allow_scene_event("seat1", true, "pos", 64, 0, t));
        }
        // Text/tactical calls are still completely unstarved
        assert!(rl.allow_scene_event("seat1", true, "clear", 16, 0, t + 1));
    }
}
