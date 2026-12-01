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
/// Minimum interval between voice clips per seated unit / caller (seconds).
pub const VOICE_MIN_INTERVAL_SECS: u64 = 20;
/// Max delegated `UnitMember` devices a single seated unit may add per case.
pub const MAX_UNIT_MEMBERS_PER_SEAT: usize = 8;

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
        }
    }

    /// Safety-critical calls delivered ahead of normal traffic (§5.2).
    pub fn is_priority(self) -> bool {
        matches!(self, Self::Hold | Self::Challenge | Self::Shots | Self::Bang | Self::Taser)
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
            self.conflicted_devices.insert(member_device_key.to_string());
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
}

impl SenderBucket {
    fn new(now_ts: u64) -> Self {
        Self {
            tokens: COORD_BURST as f64,
            last_ts: now_ts,
            total_posts: 0,
            last_voice_ts: None,
        }
    }

    fn take_text(&mut self, now_ts: u64) -> bool {
        if self.total_posts >= COORD_MAX_PER_CASE {
            return false;
        }
        let elapsed = now_ts.saturating_sub(self.last_ts) as f64;
        self.tokens = (self.tokens + elapsed / COORD_MIN_INTERVAL_SECS as f64)
            .min(COORD_BURST as f64);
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
            if voice_secs == 0 || voice_secs > VOICE_MAX_SECS {
                return false;
            }
            let bucket = self
                .buckets
                .entry(bucket_key.to_string())
                .or_insert_with(|| SenderBucket::new(now_ts));
            return bucket.take_voice(now_ts);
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
        assert!(!rl.allow_scene_event("r1", true, "pos", 40, 0, 1003));
        // Priority safety call ("hold") still gets through even when text bucket is empty
        assert!(rl.allow_scene_event("r1", true, "hold", 16, 0, 1003));

        // Voice: standby rejected, >15 s rejected, 1 per 20 s for seated/caller
        assert!(!rl.allow_scene_event("standby", false, "voice", 0, 10, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", 0, VOICE_MAX_SECS + 1, 1000));
        assert!(rl.allow_scene_event("r2", true, "voice", 0, 12, 1000));
        assert!(!rl.allow_scene_event("r2", true, "voice", 0, 5, 1019));
        assert!(rl.allow_scene_event("r2", true, "voice", 0, 5, 1020));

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
                reg.register("seat1", &format!("dev{i}"), &format!("note{i}"), "drone", 10 + i as u64),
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
}
