//! The messages of Specification Appendix B.2.
//!
//! A message is CBOR, signed with the sender's identity key (BIP340) over
//! `tagged_hash("Bitaid/msg", body)`, and carries a version, the Bitcoin height at sending and the
//! sender's identity key. The signature travels with the bytes it signs, so any transport will do:
//! here it is carried in a Nostr event signed by the same key. Messages of a case after acceptance
//! are encrypted with the case key, which the caller hands each signer sealed to its identity
//! (ECDH + ChaCha20-Poly1305), so relays see only case tags and ciphertext.
use base64::{engine::general_purpose::STANDARD as B64, Engine};
use bitaid_core::hashes::tagged;
use bitaid_core::scripts::KeyPolicy;
use bitcoin::secp256k1::{
    ecdh::SharedSecret, schnorr, Keypair, Message, Parity, PublicKey, Secp256k1, SecretKey,
    XOnlyPublicKey,
};
use chacha20poly1305::aead::{Aead, KeyInit, Payload};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use serde::{Deserialize, Serialize};
use std::collections::HashSet;

pub const VERSION: u8 = 1;

pub type Hex32 = String;

/// Builds a [`KeyPolicy`] from a bond's primary scoped key and optional multi-device policy fields.
/// When `keys` is empty (legacy 1-of-1 wire messages), returns a single-key policy `[bond_scoped]`.
/// When non-empty, requires `keys[0]` to equal `bond_scoped`, all keys distinct, and `1 <= t <= n`.
pub fn bond_policy_from_fields(
    bond_scoped: &str,
    keys: &[String],
    threshold: Option<u8>,
) -> Option<KeyPolicy> {
    let primary = xonly(bond_scoped)?;
    if keys.is_empty() {
        if let Some(t) = threshold {
            if t != 1 {
                return None;
            }
        }
        return Some(KeyPolicy::single(primary));
    }
    let mut devices = Vec::with_capacity(keys.len());
    let mut seen = HashSet::with_capacity(keys.len());
    for k in keys {
        let x = xonly(k)?;
        if !seen.insert(x) {
            return None;
        }
        devices.push(x);
    }
    if devices[0] != primary {
        return None;
    }
    let t = threshold.map(usize::from).unwrap_or(devices.len());
    if t == 0 || t > devices.len() {
        return None;
    }
    Some(KeyPolicy::of(t, devices))
}

fn default_true() -> bool {
    true
}

fn default_twofa_scheme() -> String {
    "bip340".to_string()
}

/// What a caller commits to at registration (the template of §3): the pots, the split rule and the
/// bounds of the case. Its hash is committed in the registration and checked by every signer.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Template {
    /// deposit, reward, bounty in sats
    pub pots: [u64; 3],
    /// intervener share of the bounty in percent (the rest to documenters); default 70
    pub intervener_pct: u8,
    pub good_faith_pct: u8,
    pub max_signers: u8,
    /// seconds from the alert during which responders may accept
    pub joining_window: u32,
    /// blocks after the last ballot reveal before deemed consent (§9), and after each arbitration
    /// tier's commitment confirms before its verdict is final (§10.5); 288 (about 48 h) in production
    pub dispute_blocks: u32,
    /// first-instance arbitration fee per seat in sats; +25% per tier above (§10.5)
    pub arb_fee: u64,
    /// blocks after acceptance before the per-pot refunds are valid
    pub refund_delay: u32,
    /// account xpub from which the per-case refund address is derived (§3, no address reuse)
    pub refund_xpub: String,
    /// blocks from the confirmation of a seat's fee in which the seat must commit its vote, or its
    /// seat is forfeit (§10.4: 1,008 in production); a review seat counts from its draw
    pub commit_blocks: u32,
    /// blocks from the last commit in which the seats reveal; a missing reveal is charged as an
    /// incoherent vote (§10.4: 144 in production)
    pub reveal_blocks: u32,
    /// blocks after the final tier's commitment whose hash seeds the review draw (§10.3; in
    /// production the first block after the escalation window closes)
    #[serde(default)]
    pub review_delay: u32,
    /// review rate in percent for this case's draw, in place of the protocol's rates by value
    /// (§10.3). A test setting: production cases carry none
    #[serde(default)]
    pub review_pct: Option<u8>,
    /// minimum Labor Score required for seated responders (0 = open to all bonded; §3.2 / §5.2)
    #[serde(default)]
    pub min_labor_score: u32,
    /// if true (default), unfilled seats step down gracefully after the ranking window (§5.2)
    #[serde(default = "default_true")]
    pub stepdown_if_unfilled: bool,
    /// blocks after the incident transaction confirms before the case auto-resolves if neither
    /// an on-scene majority nor the caller (after arrival) resolves earlier (§9, PR #52).
    /// Zero means the commit window opens immediately at the incident block (legacy / regtest).
    #[serde(default)]
    pub endpoint_blocks: u32,
    /// Optional SP1 multi-package offer & split rules (§3.6, #69/#70).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub service_offer: Option<bitaid_core::packages::ServiceOffer>,
    /// Restricted seat classes (§5.2, PR #74): extra bars on a limited number of seats, filled first
    /// by rank among units meeting them; every other seat is open from broadcast. Empty = all open.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub seat_classes: Vec<SeatClass>,
    /// Pre-incident stall exit terms (§3.6), frozen at registration. `None` = no stall exit (gated off).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stall: Option<StallTerms>,
}

/// The §3.6 stall-exit terms a template freezes. Prototype values are fixed: two correction rounds and
/// a deadline of three joining windows plus two minutes. The commission is an explicit accepted quote
/// (0 in dev); whether it is economic against the bounty is checked when A is created.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct StallTerms {
    /// blocks from the intake's H0 for the caller's side to sign (`stall_live::SIGN_BLOCKS`)
    pub sign_blocks: u32,
}

/// One restricted seat class (§5.2). Bars are amounts only: a class can never name an insurer,
/// firm or key. A unit meeting a bar still competes on ordinary terms for the open seats.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct SeatClass {
    /// seats reserved for this class
    pub count: u8,
    /// minimum personal bond in sats (above the ordinary offer-linked minimum)
    #[serde(default)]
    pub min_bond_sats: u64,
    /// minimum Labor Score
    #[serde(default)]
    pub min_labor: u32,
    /// SP1 only: the service (package code) whose seats this class restricts (§3.6 Seats).
    /// Ordinary templates leave it empty.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub package: Option<u8>,
}

impl SeatClass {
    pub fn admits(&self, bond_sats: u64, labor_score: u32) -> bool {
        bond_sats >= self.min_bond_sats && labor_score >= self.min_labor
    }
}

/// Seats that must stay open from broadcast for a roster of `n` seats: max(1, ⌊n/4⌋) (§5.2).
pub fn min_open_seats(n: usize) -> usize {
    (n / 4).max(1)
}

impl Template {
    /// The protocol's bounds on a caller's template (review finding D-9): a template outside them is
    /// refused by every checker, so no caller can set a parameter that empties a mechanism. Production
    /// floors (BITAID_PRODUCTION=1) add the spec's windows and forbid a set review rate.
    pub fn check(&self) -> Result<(), String> {
        if let Some(t) = &self.stall {
            crate::stall_live::allowed(cfg!(test) || crate::chain::on_regtest())?;
            let want = crate::stall_live::sign_blocks();
            if t.sign_blocks != want {
                return Err(format!("sign_blocks must be {want}"));
            }
            if self.service_offer.is_some() || !self.seat_classes.is_empty() {
                return Err("the stall exit does not handle service packages or seat classes yet".into());
            }
        }
        let dust = bitaid_core::payouts::DUST;
        if self.pots.iter().any(|p| *p != 0 && *p < dust) {
            return Err(format!("a non-empty pot below {dust} sats"));
        }
        if self.pots.iter().all(|p| *p == 0) {
            return Err("no pot".into());
        }
        if self.intervener_pct > 100 || self.good_faith_pct > 100 {
            return Err("a share above 100%".into());
        }
        if !(1..=12).contains(&self.max_signers) {
            return Err(format!("{} signers (1 to 12)", self.max_signers));
        }
        if self.arb_fee < dust {
            return Err(format!("arbitration fee below {dust} sats"));
        }
        if self.dispute_blocks == 0 || self.commit_blocks == 0 || self.reveal_blocks == 0 {
            return Err("a window of zero blocks".into());
        }
        if self.review_pct.is_some_and(|p| p > 100) {
            return Err("review rate above 100%".into());
        }
        if (self.refund_delay as u64)
            <= 4 * (self.dispute_blocks as u64 + self.commit_blocks as u64 + self.reveal_blocks as u64)
                + self.endpoint_blocks as u64
        {
            return Err("refund delay too short for a dispute to finish before it".into());
        }
        if self.min_labor_score != 0 {
            return Err("min_labor_score customization is forbidden; pool enforces canonical ranking".into());
        }
        if !self.seat_classes.is_empty() {
            for (i, c) in self.seat_classes.iter().enumerate() {
                if c.min_bond_sats == 0 && c.min_labor == 0 {
                    return Err(format!("seat class {i} sets no bar"));
                }
            }
            if let Some(ref offer) = self.service_offer {
                // per-service classes: each names a funded package; per package and in total within the caps
                let mut pcs = Vec::with_capacity(self.seat_classes.len());
                for (i, c) in self.seat_classes.iter().enumerate() {
                    let code = c
                        .package
                        .and_then(bitaid_core::packages::PackageCode::from_u8)
                        .ok_or_else(|| format!("seat class {i} on an SP1 offer must name a package"))?;
                    pcs.push(bitaid_core::packages::PackageClass { package: code, count: c.count as usize });
                }
                bitaid_core::packages::check_package_classes(offer, &pcs)?;
            } else {
                if self.seat_classes.iter().any(|c| c.package.is_some()) {
                    return Err("a seat class names a package but the template has no service offer".into());
                }
                let n = self.max_signers as usize;
                let mut restricted = 0usize;
                for (i, c) in self.seat_classes.iter().enumerate() {
                    if c.count == 0 {
                        return Err(format!("seat class {i} reserves no seats"));
                    }
                    restricted += c.count as usize;
                }
                let cap = n.saturating_sub(min_open_seats(n));
                if restricted > cap {
                    return Err(format!(
                        "{restricted} restricted seats exceed the cap of {cap} for {n} seats (at least {} must stay open, §5.2)",
                        min_open_seats(n)
                    ));
                }
            }
        }
        if let Some(ref offer) = self.service_offer {
            offer.validate()?;
            if offer.caller_bounty != self.pots[2] || offer.caller_reward != self.pots[1] {
                return Err("SP1 service_offer caller pots do not match Template pots".into());
            }
            if offer.intervener_pct != self.intervener_pct
                || offer.good_faith_pct != self.good_faith_pct
            {
                return Err("SP1 service_offer percentages do not match Template".into());
            }
            if offer.max_seats > self.max_signers as usize {
                return Err("SP1 service_offer max_seats exceeds Template max_signers".into());
            }
            for layer in &offer.insurer_layers {
                if bitcoin::ScriptBuf::from_hex(&layer.refund_spk_hex).is_err() {
                    return Err(format!(
                        "SP1 insurer layer {} has invalid refund_spk_hex",
                        layer.layer_id
                    ));
                }
                for res in &layer.reservations {
                    if res.outpoint.parse::<bitcoin::OutPoint>().is_err() {
                        return Err(format!(
                            "SP1 insurer layer {} has invalid reservation outpoint {:?}",
                            layer.layer_id, res.outpoint
                        ));
                    }
                }
            }
        }
        if crate::production() {
            if self.dispute_blocks < 288 || self.commit_blocks < 1_008 || self.reveal_blocks < 144 {
                return Err("windows below the protocol's (288 / 1,008 / 144 blocks)".into());
            }
            if self.review_pct.is_some() {
                return Err("a review rate set by the caller".into());
            }
        }
        Ok(())
    }

    pub fn hash(&self) -> [u8; 32] {
        let mut b = Vec::new();
        ciborium::into_writer(self, &mut b).unwrap();
        tagged("Bitaid/template", &b)
    }
}

/// Unforgeable evidence that a previously seated responder committed a provable pre-signing
/// fault in `set_version`, allowing a pre-confirmation replacement roster to drop that seat
/// without a signed `Msg::Release`.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
#[serde(tag = "kind", rename_all = "snake_case")]
pub enum SigningFaultProof {
    BadPartial {
        seat: Hex32,
        set_version: u32,
        /// Base64-encoded signed `Msg::SigNonces` envelopes for all `1 + prev.seats.len()` signers.
        sig_nonces: Vec<String>,
        /// Base64-encoded signed `Msg::SigPartials` envelope from `seat`.
        sig_partial: String,
    },
    NonceEquivocation {
        seat: Hex32,
        set_version: u32,
        first: String,
        second: String,
    },
    PartialEquivocation {
        seat: Hex32,
        set_version: u32,
        first: String,
        second: String,
    },
    SilentTimeout {
        seat: Hex32,
        set_version: u32,
    },
}

impl SigningFaultProof {
    pub fn seat(&self) -> &str {
        match self {
            SigningFaultProof::BadPartial { seat, .. }
            | SigningFaultProof::NonceEquivocation { seat, .. }
            | SigningFaultProof::PartialEquivocation { seat, .. }
            | SigningFaultProof::SilentTimeout { seat, .. } => seat,
        }
    }
    pub fn set_version(&self) -> u32 {
        match self {
            SigningFaultProof::BadPartial { set_version, .. }
            | SigningFaultProof::NonceEquivocation { set_version, .. }
            | SigningFaultProof::PartialEquivocation { set_version, .. }
            | SigningFaultProof::SilentTimeout { set_version, .. } => *set_version,
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Class {
    Intervention,
    Documentation,
    None,
    /// attested on the scene (Q1) but no contracted action credited (Q2 false): no pay and no
    /// penalty (§11.5), and never a silent no-show. Appended last so older ballots still decode.
    Present,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Act {
    /// seat index of the responder (order of the roster)
    pub seat: u8,
    pub class: Class,
    /// pointer to the footage: blob hash and second
    pub footage: Option<(Hex32, u32)>,
}

/// How grave a responder's fault is, as the tables of §11.6–11.8 read it: what its bond forfeits.
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Severity {
    /// 25% of the bond (more if recurring, §11.8)
    Lapse,
    /// the whole bond and layer 0
    Misconduct,
    /// gross negligence (C2.1 Q6, panel-only): 100% of bond and layer 0, labor reset to 0, not excluded
    GrossNegligence,
    /// the whole bond and layer 0, and exclusion
    Bannable,
}

/// A finding that the responder at `seat` was at fault (use of force §11.6, harm to fellow responders
/// §11.7). `harmed`: the seat of a fellow responder it harmed, if any (repaid its loss first, §12).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Fault {
    pub seat: u8,
    pub severity: Severity,
    #[serde(default)]
    pub harmed: Option<u8>,
}

/// An itemised ballot (§9): every act its author saw, and whether the outcome was achieved.
#[derive(Clone, Debug, Default, Serialize, Deserialize, PartialEq)]
pub struct Ballot {
    pub acts: Vec<Act>,
    pub outcome_achieved: bool,
    /// the alert was a misuse (troll, fabricated): asks for the deposit to be seized
    pub misuse: bool,
    /// responders this ballot finds at fault; an attendee's finding never seizes, it starts a ruling
    #[serde(default)]
    pub faults: Vec<Fault>,
    /// Responders on whom Q4 fault is found (excessive/unjustified action; C2.1 Q4): triggers a
    /// bond fine (`bounty / (2 * signing_seats)`) instead of halving the bounty share (PR #63).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub q4_faults: Vec<u8>,
    /// SP1 per-package objective ballots (Specification §11.4.1, PR #69/#70). Empty for legacy cases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub package_ballots: Vec<bitaid_core::packages::PackageBallot>,
    /// R1-R3 disputed property item findings (Specification §5.1.1, PR #71/#72). Empty for non-property cases.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub disputed_items: Vec<bitaid_core::registry::DisputedItemFinding>,
}

impl Ballot {
    /// hash(ballot, salt, voter key) (§10.4): bound to the voter, so a seat cannot copy another's
    /// commitment and then its reveal.
    pub fn commitment(&self, salt: &[u8; 32], voter: &str) -> [u8; 32] {
        let mut b = Vec::new();
        ciborium::into_writer(self, &mut b).unwrap();
        b.extend_from_slice(salt);
        b.extend_from_slice(&h32(voter).unwrap_or_default());
        tagged("Bitaid/ballot", &b)
    }
}

/// Full public bond descriptor recorded on chain/log when a bond is re-locked (PR #60, B.1).
/// Allows verifiers to rebuild `bond_with(...)` and Taproot control blocks even after scoped-key or oracle rotation.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct RelockBondDesc {
    pub scoped_keys: Vec<Hex32>,
    pub scoped_threshold: usize,
    pub cold_key: Hex32,
    pub oracle_key: Hex32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub preferred_key: Hex32,
    pub fallback_height: u32,
}

/// Kind of Taproot output being withdrawn via cold/wallet + oracle PSBT (§2.1, §3.1, B.1).
#[derive(Clone, Copy, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub enum WithdrawKind {
    Bond,
    Funding,
}

/// One pending case forfeiture re-signed against the new bond outpoint during a re-lock (PR #60, B.1).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq)]
pub struct MovedForfeit {
    pub case_id: Hex32,
    pub tier: u32,
    pub sigs: Vec<String>,
}

fn is_false(b: &bool) -> bool {
    !*b
}

/// Signed clip timestamp record carried in `Msg::Evidence` so nodes derive Package 01 monitoring
/// intervals directly from signed clip times instead of hand-typed arbitrator seconds (§11.4.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct EvidenceClip {
    pub clip_id: Hex32,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub camera: String,
    /// Per-recording session identifier. Only clips sharing sender, camera, and stream_id may
    /// bridge an automatic file rollover (§11.4.1).
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub stream_id: String,
    /// True when this file started automatically after the previous segment on the same stream.
    #[serde(default, skip_serializing_if = "is_false")]
    pub auto_rollover: bool,
    pub start_secs: u64,
    pub end_secs: u64,
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub enum Msg {
    /// A service announcing itself: the oracle its attestation key, an archivist its Blossom URL.
    Announce {
        role: String,
        key: Hex32,
        url: String,
    },
    /// Caller, at registration.
    Registration {
        funding: String,
        funding_value: u64,
        wallet_key: Hex32,
        scoped_key: Hex32,
        /// the pool's co-signing key (in the funding script)
        oracle_key: Hex32,
        /// the pool's attestation key (outcomes are attested under it, never co-signed)
        #[serde(default)]
        attest_key: Hex32,
        /// The pool's preferred co-signing key (B.1 two doors); empty for a pool without one.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        preferred_key: Hex32,
        fallback_height: u32,
        template: Template,
        /// With a stall exit (§3.6): the coin its draw is anchored for and the committee drawn
        #[serde(default, skip_serializing_if = "Option::is_none")]
        stall: Option<crate::stall_live::StallReg>,
        /// wallet key's BIP340 signature over (scoped key, template hash, funding outpoint)
        wallet_sig: String,
    },
    /// Caller app, at panic.
    Alert {
        case_id: Hex32,
        /// H3 cell of the alert (resolution 8)
        cell: String,
        /// the signed registration the alert draws on (B.2), carried whole so a responder who was
        /// offline at registration can still check it
        registration: String,
        template: Template,
        pre_trigger: Hex32,
        /// the commitment to the exact location (`case::place_commitment`), revealed only to
        /// responders who accepted (Specification §13): the cell alone is broadcast
        #[serde(default)]
        place: String,
        /// Caller unix-epoch millisecond timestamp when the alert was sent (for latency diagnostics).
        #[serde(default)]
        sent_ms: u64,
    },
    /// Caller to one responder whose acceptance it checked: the exact location the alert committed
    /// to, sealed to that responder (latitude, longitude and the commitment's salt, as JSON)
    Place {
        case_id: Hex32,
        sealed: String,
    },
    /// Caller app, sending a one-tap triage poll answer, text note, audio hash, or duress signal
    /// sealed directly to a confirmed responder on the case.
    CallerUpdate {
        case_id: Hex32,
        kind: String,
        sealed: String,
    },
    /// Responder app, requesting the sealed coordinates before committing to accept (§14.1).
    LocationRequest {
        case_id: Hex32,
        bond: String,
        bond_scoped: Hex32,
        bond_cold: Hex32,
        bond_fallback: u32,
        /// Full scoped key list for multi-device policies (e.g. `[P_phone, P_home]`). Empty => 1-of-1 `[bond_scoped]`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bond_scoped_keys: Vec<Hex32>,
        /// Required signatures out of `bond_scoped_keys`. None => `bond_scoped_keys.len()` (or 1 if empty).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bond_scoped_threshold: Option<u8>,
    },
    /// Responder app, at acceptance.
    Accept {
        case_id: Hex32,
        /// MuSig2 key for the incident set (33-byte compressed, hex)
        musig_key: String,
        bond: String,
        /// the bond's scoped and cold keys and fallback height, so anyone can rebuild its script
        bond_scoped: Hex32,
        bond_cold: Hex32,
        bond_fallback: u32,
        /// Full scoped key list for multi-device policies (e.g. `[P_phone, P_home]`). Empty => 1-of-1 `[bond_scoped]`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bond_scoped_keys: Vec<Hex32>,
        /// Required signatures out of `bond_scoped_keys`. None => `bond_scoped_keys.len()` (or 1 if empty).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bond_scoped_threshold: Option<u8>,
        /// where this responder's shares are paid
        payout_spk: String,
        /// travel mode ("walk", "bike", "car"; default "walk") signed for deterministic ranking (§5.2)
        #[serde(default)]
        mode: String,
        /// claimed arrival ETA in seconds (coarse band is computed by verifiers, never trusted directly)
        #[serde(default)]
        claimed_eta_secs: u32,
        /// responder's stated position and GPS accuracy at acceptance
        #[serde(default)]
        lat: Option<f64>,
        #[serde(default)]
        lon: Option<f64>,
        #[serde(default)]
        accuracy_m: Option<f32>,
        /// SP1 service packages this responder offers to cover for this case (empty for legacy alerts).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        offered_packages: Vec<bitaid_core::packages::PackageCode>,
        /// In an alert with the unsigned-case exit (§3.6): the forfeitures of this bond, signed with the
        /// accept to an output the alert alone fixes, so they bind whether or not the caller ever signs.
        /// The same four, in the same order, that other alerts sign with the roster (`Forfeits`, tier 0).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        forfeits: Vec<String>,
        /// Opt-in 2FA signature/assertion (`bip340`, `fido2-es256`, `fido2-eddsa`, or `btc-message`) over `Bitaid/2fa` digest (`case_id || "accept" || sha256(msg_without_twofa_sig)`) (§B.4, PR #62).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        twofa_sig: Option<String>,
    },
    /// Seated responder explicitly releases its seat before its deadline (§5.2), freeing the seat
    /// for standby/late responders at zero bond penalty.
    Release {
        case_id: Hex32,
        reason: String,
        at_height: u32,
        seq: u32,
    },
    /// Caller's normal-PIN cancellation ("I'm safe", §5.1 / §11.5, PR #50).
    /// Pays the arrival bounty (`pot[2]`) equally to seated units en route (if no seated unit has
    /// arrived yet), returns outcome reward (`pot[1]`) and deposit (`pot[0]`) to the caller, and
    /// earns 0 Labor Score. If >=1 seated unit is already on scene, treated as a resolution (§11.5).
    /// Duress-PIN cancels NEVER emit `Msg::Cancel`.
    Cancel {
        case_id: Hex32,
        at_height: u32,
        reason: String,
    },
    /// Seated responder's chain-anchored Q5 on-scene arrival attestation (§11.5).
    /// Once anchored by any seated unit, a caller's "I'm safe" / `Msg::Cancel` cannot strip the
    /// outcome reward and is instead treated as case resolution opening the incident-report window.
    OnScene {
        case_id: Hex32,
        lat: f64,
        lon: f64,
        accuracy_m: f32,
        at_secs: u64,
    },
    /// Chain-anchored case resolution (§9, PR #52): sent by a seated unit on scene calling
    /// RESOLVED, or by the caller tapping "I'm safe" after >=1 seated unit is on scene.
    /// Opens the 24 h incident-report (ballot) commit window at the anchoring block.
    Resolve {
        case_id: Hex32,
        reason: String,
    },
    /// Caller, sealing the coordination room key (`coord_key`, strictly separate from the tactical
    /// scene/case key) to a responder with a valid Accept (seated or standby; §5.2, PR #49).
    CoordKey {
        case_id: Hex32,
        sealed: String,
    },
    /// Coordination room text post (<= 280 B plaintext, encrypted with `coord_key`, hashed to BCAEN;
    /// seated + standby responders only; §5.2, PR #49).
    CoordPost {
        case_id: Hex32,
        sealed: String,
        byte_len: u16,
    },
    /// Seated unit adding a device (standby responder, recruit, drone) to its seat mid-case
    /// (§5.2, PR #49). Max 8 per seat; seals the tactical `scene_key` to `member_device_key`.
    UnitMember {
        case_id: Hex32,
        seat_key: Hex32,
        member_device_key: Hex32,
        role: String,
        sealed_scene_key: String,
    },
    /// Tactical scene channel event (encrypted with `scene_key`/`case_key`; seated units, their
    /// `UnitMember` devices, and caller ONLY; §5.2, PR #49): button calls (`hold`, `clear`,
    /// `contact`, `bang`, `taser`, `shots`, `challenge`, `assign`), coarse positions (`pos`),
    /// directory (`dir`), or fallback voice (`voice`, <= 15 s).
    SceneEvent {
        case_id: Hex32,
        kind: String,
        sealed: String,
        byte_len: u16,
        #[serde(default)]
        voice_secs: u16,
    },
    /// Caller proposes one unused index of the pool's nonce batch per pot; each member that reserves
    /// them for this case answers with the nonce points (B.2 "Nonce assignment").
    NonceRequest {
        case_id: Hex32,
        indices: Vec<u32>,
    },
    NonceAssignment {
        case_id: Hex32,
        member: u16,
        indices: Vec<u32>,
        nonces: Vec<String>,
    },
    /// Caller, at the end of the joining window: the signing set, sealed case keys, the incident txid.
    Roster {
        case_id: Hex32,
        set_version: u32,
        /// identity keys of the signing responders, in seat order
        seats: Vec<Hex32>,
        musig_keys: Vec<String>,
        payout_spks: Vec<String>,
        oracle_nonces: Vec<String>,
        refund_height: u32,
        incident_txid: String,
        /// the case key sealed to each seat (hex), then to each pool member in member order, then to
        /// each archivist of the case
        sealed_keys: Vec<String>,
        /// identity keys of the case's archivists: they co-sign the seizure output's distribution (§12)
        archivists: Vec<Hex32>,
        /// the caller's pot key for this case (MuSig2), fresh per case: not its scoped key, which
        /// signs only the incident transaction (review finding 16)
        #[serde(default)]
        caller_musig: String,
        /// base64-encoded BIP340-signed `Msg::Release` envelopes of seats dropped in a
        /// pre-confirmation replacement roster, making the replacement self-contained against
        /// gossip reordering (§5.2, PR #48)
        #[serde(default)]
        dropped_releases: Vec<String>,
        /// Optional PR #64 split-pot slice count (`10` or `20`) and distinct per-slice oracle nonces
        /// for Reward and Bounty pots (never reusing the 3 top-level `oracle_nonces`).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        pot_slices: Option<u8>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        slice_nonces_reward: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        slice_nonces_bounty: Vec<String>,
        /// Full eligible responder candidate list considered at the joining cutoff (for pool-side
        /// deterministic ranking & `reserve_seats` verification; Commit 2/3).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        candidates: Vec<Hex32>,
        /// Same-`set_version` re-issue counter (0 = initial, 1..=2 after verified `RosterOmission`).
        #[serde(default)]
        reissue: u8,
        /// Provable pre-signing fault proofs permitting pre-confirmation removal without `Msg::Release`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        dropped_faults: Vec<SigningFaultProof>,
        /// Base64-encoded BIP340-signed `Msg::AcceptWitness` envelopes from designated pool members
        /// that this roster was built from (Addendum 1 & 2; unioned with direct pool views).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        witness_lists: Vec<String>,
        /// Hex-encoded 32-byte `roster_omission_digest` values of the signed `Msg::RosterOmission`
        /// envelopes answered by this re-issue. Required non-empty for `reissue >= 1`, empty for `reissue == 0`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        answered_omissions: Vec<Hex32>,
        /// the accept each seat was given for, by the hash of its signed bytes, in an alert with the
        /// unsigned-case exit: a seat may have signed others with the same key (§3.6)
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        accepts: Vec<Hex32>,
    },
    /// A pool member's confirmation that it checked a roster (every seat accepted with these keys and
    /// payout scripts, bonds on chain, refund height, its own reserved nonces) and will attest under it:
    /// `bound` binds the set, plus witness evidence for initial classed rosters. A responder signs only once
    /// a threshold of members has confirmed the exact set it is asked to sign.
    RosterAck {
        case_id: Hex32,
        set_version: u32,
        #[serde(default)]
        reissue: u8,
        bound: Hex32,
    },
    /// A pool member's signed list of eligible `Msg::Accept` senders that reached it before its own
    /// arrival cutoff for `(case_id, set_version)`. Refusal for omission requires a pool majority.
    AcceptWitness {
        case_id: Hex32,
        set_version: u32,
        witnessed: Vec<Hex32>,
        /// Separate §5.2 receipt cut. Some([]) attests no timely class candidates.
        /// Omitted for plain offers and replacements to preserve their wire encoding.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bar_hashes: Option<Vec<Hex32>>,
    },
    /// Pool member notice to the caller when a majority-witnessed eligible applicant was omitted
    /// from `Roster`, carrying the omitted signed `Msg::Accept` envelope(s) so the caller can re-issue.
    RosterOmission {
        case_id: Hex32,
        set_version: u32,
        reissue: u8,
        roster_digest: Hex32,
        missing: Vec<Hex32>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        missing_accepts: Vec<String>,
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        missing_witnesses: Vec<String>,
    },
    /// Every signer, round 1: nonces for every message of the set (encrypted with the case key).
    SigNonces {
        case_id: Hex32,
        set_version: u32,
        signer: u8,
        nonces: Vec<String>,
    },
    /// Every signer, round 2: partial signatures for every message of the set.
    SigPartials {
        case_id: Hex32,
        set_version: u32,
        signer: u8,
        partials: Vec<String>,
        /// a hash of the nonces this signer signed with, every signer's in order: views that differ
        /// mean a signer sent different nonces to different parties, and the log shows which
        #[serde(default)]
        seen: String,
    },
    /// Interactive MuSig2 cooperative close round 1 (PR #64, exact shared outputs in one tx).
    CoopCloseNonces {
        case_id: Hex32,
        set_version: u32,
        outs_hash: String,
        signer: u8,
        nonces: Vec<String>,
    },
    /// Interactive MuSig2 cooperative close round 2: partial signatures bound to `outs_hash`.
    CoopClosePartials {
        case_id: Hex32,
        set_version: u32,
        outs_hash: String,
        signer: u8,
        partials: Vec<String>,
        #[serde(default)]
        seen: String,
    },
    /// Caller asks the pool to co-sign the incident transaction once the set is complete: a FROST
    /// session per request; a member that commits but does not sign is replaced in the next session.
    /// Also used, after a case is final, for the oracle's half of a bond forfeiture or of the seizure
    /// output's distribution, which every member co-signs only if its own replay of the case calls for it.
    CosignRequest {
        case_id: Hex32,
        session: u32,
        tx: String,
        /// the input to co-sign
        input: u32,
        /// "preferred" asks for the pool's preferred key on a B.1 two-door output; empty = the
        /// ordinary co-signing key
        #[serde(default, skip_serializing_if = "String::is_empty")]
        door: String,
    },
    PoolCommit {
        case_id: Hex32,
        session: u32,
        member: u16,
        commitment: String,
    },
    PoolPackage {
        case_id: Hex32,
        session: u32,
        package: String,
    },
    PoolSigShare {
        case_id: Hex32,
        session: u32,
        member: u16,
        share: String,
    },
    /// Pool setup over the relays: key generation (FROST DKG) and one nonce batch (B.3).
    PoolHello {
        pool: String,
        member: u16,
        n: u16,
        t: u16,
    },
    PoolDkg1 {
        pool: String,
        member: u16,
        package: String,
        /// which of the pool's two keys ("" attestation, "cosign" co-signing)
        #[serde(default)]
        purpose: String,
    },
    /// One message per sender: the share for each other member, sealed to it.
    PoolDkg2 {
        pool: String,
        from: u16,
        sealed: Vec<(u16, String)>,
        #[serde(default)]
        purpose: String,
    },
    PoolNonceCommit {
        pool: String,
        commitments: String,
    },
    /// One message per sender: the share for each other member, sealed to it.
    PoolNonceShare {
        pool: String,
        from: u16,
        sealed: Vec<(u16, String)>,
    },
    PoolNonceStatus {
        pool: String,
        member: u16,
        bad: Vec<u16>,
    },
    /// A dealer's answer to complaints against it: the disputed shares, in the clear, one per member
    /// that complained (JSON `Shares`). Everyone checks them against the dealer's commitments; a dealer
    /// is disqualified only if it does not answer or its answer fails. Revealing a complainer's shares
    /// leaks nothing beyond what that complainer could already reveal itself.
    PoolNonceReveal {
        pool: String,
        dealer: u16,
        shares: Vec<String>,
    },
    PoolReady {
        pool: String,
        member: u16,
        key: Hex32,
        public: String,
        members: Vec<u16>,
        qualified: Vec<u16>,
        /// every member's identity, in the order of `members`, as this member ran the setup with
        /// them: a ready counts only from the identity it names for its own member
        #[serde(default)]
        ids: Vec<String>,
    },
    /// Caller, once the set is complete and the incident transaction confirmed.
    Incident {
        case_id: Hex32,
        txid: String,
    },
    /// Recorder, after upload: what was pinned and where (hash-before-upload, §8).
    Evidence {
        case_id: Hex32,
        blobs: Vec<(Hex32, u64)>,
        slice_roots: Vec<Hex32>,
        archivists: Vec<String>,
        /// If `Some`, declared third-party sourced evidence (CCTV, doorbell, bystander, aerial;
        /// never proves Q1, may earn Q2 documentation credit; §11.5, PR #49).
        #[serde(default)]
        source_declaration: Option<String>,
        /// When uploaded by a delegated `UnitMember` device, commits to the `Msg::UnitMember` note
        /// hash so archivist receipt order proves delegation preceded footage (§5.2, PR #49).
        #[serde(default)]
        unit_member_note_hash: Option<Hex32>,
        /// Signed clip intervals (Unix epoch seconds) for clip-derived monitoring (§11.4.1).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        clips: Vec<EvidenceClip>,
        /// What archives signed for these blobs, each with its key (`blossom::receipt_digest`; §3.6).
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        receipts: Vec<(Hex32, String)>,
    },
    /// Attendee, blind ballot commitment, then the reveal.
    BallotCommit {
        case_id: Hex32,
        commitment: Hex32,
    },
    BallotReveal {
        case_id: Hex32,
        ballot: Ballot,
        salt: Hex32,
    },
    /// A bonded party sends the case to arbitration (tier 1) or appeals to the next tier (§10.1, §10.5).
    Escalate {
        case_id: Hex32,
        tier: u32,
        reason: String,
        /// tier 1: the transaction that posts the case on the fee market (§10.6). A pointer only:
        /// the posting, its fee and its height are read from the chain.
        #[serde(default)]
        post: String,
    },
    /// An eligible arbitrator offers to take a seat, knowing only the fee, tier and case value (§10.2).
    SeatOffer {
        case_id: Hex32,
        tier: u32,
        bond: String,
        bond_scoped: Hex32,
        bond_cold: Hex32,
        bond_fallback: u32,
        /// Full scoped key list for multi-device policies (e.g. `[P_node, P_phone]`). Empty => 1-of-1 `[bond_scoped]`.
        #[serde(default, skip_serializing_if = "Vec::is_empty")]
        bond_scoped_keys: Vec<Hex32>,
        /// Required signatures out of `bond_scoped_keys`. None => `bond_scoped_keys.len()` (or 1 if empty).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        bond_scoped_threshold: Option<u8>,
        bond_value: u64,
        payout_spk: String,
        /// Opt-in 2FA signature/assertion (`bip340`, `fido2-es256`, `fido2-eddsa`, or `btc-message`) over `Bitaid/2fa` digest (`case_id || "seat" || sha256(msg_without_twofa_sig)`) (§B.4, PR #62).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        twofa_sig: Option<String>,
    },
    /// The escalating party, after a block mined once offers closed: the offers considered, the block,
    /// the seats it draws, and the case key sealed to each seated arbitrator.
    Seated {
        case_id: Hex32,
        tier: u32,
        height: u32,
        block_hash: Hex32,
        offers: Vec<Hex32>,
        seats: Vec<Hex32>,
        sealed_keys: Vec<String>,
        /// where a forfeited seat's fee is refunded to the payer
        refund_spk: String,
    },
    /// The escalating party, after a seat missed its commit deadline and its seat forfeiture refunded the
    /// fee: the replacement drawn from the remaining offers by a block mined after the forfeiture, and
    /// the case key sealed to it (§10.4).
    Reseated {
        case_id: Hex32,
        tier: u32,
        height: u32,
        block_hash: Hex32,
        replaced: Hex32,
        seat: Hex32,
        sealed_key: String,
        /// a review seat's self-replacement (§10.3): the offers the replacement was drawn from;
        /// empty for a seat redrawn from the panel's own list
        #[serde(default)]
        from: Vec<Hex32>,
    },
    /// Drawn reviewer (§10.3): accepts the review seat, or posts the fee it pays a replacement (re-posted
    /// as it rises until someone offers); or an eligible arbitrator offering to take a leaver's seat.
    ReviewAnswer {
        case_id: Hex32,
        tier: u32,
        accept: bool,
        fee: u64,
        /// an eligible arbitrator offering to take `seat`, a leaver's, at its posted `fee`; empty for a
        /// drawn reviewer's own answer
        #[serde(default)]
        seat: Hex32,
    },
    /// A bonded arbitrator's notice that it flagged a closed case (§10.3). It carries no weight: the
    /// flag is its funded record on chain (`ledger::flag_record`), the whole review budget with it.
    Flag {
        case_id: Hex32,
    },
    /// A case's archivist: its price for keeping the case's evidence, in satoshis per GiB and year, and
    /// the bytes of it that it holds. The first one anchored before anyone disputed the case fixes the
    /// price; the last before the review draw, the bytes (§12 item 4).
    StorageQuote {
        case_id: Hex32,
        sats_per_gib_year: u64,
        bytes: u64,
    },
    /// A host's registration (registry case): its bond on chain, signed with the bond's scoped key
    /// (`hosts::offer_digest`). It makes the host eligible for the draws of cases disputed later.
    HostOffer {
        case_id: Hex32,
        bond: String,
        value: u64,
        scoped: Hex32,
        cold: Hex32,
        fallback: u32,
        sig: String,
    },
    /// A bonded archive's notice, every `stall_live::ALIVE_BLOCKS`, that it is there (registry case).
    HostAlive {
        case_id: Hex32,
    },
    /// A caller's request, before it funds A, for the committee of its stall exit (registry case). It
    /// counts from the block that anchors it: the next one's hash draws (§3.6, B.1).
    StallDraw {
        case_id: Hex32,
        funding_identity: String,
        output_index: u32,
        /// the pool's key, the finished snapshot asked about and the root of who is eligible at it
        pool: Hex32,
        snapshot_height: u32,
        root: Hex32,
    },
    /// A pool member's reading of a `StallDraw`: the committee that the chain draws for that coin. It binds
    /// nobody; a caller asks for as many as sign for the pool before it funds an escrow with the exit.
    DrawSeen {
        identity: String,
        committee: Vec<Hex32>,
    },
    /// A pool member's list of the accepts it received in time and found eligible, each by the hash of
    /// exactly what was signed (§3.6). A majority of these, by the blocks that anchor them, is the intake.
    IntakeList {
        case_id: Hex32,
        accepts: Vec<(Hex32, Hex32)>,
        /// the same accepts, in the same order, as they were signed (base64): whoever reads the log later
        /// needs nothing else to derive the seats
        raw: Vec<String>,
    },
    /// A responder's release, for the log: it counts if anchored before the intake closes.
    IntakeRelease {
        case_id: Hex32,
    },
    /// In a case nobody signed for the caller (§3.6): the key of one seat's footage, sealed to each of its
    /// readers. The caller gave no case key, so each seat has its own. Any seat that holds one may pass it
    /// on, so that no seat can keep the footage of another from a panel; whether it is the right key shows
    /// when it opens what that seat uploaded.
    UploadKey {
        case_id: Hex32,
        uploader: Hex32,
        /// (reader, the key sealed to it by the sender)
        to: Vec<(Hex32, String)>,
    },
    /// The caller's side is there and asks the seats to sign (§3.6): its roster as it was signed (base64).
    /// Anchored with time to spare, a set left incomplete is not held against it.
    CallerOpened {
        case_id: Hex32,
        roster: String,
    },
    /// A seat's part in the roster the caller opened (§3.6): its nonces for that roster's set, named by its
    /// incident. Anchored, it shows that the seat was there; its absence is what drops a seat.
    SeatPart {
        case_id: Hex32,
        incident: Hex32,
        nonces: Vec<String>,
    },
    /// The caller's side has signed (§3.6), with everything needed to check it: its roster as it was signed,
    /// every signer's signed nonces, its own signed partial signatures (all base64), and its scoped key's
    /// signature over the roster's incident transaction. Anchored by the deadline, the deposit is safe.
    CallerSigned {
        case_id: Hex32,
        roster: String,
        nonces: Vec<String>,
        partials: String,
        sig: String,
    },
    /// A case's archivist, once its review opens: the independent hosts drawn, the block whose hash
    /// picks the slices they show, and what to copy. A convenience: replay draws and checks again.
    HostCall {
        case_id: Hex32,
        hosts: Vec<Hex32>,
        challenge: u32,
        items: Vec<crate::hosts::Item>,
    },
    /// A drawn host's proof that it holds one upload of the case (`hosts::Item::show`).
    HostProof {
        case_id: Hex32,
        item: Hex32,
        shown: Vec<crate::hosts::Shown>,
    },
    /// Review relayer: a panel's seats are final, every replacement made; its clock can start.
    ReviewSeats {
        case_id: Hex32,
        tier: u32,
        seats: Vec<Hex32>,
    },
    /// Review convener: the case key, sealed to a reviewer that accepted or took a seat by replacement.
    ReviewKey {
        case_id: Hex32,
        tier: u32,
        seat: Hex32,
        sealed_key: String,
    },
    /// The escalating party paid each seated arbitrator its fee directly.
    FeePaid {
        case_id: Hex32,
        tier: u32,
        txid: String,
    },
    /// Seated arbitrator: blind vote commitment, then the reveal (§10.4).
    VerdictCommit {
        case_id: Hex32,
        tier: u32,
        commitment: Hex32,
        /// Opt-in 2FA signature/assertion (`bip340`, `fido2-es256`, `fido2-eddsa`, or `btc-message`) over `Bitaid/2fa` digest (`case_id || "verdict" || sha256(msg_without_twofa_sig)`) (§B.4, PR #62).
        #[serde(default, skip_serializing_if = "Option::is_none")]
        twofa_sig: Option<String>,
    },
    VerdictReveal {
        case_id: Hex32,
        tier: u32,
        verdict: Ballot,
        salt: Hex32,
    },
    /// Seated arbitrator, on taking the seat: the forfeitures of its seat stake pre-signed with its bond's
    /// scoped key, one per penalty step (2×, 2.5×, 3×, 3.5×, 4× the seat fee), each paying the case's
    /// seizure output (§10.4, §12), then its seat forfeiture, refunding the fee to the payer if it misses
    /// its commit deadline.
    Forfeits {
        case_id: Hex32,
        tier: u32,
        /// the seat's stake: an output under the arbitrator's bond script set aside for this seat, so
        /// that seats held at once never pre-sign forfeitures of the same output
        stake: String,
        value: u64,
        sigs: Vec<String>,
        /// an entry bond's seizure only (registry case): the archivist committee whose majority, with
        /// the oracle pool, must co-sign moving the seized bond out of the holding output (B.1)
        #[serde(default)]
        holders: Vec<Hex32>,
        /// an entry bond's seizure only: the pool's preferred co-signing key the holding output was
        /// built with (B.1 two doors), or empty for the holding without a preferred door. Verifiers
        /// accept only empty or the case pool's committed preferred key, never another.
        #[serde(default, skip_serializing_if = "String::is_empty")]
        preferred: Hex32,
    },
    /// Whoever collects a case's seizure output asks its archivists to co-sign the distribution (§12).
    SeizureRequest {
        case_id: Hex32,
        tx: String,
    },
    /// An archivist's signatures on that distribution, one per input, after its own replay of the case.
    SeizureSig {
        case_id: Hex32,
        txid: String,
        sigs: Vec<String>,
    },
    /// Committed archivist's BIP340 signature on the DISTRIBUTE leaf of a protected distribution child (B.1).
    ProtectedChildSig {
        case_id: Hex32,
        pot: u8,
        txid: String,
        sig: String,
    },
    /// Fully signed zero-fee v3 TRUC protected distribution child (oracle + majority committed archivists).
    ProtectedChild {
        case_id: Hex32,
        pot: u8,
        tx: String,
    },
    /// Committed archivist's signed acknowledgement that it verified and persisted the protected child.
    ProtectedChildAck {
        case_id: Hex32,
        pot: u8,
        txid: String,
    },
    /// The tier's commitment (roster and answers) is in this transaction's OP_RETURN (B.2).
    TierCommitted {
        case_id: Hex32,
        tier: u32,
        txid: String,
        /// the seats whose reveals the commitment counts: a reveal published after it is not counted,
        /// so a seat cannot un-commit a tier by revealing late (review finding)
        #[serde(default)]
        revealed: Vec<Hex32>,
        /// the seats whose commitments the poster counted as made by the deadline, as it saw them
        /// arrive; on chain with the rest, so whether a commitment was on time is read from the chain,
        /// never from the height its sender stated (empty: judged by the stated heights, as before)
        #[serde(default)]
        committed: Vec<Hex32>,
    },
    /// Pool member: the case's last tier hung with no verdict below it and no party re-rolled it within
    /// the window, so the deadlock stands and the incident output closes by its refund locktime (§10.5).
    Deadlock {
        case_id: Hex32,
    },
    /// Anyone: the ids of the messages anchored on chain under one root (§7). The chain holds the
    /// root; this list lets a node find which messages it timestamps.
    Checkpoint {
        leaves: Vec<Hex32>,
    },
    /// Pool member, once per pot after replaying the case: its public attestation share for the outcome
    /// it reads from the log. Any t valid shares for one outcome combine to the scalar that completes it.
    AttestShare {
        case_id: Hex32,
        pot: u8,
        share: String,
    },
    /// Light client (§7.2, `design/phone_light.md`) asking its Core (or a sampled bonded worker)
    /// for new headers, proven transactions, output spend status, and a case's on-chain records
    /// in one exchange. Carried link-locally (never flooded or stored in gossip replay logs).
    LightAsk {
        id: Hex32,
        /// Block locator (newest-first block hashes known to the requester: tip, last 10, then
        /// exponentially sparser). Empty means no headers requested.
        locator: Vec<Hex32>,
        txids: Vec<Hex32>,
        outpoints: Vec<String>,
        case_id: Option<Hex32>,
        from_height: u32,
        /// 0-based transaction index within `from_height` to resume record pagination from
        /// (together `(from_height, from_index)` forms a non-gameable intra-block cursor).
        #[serde(default)]
        from_index: u32,
        /// Optional pinned anchor block hash for cold bootstrap: when set (with empty `locator`),
        /// the Core returns up to 10 hash-linked ancestors + the anchor header + post-anchor
        /// headers in one `LightAnswer` (saving 11 sequential Tor RPC calls at startup).
        #[serde(default)]
        anchor_hash: Option<Hex32>,
    },
    /// Signed answer to `LightAsk` (§7.2): carries new 80-byte headers, Merkle-proven transactions,
    /// output status, and case records. `ask_hash` binds the answer to the exact question, and
    /// `covers` lists the typed IDs of everything the answer claims is the complete set (empty
    /// included), so a later proof of omission convicts the sender.
    LightAnswer {
        id: Hex32,
        ask_hash: Hex32,
        tip_height: u32,
        tip_hash: Hex32,
        /// Height of `headers[0]` (or `tip_height` when `headers` is empty), so the requester can
        /// apply the batch across a reorg via `HeaderChain::apply_fork_at`.
        headers_from: u32,
        headers: Vec<Vec<u8>>,
        txs: Vec<LightTxProof>,
        outputs: Vec<LightOutput>,
        records: Vec<LightRecord>,
        /// Cursor `(height, tx_index)` up to and including which `records` is complete (signed by
        /// the Core). `(tip_height, u32::MAX)` means complete through `tip_height`; anything lower
        /// tells the client the exact next `(height, index)` to resume from.
        #[serde(default)]
        records_through: (u32, u32),
        covers: Vec<LightCover>,
    },
    /// Link-local automatic phone pairing request: carries a 16-byte one-time token sealed to the
    /// Core's pubkey (`b"bitaid/pair"` AAD), signed by the phone's identity key (`env.sender`).
    PairRequest {
        sealed: String,
    },
    /// Signed link-local reply from the Core to `PairRequest`.
    PairReply {
        ok: bool,
        detail: String,
    },
    /// Link-local phone -> Home Node request to co-sign 2-of-2 bond forfeitures for a seated roster
    /// after Home Node independently verifies the signed Alert + Roster against its own chain and `HomePolicy`.
    ForfeitCosignRequest {
        id: Hex32,
        case_id: Hex32,
        bond_op: String,
        bond_scoped_keys: Vec<Hex32>,
        bond_scoped_threshold: u8,
        bond_cold: Hex32,
        bond_fallback: u32,
        bond_payout_spk: String,
        alert_raw: Vec<u8>,
        roster_raw: Vec<u8>,
    },
    /// Link-local Home Node -> phone reply carrying Home Node's BIP-340 forfeiture co-signatures.
    ForfeitCosignReply {
        id: Hex32,
        ok: bool,
        detail: String,
        #[serde(default)]
        sigs: Vec<String>,
    },
    /// Anchored bond re-lock request (PR #60, §B.1, §B.4): atomically freezes `old_op` for new
    /// cases/offers from the anchoring block onward, commits `new_desc`, carries re-signed moved
    /// forfeitures for all pending cases/tiers + entry-bond seizure (if arbitrator), and MUST carry
    /// `cold_auth_sig` signed by `old_desc.cold_key` on `bond_leaf::WITHDRAW` over the canonical
    /// v3+P2A `relock_tx` (`TapSighashType::Default` 64B or `TapSighashType::All` 65B). Timed:
    /// anchored on chain.
    RelockRequest {
        case_id: Hex32,
        old_op: String,
        new_op: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        old_desc: Option<RelockBondDesc>,
        new_desc: RelockBondDesc,
        #[serde(default)]
        moved_forfeits: Vec<MovedForfeit>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        entry_seizure: Option<String>,
        #[serde(default)]
        holders: Vec<Hex32>,
        /// Cold-key BIP-340 Taproot script-spend signature over the canonical v3+P2A `relock_tx`'s
        /// `bond_leaf::WITHDRAW` leaf (`Default` or `All`). Required so compromised hot devices
        /// cannot freeze `old_op`, block withdrawals, or spam re-lock requests.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cold_auth_sig: Option<String>,
    },
    /// Oracle pool's log record written when a valid `RelockRequest` passes verification before co-signing.
    Relocked {
        case_id: Hex32,
        old_op: String,
        new_op: String,
        new_desc: RelockBondDesc,
        request_height: u32,
    },
    /// Anchored withdrawal request (cold wallet + oracle PSBT, §2.1 / §3.1 / B.1): atomically freezes
    /// `op` for all new alerts, seats, rosters, and re-locks from the anchoring block onward.
    WithdrawalRequest {
        case_id: Hex32,
        op: String,
        txid: Hex32,
        kind: WithdrawKind,
        desc: RelockBondDesc,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        auth_sig: Option<String>,
        /// Optional unsigned transaction hex (Order B / lost-devices cold-first flow): allows pool and
        /// verifiers to check `auth_sig` as a BIP340 script-spend signature by `desc.cold_key` over
        /// the `WITHDRAW` leaf digest without requiring a separate custom message signature.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cold_tx_hex: Option<String>,
    },
    /// Oracle pool's log record written before emitting a FROST co-signature commitment for `WithdrawalRequest`.
    WithdrawalAuth {
        case_id: Hex32,
        op: String,
        txid: Hex32,
        kind: WithdrawKind,
        request_height: u32,
    },
    /// Opt-in 2FA key enrolment (§B.4, PR #62): anchored under `registry_case()`.
    /// Timed; `scheme` is `"fido2-es256" | "fido2-eddsa" | "btc-message" | "bip340"`, and
    /// `proof` proves possession of that 2FA key over the enrolment challenge (`Bitaid/2fa-enrol`).
    TwoFaEnrol {
        case_id: Hex32,
        #[serde(default = "default_twofa_scheme")]
        scheme: String,
        twofa_pubkey: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        credential_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        rp_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        derivation_path: Option<String>,
        proof: String,
        /// Optional cold key (`W_op`) pinned at enrolment inside the enrolment challenge.
        #[serde(default, skip_serializing_if = "Option::is_none")]
        cold_key: Option<Hex32>,
    },
    /// Opt-in 2FA key removal or replacement (§B.4, PR #62): anchored under `registry_case()`.
    /// Timed; `auth` is signed by the current 2FA key (or registered cold key `W_op` via BIP-340).
    TwoFaRemove {
        case_id: Hex32,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_scheme: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_twofa_pubkey: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_credential_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_rp_id: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_derivation_path: Option<String>,
        #[serde(default)]
        enrol_height: u32,
        auth: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        new_proof: Option<String>,
    },
    /// Pre-incident insurer layer-0 stall authorization (Appendix B.1, §3.6, C4.9).
    /// Timed: anchor height determines the deterministic `(anchor_height, source_op)` draw order.
    InsurerStallAuth {
        case_id: Hex32,
        caller: Hex32,
        funding_a: String,
        a_version: u32,
        committee: Vec<Hex32>,
        oracle_key: Hex32,
        preferred_key: Hex32,
        insurer_key: Hex32,
        insurer_cold_key: Hex32,
        cold_delay: u32,
        source_op: String,
        source_value: u64,
        authorized_amount: u64,
        insurer_return_spk: String,
        parent_txid: Hex32,
        insurer_parent_sig: String,
        auth_sig: String,
    },
    /// Retirement of a pre-incident insurer layer-0 stall authorization, signed by `insurer_key`.
    /// Timed: anchor height establishes retirement cutoff relative to any stall decision.
    InsurerStallAuthRetire {
        case_id: Hex32,
        caller: Hex32,
        funding_a: String,
        a_version: u32,
        source_op: String,
        parent_txid: Hex32,
        retire_sig: String,
    },
}

/// Hard bounds on `LightAsk` / `LightAnswer` payloads so a hostile peer cannot exhaust memory or
/// bandwidth (all answers also fit comfortably inside `gossip::MAX_LINE`).
pub const LIGHT_MAX_LOCATOR: usize = 64;
pub const LIGHT_MAX_HEADERS: usize = 2_016;
pub const LIGHT_MAX_TXS: usize = 64;
pub const LIGHT_MAX_OUTPUTS: usize = 64;
pub const LIGHT_MAX_RECORDS: usize = 64;
pub const LIGHT_MAX_ANSWER_BYTES: usize = 1 << 20;

/// One item listed in `LightAnswer.covers` (§7.2 omission accountability): typed so a transaction
/// id, an outpoint, and a record transaction id cannot collide.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum LightCover {
    Tx(Hex32),
    Output(String),
    Record(Hex32),
}

/// One transaction proven to be in a block (`LightAnswer.txs`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LightTxProof {
    /// Raw consensus-encoded Bitcoin transaction bytes.
    pub raw: Vec<u8>,
    pub height: u32,
    pub block_hash: Hex32,
    /// Consensus-encoded `PartialMerkleTree` proving `raw` is in `block_hash`.
    pub merkle_path: Vec<u8>,
}

/// One output's unspent/spent status (`LightAnswer.outputs`). Value and script are never taken on
/// the server's word: the creating transaction's `LightTxProof` is returned in `LightAnswer.txs`
/// (and listed in `covers`) so the client derives value and scriptPubKey from the proven tx.
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LightOutput {
    pub outpoint: String,
    pub unspent: bool,
    pub spent_by: Option<Hex32>,
    pub height: u32,
}

/// One on-chain Bitaid record of a case (`LightAnswer.records`).
#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct LightRecord {
    pub txid: Hex32,
    pub height: u32,
    pub block_hash: Hex32,
    /// Consensus-encoded `PartialMerkleTree` proving `txid` is in `block_hash`.
    pub merkle_path: Vec<u8>,
    /// Raw consensus-encoded transaction carrying the record's OP_RETURN.
    pub record: Vec<u8>,
}

/// Tagged hash of a `LightAsk` message, echoed in `LightAnswer.ask_hash` so the sender's signature
/// binds the answer to the exact question (§7.2).
pub fn light_ask_hash(ask: &Msg) -> Hex32 {
    let mut b = Vec::new();
    ciborium::into_writer(ask, &mut b).unwrap();
    hex::encode(tagged("Bitaid/light-ask", &b))
}

/// True if `content` (base64-encoded signed `Envelope` or raw `Envelope`) carries a `LightAsk`
/// or `LightAnswer`. Used by gossip admission to drop any light message that a hostile peer
/// attempts to flood inside a normal gossip event.
pub fn is_light_b64(content: &str) -> bool {
    let Some(raw) = unb64(content) else {
        return false;
    };
    let env: Envelope = if let Ok(sb) = ciborium::from_reader::<SignedBytes, _>(raw.as_slice()) {
        match ciborium::from_reader::<Envelope, _>(sb.body.as_slice()) {
            Ok(e) => e,
            Err(_) => return false,
        }
    } else if let Ok(e) = ciborium::from_reader::<Envelope, _>(raw.as_slice()) {
        e
    } else {
        return false;
    };
    matches!(
        env.msg,
        Msg::LightAsk { .. }
            | Msg::LightAnswer { .. }
            | Msg::PairRequest { .. }
            | Msg::PairReply { .. }
            | Msg::ForfeitCosignRequest { .. }
            | Msg::ForfeitCosignReply { .. }
    )
}

impl Msg {
    /// Checks hard size/count bounds on `LightAsk` and `LightAnswer` messages.
    pub fn check_light_bounds(&self, raw_len: usize) -> Result<(), String> {
        if raw_len > LIGHT_MAX_ANSWER_BYTES {
            return Err(format!(
                "light message too large: {raw_len} > {LIGHT_MAX_ANSWER_BYTES}"
            ));
        }
        match self {
            Msg::LightAsk {
                locator,
                txids,
                outpoints,
                ..
            } => {
                if locator.len() > LIGHT_MAX_LOCATOR {
                    return Err(format!(
                        "locator too long: {} > {LIGHT_MAX_LOCATOR}",
                        locator.len()
                    ));
                }
                if txids.len() > LIGHT_MAX_TXS {
                    return Err(format!("too many txids: {} > {LIGHT_MAX_TXS}", txids.len()));
                }
                if outpoints.len() > LIGHT_MAX_OUTPUTS {
                    return Err(format!(
                        "too many outpoints: {} > {LIGHT_MAX_OUTPUTS}",
                        outpoints.len()
                    ));
                }
                Ok(())
            }
            Msg::LightAnswer {
                headers,
                txs,
                outputs,
                records,
                covers,
                ..
            } => {
                if headers.len() > LIGHT_MAX_HEADERS {
                    return Err(format!(
                        "too many headers: {} > {LIGHT_MAX_HEADERS}",
                        headers.len()
                    ));
                }
                if let Some((i, h)) = headers.iter().enumerate().find(|(_, h)| h.len() != 80) {
                    return Err(format!("header {i} has {} bytes, expected 80", h.len()));
                }
                if txs.len() > LIGHT_MAX_TXS {
                    return Err(format!("too many txs: {} > {LIGHT_MAX_TXS}", txs.len()));
                }
                if outputs.len() > LIGHT_MAX_OUTPUTS {
                    return Err(format!(
                        "too many outputs: {} > {LIGHT_MAX_OUTPUTS}",
                        outputs.len()
                    ));
                }
                if records.len() > LIGHT_MAX_RECORDS {
                    return Err(format!(
                        "too many records: {} > {LIGHT_MAX_RECORDS}",
                        records.len()
                    ));
                }
                let max_covers = LIGHT_MAX_TXS + LIGHT_MAX_OUTPUTS + LIGHT_MAX_RECORDS;
                if covers.len() > max_covers {
                    return Err(format!("too many covers: {} > {max_covers}", covers.len()));
                }
                Ok(())
            }
            Msg::PairRequest { sealed } => {
                if sealed.is_empty() || sealed.len() > 512 {
                    return Err("pair request payload out of bounds".into());
                }
                Ok(())
            }
            Msg::PairReply { detail, .. } => {
                if detail.len() > 256 {
                    return Err("pair reply detail too long".into());
                }
                Ok(())
            }
            Msg::ForfeitCosignRequest {
                bond_scoped_keys,
                alert_raw,
                roster_raw,
                ..
            } => {
                if bond_scoped_keys.is_empty() || bond_scoped_keys.len() > 8 {
                    return Err("forfeit cosign bond_scoped_keys out of bounds".into());
                }
                if alert_raw.is_empty() || alert_raw.len() > 32_768 {
                    return Err("forfeit cosign alert_raw out of bounds".into());
                }
                // (empty only before a roster exists, with the unsigned-case exit: the Home Node decides)
                if roster_raw.len() > 65_536 {
                    return Err("forfeit cosign roster_raw out of bounds".into());
                }
                Ok(())
            }
            Msg::ForfeitCosignReply { detail, sigs, .. } => {
                if detail.len() > 256 {
                    return Err("forfeit cosign reply detail too long".into());
                }
                if sigs.len() > 32 {
                    return Err("forfeit cosign reply sigs out of bounds".into());
                }
                Ok(())
            }
            _ => Err("not a light message".into()),
        }
    }
}

impl Msg {
    /// Whether the time of this message decides anything: such a message counts from the block that
    /// anchors it on chain (§7), never from the height its sender states. A tier-1 escalation is only
    /// a pointer to its posting, which the chain already times.
    pub fn timed(&self) -> bool {
        match self {
            Msg::SeatOffer { .. }
            | Msg::VerdictCommit { .. }
            | Msg::ReviewAnswer { .. }
            | Msg::Flag { .. }
            | Msg::StorageQuote { .. }
            | Msg::HostOffer { .. }
            | Msg::HostAlive { .. }
            | Msg::StallDraw { .. }
            | Msg::IntakeList { .. }
            | Msg::IntakeRelease { .. }
            | Msg::CallerOpened { .. }
            | Msg::SeatPart { .. }
            | Msg::CallerSigned { .. }
            | Msg::HostProof { .. }
            | Msg::RelockRequest { .. }
            | Msg::WithdrawalRequest { .. }
            | Msg::TwoFaEnrol { .. }
            | Msg::TwoFaRemove { .. }
            | Msg::InsurerStallAuth { .. }
            | Msg::InsurerStallAuthRetire { .. } => true,
            // the attending vote (§9): a ballot's commitment and its reveal each count within a
            // window the chain measures from resolution (on-scene majority, post-arrival caller
            // safe, or template endpoint); on-scene arrival and resolution are anchored too (§11.5)
            Msg::BallotCommit { .. }
            | Msg::BallotReveal { .. }
            | Msg::OnScene { .. }
            | Msg::Resolve { .. } => true,
            // (an appeal; a review stage's opening is only an announcement: the chain fixes its
            // draw block, and review tiers are numbered from 100)
            Msg::Escalate { tier, .. } => *tier >= 2 && *tier < 100,
            // a seat's stake (§10.4): put up by its stake deadline, counted from the block that
            // anchors it (a responder's and an entry bond's forfeitures, tier 0, are not timed)
            Msg::Forfeits { tier, .. } => *tier >= 1 && *tier < 100,
            // an appeal's draw (§10.4): any party or dissenter who appealed may publish it, and the
            // first anchored counts, so a party that opens an appeal and stalls is overtaken
            // and a seat's stake deadline runs from the block anchoring its draw, for every tier: the
            // seats cannot stake before they know, so a draw published late delays only its publisher
            // (public signet run, 2026-11-24: counted from the draw block, every tier-1 seat was late
            // before it was told)
            Msg::Seated { tier, .. } => *tier >= 1 && *tier < 100,
            Msg::Reseated { tier, from, .. } => *tier >= 1 && *tier < 100 && from.is_empty(),
            // evidence carrying signed clip timestamps is anchored so blocks bound clip end times
            // and decide which seat listed a duplicate clip first (§11.4.1); and so is footage that A's
            // committee signed for, since what is kept of an unsigned case is what was listed by its
            // deadline (§3.6)
            Msg::Evidence { clips, receipts, .. } => !clips.is_empty() || !receipts.is_empty(),
            _ => false,
        }
    }
    pub fn name(&self) -> &'static str {
        match self {
            Msg::Announce { .. } => "announce",
            Msg::Registration { .. } => "registration",
            Msg::Alert { .. } => "alert",
            Msg::Place { .. } => "place",
            Msg::CallerUpdate { .. } => "caller-update",
            Msg::LocationRequest { .. } => "location-request",
            Msg::Accept { .. } => "accept",
            Msg::Release { .. } => "release",
            Msg::Cancel { .. } => "cancel",
            Msg::OnScene { .. } => "on-scene",
            Msg::Resolve { .. } => "resolve",
            Msg::CoordKey { .. } => "coord-key",
            Msg::CoordPost { .. } => "coord-post",
            Msg::UnitMember { .. } => "unit-member",
            Msg::SceneEvent { .. } => "scene-event",
            Msg::NonceRequest { .. } => "nonce-request",
            Msg::NonceAssignment { .. } => "nonce-assignment",
            Msg::Roster { .. } => "roster",
            Msg::RosterAck { .. } => "roster-ack",
            Msg::AcceptWitness { .. } => "accept-witness",
            Msg::RosterOmission { .. } => "roster-omission",
            Msg::SigNonces { .. } => "sig-nonces",
            Msg::SigPartials { .. } => "sig-partials",
            Msg::CoopCloseNonces { .. } => "coop-close-nonces",
            Msg::CoopClosePartials { .. } => "coop-close-partials",
            Msg::CosignRequest { .. } => "cosign-request",
            Msg::PoolCommit { .. } => "pool-commit",
            Msg::PoolPackage { .. } => "pool-package",
            Msg::PoolSigShare { .. } => "pool-sig-share",
            Msg::PoolHello { .. } => "pool-hello",
            Msg::PoolDkg1 { .. } => "pool-dkg1",
            Msg::PoolDkg2 { .. } => "pool-dkg2",
            Msg::PoolNonceCommit { .. } => "pool-nonce-commit",
            Msg::PoolNonceShare { .. } => "pool-nonce-share",
            Msg::PoolNonceStatus { .. } => "pool-nonce-status",
            Msg::PoolNonceReveal { .. } => "pool-nonce-reveal",
            Msg::PoolReady { .. } => "pool-ready",
            Msg::Incident { .. } => "incident",
            Msg::Evidence { .. } => "evidence",
            Msg::BallotCommit { .. } => "ballot-commit",
            Msg::BallotReveal { .. } => "ballot-reveal",
            Msg::AttestShare { .. } => "attest-share",
            Msg::Escalate { .. } => "escalate",
            Msg::SeatOffer { .. } => "seat-offer",
            Msg::Seated { .. } => "seated",
            Msg::Reseated { .. } => "reseated",
            Msg::ReviewAnswer { .. } => "review-answer",
            Msg::ReviewKey { .. } => "review-key",
            Msg::Flag { .. } => "flag",
            Msg::StorageQuote { .. } => "storage-quote",
            Msg::HostOffer { .. } => "host-offer",
            Msg::HostAlive { .. } => "host-alive",
            Msg::StallDraw { .. } => "stall-draw",
            Msg::DrawSeen { .. } => "draw-seen",
            Msg::IntakeList { .. } => "intake-list",
            Msg::IntakeRelease { .. } => "intake-release",
            Msg::UploadKey { .. } => "upload-key",
            Msg::CallerOpened { .. } => "caller-opened",
            Msg::SeatPart { .. } => "seat-part",
            Msg::CallerSigned { .. } => "caller-signed",
            Msg::HostCall { .. } => "host-call",
            Msg::HostProof { .. } => "host-proof",
            Msg::ReviewSeats { .. } => "review-seats",
            Msg::FeePaid { .. } => "fee-paid",
            Msg::VerdictCommit { .. } => "verdict-commit",
            Msg::VerdictReveal { .. } => "verdict-reveal",
            Msg::TierCommitted { .. } => "tier-committed",
            Msg::Forfeits { .. } => "forfeits",
            Msg::Deadlock { .. } => "deadlock",
            Msg::Checkpoint { .. } => "checkpoint",
            Msg::SeizureRequest { .. } => "seizure-request",
            Msg::SeizureSig { .. } => "seizure-sig",
            Msg::ProtectedChildSig { .. } => "protected-child-sig",
            Msg::ProtectedChild { .. } => "protected-child",
            Msg::ProtectedChildAck { .. } => "protected-child-ack",
            Msg::LightAsk { .. } => "light-ask",
            Msg::LightAnswer { .. } => "light-answer",
            Msg::PairRequest { .. } => "pair-request",
            Msg::PairReply { .. } => "pair-reply",
            Msg::ForfeitCosignRequest { .. } => "forfeit-cosign-request",
            Msg::ForfeitCosignReply { .. } => "forfeit-cosign-reply",
            Msg::RelockRequest { .. } => "relock-request",
            Msg::Relocked { .. } => "relocked",
            Msg::WithdrawalRequest { .. } => "withdrawal-request",
            Msg::WithdrawalAuth { .. } => "withdrawal-auth",
            Msg::TwoFaEnrol { .. } => "twofa-enrol",
            Msg::TwoFaRemove { .. } => "twofa-remove",
            Msg::InsurerStallAuth { .. } => "insurer-stall-auth",
            Msg::InsurerStallAuthRetire { .. } => "insurer-stall-auth-retire",
        }
    }
    pub fn case_id(&self) -> Option<&str> {
        match self {
            Msg::Registration { .. }
            | Msg::Checkpoint { .. }
            | Msg::Announce { .. }
            | Msg::PoolHello { .. }
            | Msg::PoolDkg1 { .. }
            | Msg::PoolDkg2 { .. }
            | Msg::PoolNonceCommit { .. }
            | Msg::PoolNonceShare { .. }
            | Msg::PoolNonceStatus { .. }
            | Msg::PoolNonceReveal { .. }
            | Msg::PoolReady { .. }
            | Msg::DrawSeen { .. }
            | Msg::LightAsk { .. }
            | Msg::LightAnswer { .. }
            | Msg::PairRequest { .. }
            | Msg::PairReply { .. }
            | Msg::ForfeitCosignRequest { .. }
            | Msg::ForfeitCosignReply { .. } => None,
            Msg::Alert { case_id, .. }
            | Msg::LocationRequest { case_id, .. }
            | Msg::Accept { case_id, .. }
            | Msg::Release { case_id, .. }
            | Msg::Cancel { case_id, .. }
            | Msg::OnScene { case_id, .. }
            | Msg::Resolve { case_id, .. }
            | Msg::CoordKey { case_id, .. }
            | Msg::CoordPost { case_id, .. }
            | Msg::UnitMember { case_id, .. }
            | Msg::SceneEvent { case_id, .. }
            | Msg::Place { case_id, .. }
            | Msg::CallerUpdate { case_id, .. }
            | Msg::NonceRequest { case_id, .. }
            | Msg::NonceAssignment { case_id, .. }
            | Msg::Roster { case_id, .. }
            | Msg::RosterAck { case_id, .. }
            | Msg::AcceptWitness { case_id, .. }
            | Msg::RosterOmission { case_id, .. }
            | Msg::SigNonces { case_id, .. }
            | Msg::SigPartials { case_id, .. }
            | Msg::CoopCloseNonces { case_id, .. }
            | Msg::CoopClosePartials { case_id, .. }
            | Msg::CosignRequest { case_id, .. }
            | Msg::PoolCommit { case_id, .. }
            | Msg::PoolPackage { case_id, .. }
            | Msg::PoolSigShare { case_id, .. }
            | Msg::Incident { case_id, .. }
            | Msg::Evidence { case_id, .. }
            | Msg::BallotCommit { case_id, .. }
            | Msg::BallotReveal { case_id, .. }
            | Msg::AttestShare { case_id, .. }
            | Msg::Escalate { case_id, .. }
            | Msg::SeatOffer { case_id, .. }
            | Msg::Seated { case_id, .. }
            | Msg::Reseated { case_id, .. }
            | Msg::FeePaid { case_id, .. }
            | Msg::VerdictCommit { case_id, .. }
            | Msg::VerdictReveal { case_id, .. }
            | Msg::TierCommitted { case_id, .. }
            | Msg::Forfeits { case_id, .. }
            | Msg::Deadlock { case_id, .. }
            | Msg::ReviewAnswer { case_id, .. }
            | Msg::ReviewKey { case_id, .. }
            | Msg::Flag { case_id, .. }
            | Msg::StorageQuote { case_id, .. }
            | Msg::HostOffer { case_id, .. }
            | Msg::HostAlive { case_id, .. }
            | Msg::StallDraw { case_id, .. }
            | Msg::IntakeList { case_id, .. }
            | Msg::IntakeRelease { case_id, .. }
            | Msg::UploadKey { case_id, .. }
            | Msg::CallerOpened { case_id, .. }
            | Msg::SeatPart { case_id, .. }
            | Msg::CallerSigned { case_id, .. }
            | Msg::HostCall { case_id, .. }
            | Msg::HostProof { case_id, .. }
            | Msg::ReviewSeats { case_id, .. }
            | Msg::SeizureRequest { case_id, .. }
            | Msg::SeizureSig { case_id, .. }
            | Msg::ProtectedChildSig { case_id, .. }
            | Msg::ProtectedChild { case_id, .. }
            | Msg::ProtectedChildAck { case_id, .. }
            | Msg::RelockRequest { case_id, .. }
            | Msg::Relocked { case_id, .. }
            | Msg::WithdrawalRequest { case_id, .. }
            | Msg::WithdrawalAuth { case_id, .. }
            | Msg::TwoFaEnrol { case_id, .. }
            | Msg::TwoFaRemove { case_id, .. }
            | Msg::InsurerStallAuth { case_id, .. }
            | Msg::InsurerStallAuthRetire { case_id, .. } => Some(case_id),
        }
    }
}

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
pub struct Envelope {
    pub v: u8,
    pub height: u32,
    pub sender: Hex32,
    pub msg: Msg,
    #[serde(skip)]
    pub seen: Seen,
}

/// How a node received a message. Nothing of it is signed or sent.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Seen {
    /// the event that carried it, whose id is what a block anchors
    pub id: String,
    /// it came encrypted, so only those with a key could read it
    pub sealed: bool,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
struct SignedBytes {
    body: Vec<u8>,
    sig: Vec<u8>,
}

fn msg_digest(body: &[u8]) -> [u8; 32] {
    tagged("Bitaid/msg", body)
}

/// Encodes and signs; returns CBOR bytes of (body, signature).
pub fn sign(keys: &Keypair, height: u32, msg: Msg) -> Vec<u8> {
    let env = Envelope {
        v: VERSION,
        height,
        sender: hex::encode(keys.x_only_public_key().0.serialize()),
        msg,
        seen: Seen::default(),
    };
    let mut body = Vec::new();
    ciborium::into_writer(&env, &mut body).unwrap();
    let sig = Secp256k1::new().sign_schnorr(&Message::from_digest(msg_digest(&body)), keys);
    let mut out = Vec::new();
    ciborium::into_writer(
        &SignedBytes {
            body,
            sig: sig.as_ref().to_vec(),
        },
        &mut out,
    )
    .unwrap();
    out
}

/// Decodes and checks the signature against the sender named inside.
pub fn verify(bytes: &[u8]) -> Result<Envelope, String> {
    let sb: SignedBytes = ciborium::from_reader(bytes).map_err(|e| format!("cbor: {e}"))?;
    let env: Envelope =
        ciborium::from_reader(&sb.body[..]).map_err(|e| format!("cbor body: {e}"))?;
    if env.v != VERSION {
        return Err(format!("unknown version {}", env.v));
    }
    let pk = XOnlyPublicKey::from_slice(&hex::decode(&env.sender).map_err(|e| e.to_string())?)
        .map_err(|e| e.to_string())?;
    let sig = schnorr::Signature::from_slice(&sb.sig).map_err(|e| e.to_string())?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(msg_digest(&sb.body)), &pk)
        .map_err(|_| "bad signature".to_string())?;
    Ok(env)
}

/// Whether a message of this name may be timed (see `Msg::timed`), told from its tag before it is read.
pub fn timed_name(t: &str) -> bool {
    ["seat-offer", "verdict-commit", "review-answer", "flag", "storage-quote", "host-offer", "host-alive", "stall-draw", "intake-list", "intake-release", "caller-opened", "seat-part", "caller-signed", "on-scene", "resolve", "withdrawal-request", "host-proof", "escalate", "ballot-commit", "ballot-reveal", "forfeits", "seated", "reseated", "relock-request", "twofa-enrol", "twofa-remove", "insurer-stall-auth", "insurer-stall-auth-retire", "evidence"].contains(&t)
}

pub fn b64(b: &[u8]) -> String {
    B64.encode(b)
}
pub fn unb64(s: &str) -> Option<Vec<u8>> {
    B64.decode(s).ok()
}

// ------------------------------------------------------------------ encryption

/// ECDH between x-only identity keys: both sides use the even-y lift, so either computes the same.
fn shared(my: &Keypair, their: &XOnlyPublicKey) -> [u8; 32] {
    let (_, parity) = my.x_only_public_key();
    let mut sk = SecretKey::from_keypair(my);
    if parity == Parity::Odd {
        sk = sk.negate();
    }
    let pk = PublicKey::from_x_only_public_key(*their, Parity::Even);
    SharedSecret::new(&pk, &sk).secret_bytes()
}

fn aead(key: &[u8; 32]) -> ChaCha20Poly1305 {
    ChaCha20Poly1305::new(key.into())
}

pub fn encrypt(key: &[u8; 32], aad: &[u8], pt: &[u8]) -> Vec<u8> {
    let n: [u8; 12] = rand::random();
    let ct = aead(key)
        .encrypt(Nonce::from_slice(&n), Payload { msg: pt, aad })
        .expect("encrypt");
    [n.to_vec(), ct].concat()
}

pub fn decrypt(key: &[u8; 32], aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    if ct.len() < 12 {
        return None;
    }
    aead(key)
        .decrypt(
            Nonce::from_slice(&ct[..12]),
            Payload {
                msg: &ct[12..],
                aad,
            },
        )
        .ok()
}

/// Seals `pt` from `my` to `their`, bound to `aad`.
pub fn seal(my: &Keypair, their: &XOnlyPublicKey, aad: &[u8], pt: &[u8]) -> Vec<u8> {
    encrypt(&tagged("Bitaid/seal", &shared(my, their)), aad, pt)
}

pub fn unseal(my: &Keypair, their: &XOnlyPublicKey, aad: &[u8], ct: &[u8]) -> Option<Vec<u8>> {
    decrypt(&tagged("Bitaid/seal", &shared(my, their)), aad, ct)
}

pub fn xonly(hex32: &str) -> Option<XOnlyPublicKey> {
    XOnlyPublicKey::from_slice(&hex::decode(hex32).ok()?).ok()
}

pub fn h32(s: &str) -> Option<[u8; 32]> {
    hex::decode(s).ok()?.try_into().ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    /// A timed message whose name is not in `timed_name` is dropped when it arrives before its block, which
    /// is the usual order. Read from this file, so that a new one cannot be forgotten.
    #[test]
    fn every_timed_message_waits_for_its_anchor() {
        // (a Windows checkout may have CRLF line ends)
        let src = include_str!("wire.rs").replace("\r\n", "\n");
        let body = src.split("pub fn timed(&self)").nth(1).unwrap().split("\n    }\n").next().unwrap();
        let names = src.split("pub fn name(&self)").nth(1).unwrap().split("\n    }\n").next().unwrap();
        let mut n = 0;
        for v in body.split("Msg::").skip(1).filter_map(|x| x.split([' ', '{']).next()) {
            let Some(rest) = names.split(&format!("Msg::{v} {{ .. }} => \"")).nth(1) else { continue };
            let name = rest.split('"').next().unwrap();
            assert!(timed_name(name), "{name} is timed but not in timed_name");
            n += 1;
        }
        assert!(n > 20, "read {n}");
    }


    fn kp() -> Keypair {
        Keypair::new(&Secp256k1::new(), &mut rand::thread_rng())
    }

    #[test]
    fn sign_verify_tamper() {
        let k = kp();
        let b = sign(
            &k,
            100,
            Msg::NonceRequest {
                case_id: "ab".into(),
                indices: vec![1, 2, 3],
            },
        );
        let env = verify(&b).unwrap();
        assert_eq!(env.height, 100);
        let mut t = b.clone();
        let n = t.len();
        t[n / 2] ^= 1;
        assert!(verify(&t).is_err());
    }

    #[test]
    fn seal_between_parities() {
        for _ in 0..8 {
            let (a, b) = (kp(), kp());
            let ct = seal(&a, &b.x_only_public_key().0, b"aad", b"secret");
            assert_eq!(
                unseal(&b, &a.x_only_public_key().0, b"aad", &ct).unwrap(),
                b"secret"
            );
            assert!(unseal(&b, &a.x_only_public_key().0, b"other", &ct).is_none());
        }
    }

    #[test]
    fn light_ask_and_answer_sign_verify_and_tamper() {
        let phone = kp();
        let core = kp();
        let ask = Msg::LightAsk {
            id: "01".repeat(16),
            locator: vec!["10".repeat(32), "00".repeat(32)],
            txids: vec!["aa".repeat(32)],
            outpoints: vec![format!("{}:0", "bb".repeat(32))],
            case_id: Some("cc".repeat(32)),
            from_height: 90,
            from_index: 0,
            anchor_hash: None,
        };
        let ask_hash = light_ask_hash(&ask);
        let ask_bytes = sign(&phone, 100, ask.clone());
        let ask_env = verify(&ask_bytes).unwrap();
        assert_eq!(ask_env.msg, ask);
        assert_eq!(ask_env.msg.name(), "light-ask");
        assert_eq!(ask_env.msg.case_id(), None);
        assert!(!ask_env.msg.timed());
        assert!(ask_env.msg.check_light_bounds(ask_bytes.len()).is_ok());
        assert!(is_light_b64(&b64(&ask_bytes)));

        // Non-empty answer covering tx, output, and record.
        let ans = Msg::LightAnswer {
            id: "01".repeat(16),
            ask_hash: ask_hash.clone(),
            tip_height: 102,
            tip_hash: "dd".repeat(32),
            headers_from: 101,
            headers: vec![vec![0x11; 80], vec![0x22; 80]],
            txs: vec![LightTxProof {
                raw: vec![1, 2, 3, 4],
                height: 101,
                block_hash: "ee".repeat(32),
                merkle_path: vec![5, 6, 7],
            }],
            outputs: vec![LightOutput {
                outpoint: format!("{}:0", "bb".repeat(32)),
                unspent: true,
                spent_by: None,
                height: 101,
            }],
            records: vec![LightRecord {
                txid: "ff".repeat(32),
                height: 102,
                block_hash: "dd".repeat(32),
                merkle_path: vec![8, 9],
                record: vec![10, 11, 12],
            }],
            records_through: (102, u32::MAX),
            covers: vec![
                LightCover::Tx("aa".repeat(32)),
                LightCover::Output(format!("{}:0", "bb".repeat(32))),
                LightCover::Record("ff".repeat(32)),
            ],
        };
        let ans_bytes = sign(&core, 102, ans.clone());
        let ans_env = verify(&ans_bytes).unwrap();
        assert_eq!(ans_env.msg, ans);
        assert_eq!(ans_env.msg.name(), "light-answer");
        assert_eq!(ans_env.msg.case_id(), None);
        assert!(ans_env.msg.check_light_bounds(ans_bytes.len()).is_ok());
        assert!(is_light_b64(&b64(&ans_bytes)));

        // Bounds checks reject oversized header counts, malformed header lengths, and byte caps.
        assert!(ans_env
            .msg
            .check_light_bounds(LIGHT_MAX_ANSWER_BYTES + 1)
            .is_err());
        let bad_hdr_len = Msg::LightAnswer {
            id: "01".repeat(16),
            ask_hash: ask_hash.clone(),
            tip_height: 102,
            tip_hash: "dd".repeat(32),
            headers_from: 101,
            headers: vec![vec![0x11; 79]],
            txs: vec![],
            outputs: vec![],
            records: vec![],
            records_through: (102, u32::MAX),
            covers: vec![],
        };
        assert!(bad_hdr_len.check_light_bounds(100).is_err());

        let too_many_hdrs = Msg::LightAnswer {
            id: "01".repeat(16),
            ask_hash: ask_hash.clone(),
            tip_height: 3000,
            tip_hash: "dd".repeat(32),
            headers_from: 1,
            headers: vec![vec![0u8; 80]; LIGHT_MAX_HEADERS + 1],
            txs: vec![],
            outputs: vec![],
            records: vec![],
            records_through: (3000, u32::MAX),
            covers: vec![],
        };
        assert!(too_many_hdrs.check_light_bounds(200_000).is_err());

        // Tampering with any byte (e.g. covers or outputs) breaks signature verification.
        let mut tampered = ans_bytes.clone();
        let mid = tampered.len() / 2;
        tampered[mid] ^= 0xff;
        assert!(verify(&tampered).is_err());

        // Empty-set answer still signs and verifies cleanly (§7.2 omission accountability).
        let empty = Msg::LightAnswer {
            id: "01".repeat(16),
            ask_hash,
            tip_height: 102,
            tip_hash: "dd".repeat(32),
            headers_from: 102,
            headers: vec![],
            txs: vec![],
            outputs: vec![],
            records: vec![],
            records_through: (102, u32::MAX),
            covers: vec![],
        };
        let empty_bytes = sign(&core, 102, empty.clone());
        assert_eq!(verify(&empty_bytes).unwrap().msg, empty);
    }
}

#[cfg(test)]
mod seat_class_tests {
    use super::*;

    #[test]
    fn open_seat_cap_matches_spec_table() {
        // §5.2: 3, 5, 8, 12 seats keep at least 1, 1, 2, 3 open
        for (n, open) in [(3usize, 1usize), (5, 1), (8, 2), (12, 3), (1, 1), (2, 1), (4, 1)] {
            assert_eq!(min_open_seats(n), open, "n = {n}");
        }
        assert!(SeatClass { count: 1, min_bond_sats: 10, min_labor: 0, package: None }.admits(10, 0));
        assert!(!SeatClass { count: 1, min_bond_sats: 10, min_labor: 3, package: None }.admits(10, 2));
    }
}
