//! Deterministic seat ranking, timely release, and silent no-show strike accounting
//! (Specification §3.2, §5.2, §11.5 — PR #48).
//!
//! Ranking order at window close:
//!   1. Clean no-show standing (`clean_no_show == true` ahead of struck responders)
//!   2. Labor Score descending (only un-falsifiable, non-buyable credibility marker)
//!   3. For established responders (`labor_score > 0`): coarse ETA band ascending -> bond descending -> hash
//!      For unproven newcomers (`labor_score == 0`): bond descending -> hash (ignoring self-reported
//!      ETA so fresh stalker/Sybil keys cannot beat honest newcomers by spoofing `ETA = 1 s`).
//!
//! Supports optional caller-configured `min_labor_score` with graceful step-down when
//! `stepdown_if_unfilled == true` (default).

use std::collections::VecDeque;

/// Soft rolling-window cap on free `Release` opt-outs per responder over their last 20 seated cases.
pub const RELEASE_WINDOW_CASES: usize = 20;
pub const FREE_RELEASES_IN_WINDOW: usize = 2;
/// Cooldown length (in blocks, ~24 h on mainnet) after a 2nd silent no-show or release-cap breach.
pub const NOSHOW_COOLDOWN_BLOCKS: u32 = 144;
/// Minimum deadline grace margin in seconds (5 minutes) on top of claimed ETA.
pub const MIN_DEADLINE_MARGIN_SECS: u32 = 300;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum TravelMode {
    Walk,
    Bike,
    Car,
}

impl TravelMode {
    pub fn parse(s: &str) -> Self {
        match s.trim().to_ascii_lowercase().as_str() {
            "bike" | "bicycle" | "moto" => TravelMode::Bike,
            "car" | "drive" | "vehicle" => TravelMode::Car,
            _ => TravelMode::Walk,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            TravelMode::Walk => "walk",
            TravelMode::Bike => "bike",
            TravelMode::Car => "car",
        }
    }

    /// Conservative urban road-speed estimate in metres per second.
    pub fn speed_mps(self) -> f64 {
        match self {
            TravelMode::Walk => 1.4,
            TravelMode::Bike => 4.2,
            TravelMode::Car => 10.0,
        }
    }
}

/// Estimates arrival ETA in seconds from straight-line distance (with 1.3x road factor) and mode.
pub fn estimate_eta_secs(distance_m: f64, mode: TravelMode) -> u32 {
    if !distance_m.is_finite() || distance_m <= 0.0 {
        return 60;
    }
    let road_m = distance_m * 1.3;
    (road_m / mode.speed_mps()).ceil().clamp(30.0, 7_200.0) as u32
}

/// Verifier-computed coarse ETA band (never trusted directly from the client):
/// 0 = <3 min, 1 = 3–7 min, 2 = 7–15 min, 3 = >15 min.
pub fn coarse_eta_band(eta_secs: u32) -> u8 {
    match eta_secs {
        0..=179 => 0,
        180..=419 => 1,
        420..=899 => 2,
        _ => 3,
    }
}

/// Seat deadline in seconds from seating: `stated ETA + max(5 min, 0.5 * ETA)` (= `max(ETA + 5m, 1.5 * ETA)`).
pub fn seat_deadline_secs(claimed_eta_secs: u32) -> u32 {
    // §5.2: the stated time plus a margin of the greater of 5 minutes and 1.5 times the stated time
    let margin = (claimed_eta_secs.saturating_mul(3) / 2).max(MIN_DEADLINE_MARGIN_SECS);
    claimed_eta_secs.saturating_add(margin)
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct SeatCandidate {
    pub pubkey: String,
    pub labor_score: u32,
    pub clean_no_show: bool,
    pub claimed_eta_secs: u32,
    pub bond_sats: u64,
    pub accept_hash: String,
}

fn rank_key(c: &SeatCandidate) -> (u8, std::cmp::Reverse<u32>, u8, std::cmp::Reverse<u64>, &str) {
    let struck_tier = if c.clean_no_show { 0u8 } else { 1u8 };
    // Unproven newcomers (labor_score == 0) are not ranked by self-reported ETA so a fresh
    // stalker/Sybil claiming ETA=1s cannot jump ahead of honest newcomers.
    let eta_band = if c.labor_score > 0 {
        coarse_eta_band(c.claimed_eta_secs)
    } else {
        u8::MAX
    };
    (
        struck_tier,
        std::cmp::Reverse(c.labor_score),
        eta_band,
        std::cmp::Reverse(c.bond_sats),
        c.accept_hash.as_str(),
    )
}

/// Deterministically ranks `candidates` and splits them into `(seated, standby)`.
///
/// Honors `min_labor_score` first; if fewer than `max_seats` qualify and `stepdown_if_unfilled`
/// is `true`, unfilled seats step down gracefully (`labor_score >= 1`, then any bonded candidate)
/// while keeping strict Labor-Score-first ordering.
pub fn rank_seats(
    candidates: &[SeatCandidate],
    max_seats: usize,
    min_labor_score: u32,
    stepdown_if_unfilled: bool,
) -> (Vec<SeatCandidate>, Vec<SeatCandidate>) {
    if max_seats == 0 || candidates.is_empty() {
        return (Vec::new(), candidates.to_vec());
    }
    let mut sorted = candidates.to_vec();
    sorted.sort_by(|a, b| rank_key(a).cmp(&rank_key(b)));

    let mut seated: Vec<SeatCandidate> = Vec::with_capacity(max_seats.min(sorted.len()));
    let mut remaining: Vec<SeatCandidate> = Vec::with_capacity(sorted.len());

    // Pass 1: candidates meeting caller's min_labor_score
    for c in sorted {
        if seated.len() < max_seats && c.labor_score >= min_labor_score {
            seated.push(c);
        } else {
            remaining.push(c);
        }
    }

    // Pass 2 (optional graceful step-down): fill remaining seats from veterans (>=1) then any bonded
    if stepdown_if_unfilled && seated.len() < max_seats && min_labor_score > 0 {
        let mut leftover = Vec::new();
        for c in remaining {
            if seated.len() < max_seats && c.labor_score >= 1 {
                seated.push(c);
            } else {
                leftover.push(c);
            }
        }
        remaining = Vec::new();
        for c in leftover {
            if seated.len() < max_seats {
                seated.push(c);
            } else {
                remaining.push(c);
            }
        }
    }

    (seated, remaining)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettledSeatOutcome {
    /// Responder arrived and had Q1 attendance attested (or arbitration excused force majeure).
    AttendedOrExcused,
    /// Responder logged `Release` before its seat deadline (plus block-spacing grace).
    TimelyRelease,
    /// Seated in final roster, no timely `Release`, Q1 not attested, and not excused.
    SilentNoShow,
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum StandingStatus {
    Clean,
    Demoted,
    CooldownUntil(u32),
    Suspended,
}

/// Deterministic rolling-window tracker for a responder's last 20 settled seated cases.
#[derive(Clone, Debug, Default)]
pub struct ResponderStanding {
    recent: VecDeque<(u32, SettledSeatOutcome)>,
    cooldown_until: u32,
    suspended: bool,
}

impl ResponderStanding {
    pub fn record(&mut self, settled_height: u32, outcome: SettledSeatOutcome) {
        self.recent.push_back((settled_height, outcome));
        while self.recent.len() > RELEASE_WINDOW_CASES {
            self.recent.pop_front();
        }
        let silent_strikes = self
            .recent
            .iter()
            .filter(|(_, o)| *o == SettledSeatOutcome::SilentNoShow)
            .count();
        let releases = self
            .recent
            .iter()
            .filter(|(_, o)| *o == SettledSeatOutcome::TimelyRelease)
            .count();

        if silent_strikes >= 3 {
            self.suspended = true;
        } else if silent_strikes == 2 || releases > FREE_RELEASES_IN_WINDOW {
            self.cooldown_until = self
                .cooldown_until
                .max(settled_height.saturating_add(NOSHOW_COOLDOWN_BLOCKS));
        }
    }

    pub fn status_at(&self, current_height: u32) -> StandingStatus {
        if self.suspended {
            return StandingStatus::Suspended;
        }
        if current_height < self.cooldown_until {
            return StandingStatus::CooldownUntil(self.cooldown_until);
        }
        let has_strike = self
            .recent
            .iter()
            .any(|(_, o)| *o == SettledSeatOutcome::SilentNoShow);
        if has_strike {
            StandingStatus::Demoted
        } else {
            StandingStatus::Clean
        }
    }

    pub fn is_clean_at(&self, current_height: u32) -> bool {
        self.status_at(current_height) == StandingStatus::Clean
    }
}

/// Evaluates whether a `Release` logged `elapsed_secs` after seating is timely (free) vs. late
/// (counts as a silent no-show unless excused in arbitration). Includes `block_grace_secs` for
/// Bitcoin block-spacing variance when replayed from anchored checkpoints.
pub fn is_release_timely(claimed_eta_secs: u32, elapsed_secs: u32, block_grace_secs: u32) -> bool {
    elapsed_secs <= seat_deadline_secs(claimed_eta_secs).saturating_add(block_grace_secs)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn cand(pk: &str, labor: u32, clean: bool, eta: u32, bond: u64, h: &str) -> SeatCandidate {
        SeatCandidate {
            pubkey: pk.into(),
            labor_score: labor,
            clean_no_show: clean,
            claimed_eta_secs: eta,
            bond_sats: bond,
            accept_hash: h.into(),
        }
    }

    #[test]
    fn labor_score_beats_spoofed_eta_and_newcomers_ignore_spoofed_eta() {
        let cands = vec![
            cand("sybil1", 0, true, 1, 100_000, "0001"),
            cand("vet_far", 12, true, 480, 100_000, "ffff"),
            cand("vet_near", 12, true, 150, 100_000, "eeee"),
            cand("new_rich", 0, true, 500, 250_000, "9999"),
            cand("struck_vet", 50, false, 60, 500_000, "0000"),
        ];
        let (seated, standby) = rank_seats(&cands, 3, 0, true);
        let ids: Vec<&str> = seated.iter().map(|c| c.pubkey.as_str()).collect();
        // 1. vet_near (clean, labor 12, band 0), 2. vet_far (clean, labor 12, band 2),
        // 3. new_rich (clean, labor 0, higher bond beats sybil1's spoofed ETA=1s!)
        assert_eq!(ids, vec!["vet_near", "vet_far", "new_rich"]);
        assert_eq!(standby.len(), 2);
        assert_eq!(standby[1].pubkey, "struck_vet");
    }

    #[test]
    fn min_labor_score_steps_down_gracefully_or_enforces_hard_floor() {
        let cands = vec![
            cand("vet1", 15, true, 240, 100_000, "a"),
            cand("vet2", 4, true, 240, 100_000, "b"),
            cand("new1", 0, true, 180, 100_000, "c"),
        ];
        // Graceful step-down fills all 3 seats even though only vet1 meets min_labor_score=10
        let (seated_soft, _) = rank_seats(&cands, 3, 10, true);
        assert_eq!(seated_soft.len(), 3);
        assert_eq!(seated_soft[0].pubkey, "vet1");
        assert_eq!(seated_soft[1].pubkey, "vet2");
        assert_eq!(seated_soft[2].pubkey, "new1");

        // Hard floor seats only vet1
        let (seated_hard, standby_hard) = rank_seats(&cands, 3, 10, false);
        assert_eq!(seated_hard.len(), 1);
        assert_eq!(seated_hard[0].pubkey, "vet1");
        assert_eq!(standby_hard.len(), 2);
    }

    #[test]
    fn standing_strike_ladder_and_release_cap() {
        let mut st = ResponderStanding::default();
        assert_eq!(st.status_at(100), StandingStatus::Clean);

        // Two free releases within window -> still clean
        st.record(100, SettledSeatOutcome::TimelyRelease);
        st.record(110, SettledSeatOutcome::TimelyRelease);
        assert_eq!(st.status_at(120), StandingStatus::Clean);

        // 3rd release in 20 cases -> cooldown (anti-address-farming cap)
        st.record(120, SettledSeatOutcome::TimelyRelease);
        assert_eq!(st.status_at(121), StandingStatus::CooldownUntil(120 + NOSHOW_COOLDOWN_BLOCKS));
        assert_eq!(st.status_at(300), StandingStatus::Clean);

        // Silent no-show ladder: 1st demotes, 2nd cooldown, 3rd suspends
        let mut st2 = ResponderStanding::default();
        st2.record(500, SettledSeatOutcome::SilentNoShow);
        assert_eq!(st2.status_at(501), StandingStatus::Demoted);
        st2.record(510, SettledSeatOutcome::SilentNoShow);
        assert_eq!(st2.status_at(511), StandingStatus::CooldownUntil(510 + NOSHOW_COOLDOWN_BLOCKS));
        st2.record(700, SettledSeatOutcome::SilentNoShow);
        assert_eq!(st2.status_at(701), StandingStatus::Suspended);

        // Timely vs late release deadline check
        assert!(is_release_timely(200, 500, 0));   // 200 + max(300, 100) = 500s
        assert!(!is_release_timely(200, 501, 0));
        assert!(is_release_timely(200, 560, 60));  // within 60s block grace
    }
}
