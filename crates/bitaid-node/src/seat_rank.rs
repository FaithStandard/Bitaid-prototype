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

use std::collections::{HashMap, HashSet, VecDeque};

/// Soft rolling-window cap on free `Release` opt-outs per responder over their last 20 seated cases.
pub const RELEASE_WINDOW_CASES: usize = 20;
pub const FREE_RELEASES_IN_WINDOW: usize = 2;
/// Cooldown length (in blocks, ~24 h on mainnet) after a 2nd silent no-show or release-cap breach.
pub const NOSHOW_COOLDOWN_BLOCKS: u32 = 144;
/// Base cooldown length (in blocks, ~7 days on mainnet) after a 3rd honest Q4=False finding
/// within the rolling 20-case window (doubling on each further Q4=False, PR #68).
pub const Q4_BASE_COOLDOWN_BLOCKS: u32 = 1_008;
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

/// One restricted seat class as the ranking sees it (§5.2): `count` seats for units with at least
/// `min_bond_sats` personal bond and `min_labor` Labor Score.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct ClassBar {
    pub count: usize,
    pub min_bond_sats: u64,
    pub min_labor: u32,
}

/// Initial seating with restricted seat classes (§5.2 / §3.6, PR #74).
///
/// Restricted seats are filled first, class by class in committed order, each by the best-ranked
/// unit with a majority-witnessed timely accept. An unmet seat relaxes at the bar hold
/// deadline and joins the open seats. The open and relaxed seats then go to the best-ranked remaining
/// units, which may include units that meet a bar. Returns `(seated, relaxed)`, where `relaxed`
/// lists `(class index, seats relaxed)`. Deterministic, so every node and auditor recomputes it.
pub fn rank_seats_with_classes(
    candidates: &[SeatCandidate],
    max_seats: usize,
    classes: &[ClassBar],
    timely: &std::collections::HashSet<String>,
) -> (Vec<SeatCandidate>, Vec<(usize, usize)>) {
    let mut sorted = candidates.to_vec();
    sorted.sort_by(|a, b| rank_key(a).cmp(&rank_key(b)));
    let mut taken = vec![false; sorted.len()];
    let mut seated = Vec::with_capacity(max_seats);
    let mut relaxed = Vec::new();
    let mut open = max_seats.saturating_sub(classes.iter().map(|c| c.count).sum::<usize>());
    for (ci, class) in classes.iter().enumerate() {
        let mut filled = 0usize;
        for (i, c) in sorted.iter().enumerate() {
            if filled == class.count || seated.len() == max_seats {
                break;
            }
            if !taken[i]
                && timely.contains(&c.accept_hash)
                && c.bond_sats >= class.min_bond_sats
                && c.labor_score >= class.min_labor
            {
                taken[i] = true;
                seated.push(c.clone());
                filled += 1;
            }
        }
        if filled < class.count {
            relaxed.push((ci, class.count - filled));
            open += class.count - filled;
        }
    }
    for (i, c) in sorted.iter().enumerate() {
        if open == 0 || seated.len() == max_seats {
            break;
        }
        if !taken[i] {
            taken[i] = true;
            seated.push(c.clone());
            open -= 1;
        }
    }
    (seated, relaxed)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SettledSeatOutcome {
    /// Responder arrived and had Q1 attendance attested (or arbitration excused force majeure).
    AttendedOrExcused,
    /// Non-malicious C2.1 Q4=False failure: unpaid, zero labor credit, standing recurrence ladder (PR #68).
    Q4Fault,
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
    total_q4_faults: u32,
}

impl ResponderStanding {
    pub fn q4_faults_in_window(&self) -> usize {
        self.recent
            .iter()
            .filter(|(_, o)| *o == SettledSeatOutcome::Q4Fault)
            .count()
    }

    pub fn total_q4_faults(&self) -> u32 {
        self.total_q4_faults
    }

    pub fn record(&mut self, settled_height: u32, outcome: SettledSeatOutcome) {
        if outcome == SettledSeatOutcome::Q4Fault {
            self.total_q4_faults = self.total_q4_faults.saturating_add(1);
        }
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
        let q4_win = self.q4_faults_in_window();

        if silent_strikes >= 3 {
            self.suspended = true;
        } else if silent_strikes == 2 || releases > FREE_RELEASES_IN_WINDOW {
            self.cooldown_until = self
                .cooldown_until
                .max(settled_height.saturating_add(NOSHOW_COOLDOWN_BLOCKS));
        }
        if q4_win >= 3 {
            let mult = 1u32 << (q4_win - 3).min(10);
            let blocks = Q4_BASE_COOLDOWN_BLOCKS.saturating_mul(mult);
            self.cooldown_until = self
                .cooldown_until
                .max(settled_height.saturating_add(blocks));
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
        if has_strike || self.q4_faults_in_window() >= 2 {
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

#[derive(Default)]
struct CaseReplayAcc {
    caller: Option<String>,
    template: Option<crate::wire::Template>,
    /// Highest-version roster: (set_version, seats, roster_height)
    final_roster: Option<(u32, Vec<String>, u32)>,
    /// Every pubkey seated in any roster version of this case (for pre-conf release accounting)
    ever_seated: HashSet<String>,
    /// Responder pubkey -> release height
    releases: HashMap<String, u32>,
    /// Responder pubkey -> (accept height, claimed ETA), its first Accept: a release counts as timely
    /// only before that seat's deadline (§5.2), so the seat could still go to someone else
    accepts: HashMap<String, (u32, u32)>,
    /// Attending ballot reveals: sender -> (ballot, reveal_height)
    ballot_reveals: HashMap<String, (crate::wire::Ballot, u32)>,
    /// Arbitration verdict reveals (non-review tiers < 100): tier -> sender -> (verdict, height)
    verdict_reveals: HashMap<u32, HashMap<String, (crate::wire::Ballot, u32)>>,
    /// Caller's normal-PIN cancellation height (§11.5, PR #50): cancellation payouts earn 0 Labor Score
    cancelled_at: Option<u32>,
}

/// Blocks per seat deadline when replaying: heights are all a replay has, so the deadline in seconds
/// is counted at the nominal block spacing (600 s) plus one block of grace. On faster test chains
/// this is only more lenient.
const NOMINAL_BLOCK_SECS: u32 = 600;

/// Whether a release logged at `rel_h` came before the seat's deadline (§5.2), counted at the
/// nominal 600 s/block spacing plus one block of grace.
///
/// Uses the responder's first `Accept` `(accept_h, claimed_eta_secs)` when present; if `Accept` is
/// absent from local history, falls back to `roster_h` with the minimum 5-minute deadline margin so
/// missing local history cannot turn a late release into a free one.
/// Extra blocks of grace on the release deadline (`BITAID_SEAT_GRACE_BLOCKS`, default 0). A test knob
/// like `BITAID_DRAW_BLOCKS`: every node of a network must use the same value. On regtest the nodes
/// mine on demand (each responder confirms its bond with a block of its own), so several blocks can
/// pass within seconds of an accept and a deadline sized for 10-minute blocks reads as long past.
fn seat_grace_blocks() -> u32 {
    crate::config::var("BITAID_SEAT_GRACE_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(0)
}

pub(crate) fn release_is_timely_at(
    accept: Option<(u32, u32)>,
    roster_h: Option<u32>,
    rel_h: u32,
) -> bool {
    match accept {
        Some((acc_h, eta)) => {
            // +2 nominal blocks of grace cuts Poisson false-late tail for short ETAs from 4.7% to <1% (§5.2)
            let blocks =
                seat_deadline_secs(eta).div_ceil(NOMINAL_BLOCK_SECS) + 2 + seat_grace_blocks();
            rel_h <= acc_h.saturating_add(blocks)
        }
        None => match roster_h {
            Some(rh) => {
                let blocks =
                    seat_deadline_secs(0).div_ceil(NOMINAL_BLOCK_SECS) + 2 + seat_grace_blocks();
                rel_h <= rh.saturating_add(blocks)
            }
            None => true,
        },
    }
}

fn release_is_timely(acc: &CaseReplayAcc, pk: &str, rel_h: u32) -> bool {
    release_is_timely_at(
        acc.accepts.get(pk).copied(),
        acc.final_roster.as_ref().map(|(_, _, h)| *h),
        rel_h,
    )
}

fn collect_ordered_cases(history: &[crate::wire::Envelope]) -> Vec<(u32, String, CaseReplayAcc)> {
    use crate::wire::Msg;

    let mut cases: HashMap<String, CaseReplayAcc> = HashMap::new();
    for env in history {
        let Some(cid) = env.msg.case_id() else {
            continue;
        };
        let acc = cases.entry(cid.to_string()).or_default();
        match &env.msg {
            Msg::Alert { template, .. } => {
                acc.caller.get_or_insert_with(|| env.sender.clone());
                acc.template.get_or_insert_with(|| template.clone());
            }
            Msg::Roster {
                set_version, seats, ..
            } => {
                if acc.caller.as_ref().is_some_and(|c| c != &env.sender) {
                    continue;
                }
                for pk in seats {
                    acc.ever_seated.insert(pk.clone());
                }
                let replace = acc
                    .final_roster
                    .as_ref()
                    .map(|(v, _, _)| *set_version >= *v)
                    .unwrap_or(true);
                if replace {
                    acc.final_roster = Some((*set_version, seats.clone(), env.height));
                }
            }
            Msg::Accept {
                claimed_eta_secs, ..
            } => {
                acc.accepts
                    .entry(env.sender.clone())
                    .or_insert((env.height, *claimed_eta_secs));
            }
            Msg::Release { at_height, .. } => {
                let h = (*at_height).max(env.height);
                acc.releases.entry(env.sender.clone()).or_insert(h);
            }
            Msg::Cancel { at_height, .. } => {
                // Require known caller (never accept Cancel when acc.caller is None)
                if acc.caller.as_ref().is_some_and(|c| c == &env.sender) {
                    acc.cancelled_at.get_or_insert((*at_height).max(env.height));
                }
            }
            Msg::BallotReveal { ballot, .. } => {
                acc.ballot_reveals
                    .entry(env.sender.clone())
                    .or_insert_with(|| (ballot.clone(), env.height));
            }
            Msg::VerdictReveal { tier, verdict, .. } if *tier < 100 => {
                acc.verdict_reveals
                    .entry(*tier)
                    .or_default()
                    .entry(env.sender.clone())
                    .or_insert_with(|| (verdict.clone(), env.height));
            }
            _ => {}
        }
    }

    // Order cases chronologically by settled height (tie-break by case_id) for the rolling 20-case window
    let mut ordered: Vec<(u32, String, CaseReplayAcc)> = cases
        .into_iter()
        .map(|(cid, acc)| {
            let max_verdict_h = acc
                .verdict_reveals
                .values()
                .flat_map(|m| m.values().map(|(_, h)| *h))
                .max();
            let max_ballot_h = acc.ballot_reveals.values().map(|(_, h)| *h).max();
            let roster_h = acc.final_roster.as_ref().map(|(_, _, h)| *h).unwrap_or(0);
            let max_rel_h = acc.releases.values().copied().max().unwrap_or(0);
            let settled_h = max_verdict_h
                .or(max_ballot_h)
                .unwrap_or_else(|| roster_h.max(max_rel_h));
            (settled_h, cid, acc)
        })
        .collect();
    ordered.sort_by(|a, b| a.0.cmp(&b.0).then_with(|| a.1.cmp(&b.1)));
    ordered
}

fn deciding_ballots<'a>(
    acc: &'a CaseReplayAcc,
    final_seats: &[String],
) -> (Vec<&'a crate::wire::Ballot>, bool) {
    let best_tier = acc
        .verdict_reveals
        .iter()
        .filter(|(_, m)| !m.is_empty())
        .map(|(t, _)| *t)
        .max();

    if let Some(t) = best_tier {
        let v: Vec<&crate::wire::Ballot> =
            acc.verdict_reveals[&t].values().map(|(b, _)| b).collect();
        (v, true)
    } else {
        let seated_reveals: Vec<&crate::wire::Ballot> = acc
            .ballot_reveals
            .iter()
            .filter(|(sender, _)| final_seats.contains(*sender))
            .map(|(_, (b, _))| b)
            .collect();
        if 5 * seated_reveals.len() >= 4 * final_seats.len() && !seated_reveals.is_empty() {
            (seated_reveals, false)
        } else {
            (Vec::new(), false)
        }
    }
}

/// Replays settled cases from signed message history (`n.history`) to compute each responder's
/// deterministic `(labor_score, ResponderStanding)` (§5.2, §11.5, PR #48).
///
/// - Seated responders with Q1+Q2 (`Documentation`) or Q1+Q3 (`Intervention`) attested by the
///   deciding vote earn `+1` Labor Score and record `AttendedOrExcused`.
/// - Seated responders who sent `Msg::Release` (including before confirmation in an earlier roster
///   version) record `TimelyRelease` so the 2-in-20 anti-address-farming cap is enforced.
/// - Seated responders in a settled case with neither Q1 attendance nor `Msg::Release` record
///   `SilentNoShow` (driving the 1st-demote / 2nd-cooldown / 3rd-suspend ladder).
pub fn replay_responder_standings(
    history: &[crate::wire::Envelope],
) -> HashMap<String, (u32, ResponderStanding)> {
    use crate::wire::Class;

    let ordered = collect_ordered_cases(history);
    let mut out: HashMap<String, (u32, ResponderStanding)> = HashMap::new();

    for (settled_h, _cid, acc) in ordered {
        let final_seats: Vec<String> = acc
            .final_roster
            .as_ref()
            .map(|(_, s, _)| s.clone())
            .unwrap_or_default();

        // 1. Account for pre-confirmation releases by responders who were seated in an earlier
        //    roster version and replaced before final roster.
        let mut early_released: Vec<(&String, u32)> = acc
            .ever_seated
            .iter()
            .filter(|pk| !final_seats.contains(*pk))
            .filter_map(|pk| acc.releases.get(pk).map(|&h| (pk, h)))
            .collect();
        early_released.sort_by(|a, b| a.1.cmp(&b.1).then_with(|| a.0.cmp(b.0)));
        for (pk, rel_h) in early_released {
            let entry = out.entry(pk.clone()).or_default();
            entry.1.record(rel_h, SettledSeatOutcome::TimelyRelease);
        }

        if final_seats.is_empty() {
            continue;
        }

        // 2. Pick authoritative deciding vote: highest arbitration tier verdicts if any, else
        //    attending ballots reaching 80% supermajority of seats.
        let (ballots, is_panel) = deciding_ballots(&acc, &final_seats);

        if ballots.is_empty() {
            // Cancelled case settled via decide_cancel (no ballots): 0 Labor Score, no no-show
            // for non-released seats; explicit releases still count in the 20-case window.
            if let Some(cancel_h) = acc.cancelled_at {
                for pk in &final_seats {
                    let entry = out.entry(pk.clone()).or_default();
                    if let Some(&rel_h) = acc.releases.get(pk) {
                        entry.1.record(rel_h, SettledSeatOutcome::TimelyRelease);
                    } else {
                        entry
                            .1
                            .record(cancel_h, SettledSeatOutcome::AttendedOrExcused);
                    }
                }
                continue;
            }
            // Unsettled / open case: still record explicit timely releases by seated responders.
            for pk in &final_seats {
                if let Some(&rel_h) = acc.releases.get(pk) {
                    let entry = out.entry(pk.clone()).or_default();
                    entry.1.record(rel_h, SettledSeatOutcome::TimelyRelease);
                }
            }
            continue;
        }

        // 3. Score each final seat deterministically.
        for (seat_idx, pk) in final_seats.iter().enumerate() {
            let attended_votes = ballots
                .iter()
                .filter(|b| {
                    b.acts.iter().any(|act| {
                        act.seat as usize == seat_idx
                            && matches!(act.class, Class::Documentation | Class::Intervention)
                    })
                })
                .count();
            let attended = if is_panel {
                2 * attended_votes > ballots.len()
            } else {
                5 * attended_votes >= 4 * final_seats.len()
            };
            // on the scene without a credited act (Class::Present): no labor, but not a no-show either
            let present_votes = ballots
                .iter()
                .filter(|b| {
                    b.acts
                        .iter()
                        .any(|act| act.seat as usize == seat_idx && act.class == Class::Present)
                })
                .count();
            let present = if is_panel {
                2 * (attended_votes + present_votes) > ballots.len()
            } else {
                5 * (attended_votes + present_votes) >= 4 * final_seats.len()
            };
            let q4_votes = ballots
                .iter()
                .filter(|b| b.q4_faults.contains(&(seat_idx as u8)))
                .count();
            let q4_at_fault = if is_panel {
                2 * q4_votes > ballots.len()
            } else {
                5 * q4_votes >= 4 * final_seats.len()
            };
            // Panel-only C2.1 Q6 GrossNegligence finding: resets labor standing to zero (never suspended).
            let gross_q6 = is_panel
                && 2 * ballots
                    .iter()
                    .filter(|b| {
                        b.faults.iter().any(|f| {
                            f.seat as usize == seat_idx
                                && f.severity == crate::wire::Severity::GrossNegligence
                        })
                    })
                    .count()
                    > ballots.len();
            let entry = out.entry(pk.clone()).or_default();
            if gross_q6 {
                entry.0 = 0;
                entry
                    .1
                    .record(settled_h, SettledSeatOutcome::AttendedOrExcused);
            } else if q4_at_fault {
                // PR #68: honest Q4=False earns zero labor credit and enters the standing recurrence ladder.
                entry.1.record(settled_h, SettledSeatOutcome::Q4Fault);
            } else if attended {
                // Ballots settled a real threat: earn +1 Labor Score
                entry.0 = entry.0.saturating_add(1);
                entry
                    .1
                    .record(settled_h, SettledSeatOutcome::AttendedOrExcused);
            } else if present {
                entry
                    .1
                    .record(settled_h, SettledSeatOutcome::AttendedOrExcused);
            } else if let Some(&rel_h) = acc
                .releases
                .get(pk)
                .filter(|&&h| release_is_timely(&acc, pk, h))
            {
                entry.1.record(rel_h, SettledSeatOutcome::TimelyRelease);
            } else {
                // no release, or one logged after the seat's deadline, once the rescue it held
                // up was over: not coming (§5.2)
                entry.1.record(settled_h, SettledSeatOutcome::SilentNoShow);
            }
        }
    }

    out
}

/// One settled case's pre-grid exact labor share for a seated responder (`§5.2`, PR #63),
/// alongside whether the case achieved its intervention outcome.
#[derive(Clone, Debug, PartialEq)]
pub struct ExactLaborEntry {
    pub case_id: String,
    pub settled_height: u32,
    pub class: crate::wire::Class,
    pub outcome_achieved: bool,
    pub share_num: u64,
    pub share_den: u64,
}

impl ExactLaborEntry {
    pub fn share_f64(&self) -> f64 {
        if self.share_den == 0 {
            0.0
        } else {
            self.share_num as f64 / self.share_den as f64
        }
    }
}

/// Exact-share labor replay summary for one responder across settled cases.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ExactLaborSummary {
    pub entries: Vec<ExactLaborEntry>,
    pub total_exact_share: f64,
    pub successful_count: u32,
    pub failed_attempt_count: u32,
}

fn gcd_u64(mut a: u64, mut b: u64) -> u64 {
    while b != 0 {
        let r = a % b;
        a = b;
        b = r;
    }
    a.max(1)
}

/// Replays exact pre-grid labor shares from signed history (`§5.2`, PR #63):
/// - Uses integer ratios from `settle::exact_weight_ratios` (no 10%-grid rounding).
/// - Counts genuine failed intervention attempts (`outcome_achieved == false`) while recording
///   `outcome_achieved` beside each entry.
/// - Only seats excluded for `faults` are zeroed (`q4_faults` preserves labor credit).
pub fn replay_exact_labor(history: &[crate::wire::Envelope]) -> HashMap<String, ExactLaborSummary> {
    use crate::wire::Class;

    let ordered = collect_ordered_cases(history);
    let mut out: HashMap<String, ExactLaborSummary> = HashMap::new();

    for (settled_h, cid, acc) in ordered {
        let final_seats: Vec<String> = acc
            .final_roster
            .as_ref()
            .map(|(_, s, _)| s.clone())
            .unwrap_or_default();
        if final_seats.is_empty() {
            continue;
        }
        let (ballots, is_panel) = deciding_ballots(&acc, &final_seats);
        if ballots.is_empty() {
            continue;
        }
        let clears = |count: usize| -> bool {
            if is_panel {
                2 * count > ballots.len()
            } else {
                5 * count >= 4 * final_seats.len()
            }
        };
        let misuse_votes = ballots.iter().filter(|b| b.misuse).count();
        if clears(misuse_votes) {
            continue;
        }
        let achieved_votes = ballots.iter().filter(|b| b.outcome_achieved).count();
        let outcome_achieved = clears(achieved_votes);

        let classes: Vec<Class> = (0..final_seats.len())
            .map(|seat_idx| {
                let int_votes = ballots
                    .iter()
                    .filter(|b| {
                        b.acts
                            .iter()
                            .any(|a| a.seat as usize == seat_idx && a.class == Class::Intervention)
                    })
                    .count();
                if clears(int_votes) {
                    return Class::Intervention;
                }
                let doc_votes = ballots
                    .iter()
                    .filter(|b| {
                        b.acts
                            .iter()
                            .any(|a| a.seat as usize == seat_idx && a.class == Class::Documentation)
                    })
                    .count();
                if clears(doc_votes) {
                    return Class::Documentation;
                }
                Class::None
            })
            .collect();

        let zero: Vec<usize> = (0..final_seats.len())
            .filter(|&seat_idx| {
                let f_votes = ballots
                    .iter()
                    .filter(|b| b.faults.iter().any(|f| f.seat as usize == seat_idx))
                    .count();
                clears(f_votes)
            })
            .collect();
        let q4_seats: Vec<usize> = (0..final_seats.len())
            .filter(|&seat_idx| {
                let q4_votes = ballots
                    .iter()
                    .filter(|b| b.q4_faults.contains(&(seat_idx as u8)))
                    .count();
                clears(q4_votes)
            })
            .collect();
        let gross_q6_seats: Vec<usize> = if is_panel {
            (0..final_seats.len())
                .filter(|&seat_idx| {
                    let q6_votes = ballots
                        .iter()
                        .filter(|b| {
                            b.faults.iter().any(|f| {
                                f.seat as usize == seat_idx
                                    && f.severity == crate::wire::Severity::GrossNegligence
                            })
                        })
                        .count();
                    clears(q6_votes)
                })
                .collect()
        } else {
            vec![]
        };

        let intervener_pct = acc
            .template
            .as_ref()
            .map(|t| t.intervener_pct)
            .unwrap_or(70);
        let (nums, den) = crate::settle::exact_weight_ratios(&classes, &zero, intervener_pct);
        for (seat_idx, pk) in final_seats.iter().enumerate() {
            if gross_q6_seats.contains(&seat_idx) {
                let summary = out.entry(pk.clone()).or_default();
                summary.entries.clear();
                summary.total_exact_share = 0.0;
                summary.successful_count = 0;
                summary.failed_attempt_count = 0;
                continue;
            }
            if den == 0 || q4_seats.contains(&seat_idx) {
                continue;
            }
            let num = nums[seat_idx];
            if num == 0 {
                continue;
            }
            let g = gcd_u64(num, den);
            let share_num = num / g;
            let share_den = den / g;
            let entry = ExactLaborEntry {
                case_id: cid.clone(),
                settled_height: settled_h,
                class: classes[seat_idx].clone(),
                outcome_achieved,
                share_num,
                share_den,
            };
            let summary = out.entry(pk.clone()).or_default();
            summary.total_exact_share += entry.share_f64();
            if outcome_achieved {
                summary.successful_count = summary.successful_count.saturating_add(1);
            } else {
                summary.failed_attempt_count = summary.failed_attempt_count.saturating_add(1);
            }
            summary.entries.push(entry);
        }
    }

    out
}

#[cfg(test)]
mod tests {
    #[test]
    fn classes_fill_restricted_first_then_open_by_rank_and_relax_unmet() {
        let c = |pk: &str, labor: u32, eta: u32, bond: u64| SeatCandidate {
            pubkey: pk.into(),
            labor_score: labor,
            clean_no_show: true,
            claimed_eta_secs: eta,
            bond_sats: bond,
            accept_hash: pk.into(),
        };
        // a, b, c are near veterans; w is a far veteran with a big bond; n is a newcomer
        let cands = vec![
            c("a", 9, 60, 1_000),
            c("b", 8, 60, 1_000),
            c("c", 7, 60, 1_000),
            c("w", 6, 1_000, 50_000),
            c("n", 0, 60, 90_000),
        ];
        let names = |v: &[SeatCandidate]| v.iter().map(|x| x.pubkey.clone()).collect::<Vec<_>>();
        let timely = cands.iter().map(|c| c.accept_hash.clone()).collect();
        let (s, r) = rank_seats_with_classes(&cands, 3, &[], &timely);
        assert_eq!(names(&s), ["a", "b", "c"]);
        assert!(r.is_empty());
        // one seat needing a 40k bond: best qualifying by rank is w (veteran) ahead of n (newcomer)
        let bar = ClassBar {
            count: 1,
            min_bond_sats: 40_000,
            min_labor: 0,
        };
        let (s, r) = rank_seats_with_classes(&cands, 3, &[bar], &timely);
        assert_eq!(names(&s), ["w", "a", "b"]);
        assert!(r.is_empty());
        // two such seats: w and n, one open seat to a
        let bar2 = ClassBar { count: 2, ..bar };
        assert_eq!(
            names(&rank_seats_with_classes(&cands, 3, &[bar2], &timely).0),
            ["w", "n", "a"]
        );
        // a bar nobody meets relaxes: the seat joins the open ones
        let none = ClassBar {
            count: 1,
            min_bond_sats: 1_000_000,
            min_labor: 0,
        };
        let (s, r) = rank_seats_with_classes(&cands, 3, &[none], &timely);
        assert_eq!(names(&s), ["a", "b", "c"]);
        assert_eq!(r, vec![(0, 1)]);
        // independent of input order
        let mut rev = cands.clone();
        rev.reverse();
        assert_eq!(
            rank_seats_with_classes(&rev, 3, &[bar2], &timely).0,
            rank_seats_with_classes(&cands, 3, &[bar2], &timely).0
        );
        // fewer candidates than seats: restricted first, nobody invented
        let (s, _) = rank_seats_with_classes(&cands[..2], 3, &[bar], &timely);
        assert_eq!(names(&s), ["a", "b"]);
        // w is better ranked but arrived after the hold. Only n keeps priority.
        let early = ["n".to_string()].into_iter().collect();
        let (s, r) = rank_seats_with_classes(&cands, 3, &[bar2], &early);
        assert_eq!(names(&s), ["n", "a", "b"]);
        assert_eq!(r, vec![(0, 1)]);
        // No timely match: late candidates still compete for open seats.
        let (s, r) = rank_seats_with_classes(&cands, 4, &[bar], &Default::default());
        assert_eq!(names(&s), ["a", "b", "c", "w"]);
        assert_eq!(r, vec![(0, 1)]);
    }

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
        assert_eq!(
            st.status_at(121),
            StandingStatus::CooldownUntil(120 + NOSHOW_COOLDOWN_BLOCKS)
        );
        assert_eq!(st.status_at(300), StandingStatus::Clean);

        // Silent no-show ladder: 1st demotes, 2nd cooldown, 3rd suspends
        let mut st2 = ResponderStanding::default();
        st2.record(500, SettledSeatOutcome::SilentNoShow);
        assert_eq!(st2.status_at(501), StandingStatus::Demoted);
        st2.record(510, SettledSeatOutcome::SilentNoShow);
        assert_eq!(
            st2.status_at(511),
            StandingStatus::CooldownUntil(510 + NOSHOW_COOLDOWN_BLOCKS)
        );
        st2.record(700, SettledSeatOutcome::SilentNoShow);
        assert_eq!(st2.status_at(701), StandingStatus::Suspended);

        // Timely vs late release deadline check
        assert!(is_release_timely(200, 500, 0)); // 200 + max(300, 300) = 500s
        assert!(!is_release_timely(200, 501, 0));
        assert!(is_release_timely(200, 560, 60)); // within 60s block grace
    }

    #[test]
    fn replay_standings_counts_labor_releases_and_silent_noshow() {
        use crate::wire::{Act, Ballot, Class, Envelope, Msg, VERSION};

        let mk_env = |height: u32, sender: &str, msg: Msg| Envelope {
            v: VERSION,
            height,
            sender: sender.into(),
            msg,
        };
        let mk_roster = |cid: &str, ver: u32, seats: Vec<&str>| Msg::Roster {
            case_id: cid.into(),
            set_version: ver,
            seats: seats.into_iter().map(String::from).collect(),
            musig_keys: vec![],
            payout_spks: vec![],
            oracle_nonces: vec![],
            refund_height: 200,
            incident_txid: "00".repeat(32),
            sealed_keys: vec![],
            archivists: vec![],
            caller_musig: String::new(),
            dropped_releases: vec![],
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: vec![],
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };
        let ballot_case1 = Ballot {
            acts: vec![
                Act {
                    seat: 0,
                    class: Class::Intervention,
                    footage: None,
                },
                Act {
                    seat: 1,
                    class: Class::None,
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
        let history = vec![
            // Roster v0 had r_early seated; r_early sent Release and was replaced by r_noshow in v1
            mk_env(
                100,
                "caller1",
                mk_roster("c1", 0, vec!["r_honest", "r_early"]),
            ),
            mk_env(
                100,
                "r_early",
                Msg::Release {
                    case_id: "c1".into(),
                    reason: "flat tire".into(),
                    at_height: 100,
                    seq: 1,
                },
            ),
            mk_env(
                101,
                "caller1",
                mk_roster("c1", 1, vec!["r_honest", "r_noshow"]),
            ),
            // Panel verdict settles c1: seat 0 (r_honest) attended, seat 1 (r_noshow) did not
            mk_env(
                110,
                "arb1",
                Msg::VerdictReveal {
                    case_id: "c1".into(),
                    tier: 1,
                    verdict: ballot_case1.clone(),
                    salt: "00".repeat(32),
                },
            ),
            mk_env(
                110,
                "arb2",
                Msg::VerdictReveal {
                    case_id: "c1".into(),
                    tier: 1,
                    verdict: ballot_case1,
                    salt: "11".repeat(32),
                },
            ),
        ];

        let standings = replay_responder_standings(&history);
        let (ls_honest, st_honest) = &standings["r_honest"];
        assert_eq!(*ls_honest, 1);
        assert_eq!(st_honest.status_at(120), StandingStatus::Clean);

        let (ls_noshow, st_noshow) = &standings["r_noshow"];
        assert_eq!(*ls_noshow, 0);
        assert_eq!(st_noshow.status_at(120), StandingStatus::Demoted);

        // Pre-conf release still counted in 20-case window (first release is free -> Clean)
        let (ls_early, st_early) = &standings["r_early"];
        assert_eq!(*ls_early, 0);
        assert_eq!(st_early.status_at(120), StandingStatus::Clean);
        // A release logged after the seat's deadline, once the rescue is over, is a silent no-show;
        // one inside the deadline stays free.
        let mk_accept = |cid: &str, eta: u32| Msg::Accept {
            case_id: cid.into(),
            musig_key: String::new(),
            bond: String::new(),
            bond_scoped: String::new(),
            bond_cold: String::new(),
            bond_fallback: 0,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            payout_spk: String::new(),
            mode: "walk".into(),
            claimed_eta_secs: eta,
            lat: None,
            lon: None,
            accuracy_m: None,
            offered_packages: vec![],
            twofa_sig: None,
        };
        let mk_release = |cid: &str, h: u32| Msg::Release {
            case_id: cid.into(),
            reason: "late".into(),
            at_height: h,
            seq: 1,
        };
        let none_ballot = Ballot {
            acts: vec![
                Act {
                    seat: 0,
                    class: Class::None,
                    footage: None,
                },
                Act {
                    seat: 1,
                    class: Class::None,
                    footage: None,
                },
            ],
            outcome_achieved: false,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        // ETA 600 s: deadline 600 + 900 = 1500 s -> 3 blocks at 600 s, +1 grace = accept height + 4
        let history = vec![
            mk_env(200, "r_late", mk_accept("c2", 600)),
            mk_env(200, "r_ok", mk_accept("c2", 600)),
            mk_env(201, "caller2", mk_roster("c2", 0, vec!["r_late", "r_ok"])),
            mk_env(203, "r_ok", mk_release("c2", 203)),
            mk_env(230, "r_late", mk_release("c2", 230)),
            mk_env(
                240,
                "arb1",
                Msg::VerdictReveal {
                    case_id: "c2".into(),
                    tier: 1,
                    verdict: none_ballot.clone(),
                    salt: "22".repeat(32),
                },
            ),
            mk_env(
                240,
                "arb2",
                Msg::VerdictReveal {
                    case_id: "c2".into(),
                    tier: 1,
                    verdict: none_ballot,
                    salt: "33".repeat(32),
                },
            ),
        ];
        let standings = replay_responder_standings(&history);
        assert_eq!(
            standings["r_ok"].1.status_at(250),
            StandingStatus::Clean,
            "a release inside the deadline is free"
        );
        assert_eq!(
            standings["r_late"].1.status_at(250),
            StandingStatus::Demoted,
            "a release after the deadline is a no-show"
        );

        // Missing Accept falls back to roster height (min 5m margin = 1 block + 1 grace = +2 blocks)
        assert!(release_is_timely_at(None, Some(300), 302));
        assert!(!release_is_timely_at(None, Some(300), 310));
    }

    #[test]
    fn replay_exact_labor_computes_pre_grid_fractions_and_counts_failed_interventions() {
        use crate::wire::{Act, Ballot, Class, Envelope, Msg, Template};
        let env = |h: u32, sender: &str, msg: Msg| Envelope {
            v: 1,
            sender: sender.into(),
            height: h,
            msg,
        };
        let tmpl = Template {
            pots: [100_000, 600_000, 300_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 3,
            joining_window: 20,
            dispute_blocks: 3,
            arb_fee: 20_000,
            refund_delay: 12_960,
            refund_xpub: String::new(),
            commit_blocks: 144,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 60,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        };
        let mk_alert = |cid: &str| Msg::Alert {
            case_id: cid.into(),
            cell: "872830828ffffff".into(),
            registration: String::new(),
            template: tmpl.clone(),
            pre_trigger: "00".repeat(32),
            place: String::new(),
            sent_ms: 0,
        };
        let mk_roster = |cid: &str, seats: Vec<&str>| Msg::Roster {
            case_id: cid.into(),
            set_version: 0,
            seats: seats.into_iter().map(Into::into).collect(),
            musig_keys: vec![],
            payout_spks: vec![],
            oracle_nonces: vec![],
            refund_height: 500,
            incident_txid: "aa".repeat(32),
            sealed_keys: vec![],
            archivists: vec![],
            caller_musig: String::new(),
            dropped_releases: vec![],
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: vec![],
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };
        // Case 1: 1 Intervener + 2 Documenters at 70% -> 7/10 and 3/20 (0.15, never 10%-rounded),
        // with genuine failed intervention attempt (outcome_achieved: false, Q4=True).
        let b_fail = Ballot {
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
                Act {
                    seat: 2,
                    class: Class::Documentation,
                    footage: None,
                },
            ],
            outcome_achieved: false,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        // Case 2: Cancel without deciding ballot -> 0 exact labor share.
        // Case 3: r1 takes Q4=False -> earns 0 labor share; r0 & r2 keep exact shares without gain.
        let b_q4 = Ballot {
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
                Act {
                    seat: 2,
                    class: Class::Documentation,
                    footage: None,
                },
            ],
            outcome_achieved: false,
            misuse: false,
            faults: vec![],
            q4_faults: vec![1],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let history = vec![
            env(10, "caller", mk_alert("c1")),
            env(11, "caller", mk_roster("c1", vec!["r0", "r1", "r2"])),
            env(
                20,
                "r0",
                Msg::BallotReveal {
                    case_id: "c1".into(),
                    ballot: b_fail.clone(),
                    salt: "11".repeat(32),
                },
            ),
            env(
                20,
                "r1",
                Msg::BallotReveal {
                    case_id: "c1".into(),
                    ballot: b_fail.clone(),
                    salt: "22".repeat(32),
                },
            ),
            env(
                20,
                "r2",
                Msg::BallotReveal {
                    case_id: "c1".into(),
                    ballot: b_fail,
                    salt: "33".repeat(32),
                },
            ),
            env(30, "caller", mk_alert("c_cancel")),
            env(31, "caller", mk_roster("c_cancel", vec!["r0"])),
            env(
                32,
                "caller",
                Msg::Cancel {
                    case_id: "c_cancel".into(),
                    at_height: 32,
                    reason: "ok".into(),
                },
            ),
            env(40, "caller", mk_alert("c_q4")),
            env(41, "caller", mk_roster("c_q4", vec!["r0", "r1", "r2"])),
            env(
                50,
                "r0",
                Msg::BallotReveal {
                    case_id: "c_q4".into(),
                    ballot: b_q4.clone(),
                    salt: "44".repeat(32),
                },
            ),
            env(
                50,
                "r1",
                Msg::BallotReveal {
                    case_id: "c_q4".into(),
                    ballot: b_q4.clone(),
                    salt: "55".repeat(32),
                },
            ),
            env(
                50,
                "r2",
                Msg::BallotReveal {
                    case_id: "c_q4".into(),
                    ballot: b_q4,
                    salt: "66".repeat(32),
                },
            ),
        ];

        let exact = replay_exact_labor(&history);
        let s0 = &exact["r0"];
        assert_eq!(s0.entries.len(), 2);
        assert_eq!((s0.entries[0].share_num, s0.entries[0].share_den), (7, 10));
        assert!(!s0.entries[0].outcome_achieved);
        assert_eq!(s0.successful_count, 0);
        assert_eq!(s0.failed_attempt_count, 2);

        // r1 earned 3/20 in c1 and 0 in c_q4 (Q4=False earns no labor; total stays 0.15)
        let s1 = &exact["r1"];
        assert_eq!(s1.entries.len(), 1);
        assert_eq!((s1.entries[0].share_num, s1.entries[0].share_den), (3, 20));
        assert!((s1.total_exact_share - 0.15).abs() < 1e-12);
        // r2 keeps 3/20 in c_q4 (does NOT capture r1's share)
        let s2 = &exact["r2"];
        assert_eq!(s2.entries.len(), 2);
        assert_eq!((s2.entries[1].share_num, s2.entries[1].share_den), (3, 20));
    }

    #[test]
    fn q4_standing_recurrence_ladder_and_q6_labor_reset() {
        let mut st = ResponderStanding::default();
        // 1st Q4=False: publicly recorded, still Clean.
        st.record(100, SettledSeatOutcome::Q4Fault);
        assert_eq!(st.total_q4_faults(), 1);
        assert_eq!(st.q4_faults_in_window(), 1);
        assert_eq!(st.status_at(105), StandingStatus::Clean);

        // 2nd Q4=False in 20-case window: Demoted behind clean responders.
        st.record(120, SettledSeatOutcome::Q4Fault);
        assert_eq!(st.q4_faults_in_window(), 2);
        assert_eq!(st.status_at(125), StandingStatus::Demoted);

        // 3rd Q4=False: 1,008-block cooldown.
        st.record(150, SettledSeatOutcome::Q4Fault);
        assert_eq!(
            st.status_at(150 + Q4_BASE_COOLDOWN_BLOCKS - 1),
            StandingStatus::CooldownUntil(150 + Q4_BASE_COOLDOWN_BLOCKS)
        );
        assert_eq!(
            st.status_at(150 + Q4_BASE_COOLDOWN_BLOCKS),
            StandingStatus::Demoted
        );

        // 4th Q4=False: doubles to 2,016-block cooldown.
        st.record(1_300, SettledSeatOutcome::Q4Fault);
        assert_eq!(
            st.status_at(1_300 + 2 * Q4_BASE_COOLDOWN_BLOCKS - 1),
            StandingStatus::CooldownUntil(1_300 + 2 * Q4_BASE_COOLDOWN_BLOCKS)
        );

        // Panel Q6 GrossNegligence resets prior accumulated labor_score & exact labor to 0 without exclusion.
        use crate::wire::{Act, Ballot, Class, Envelope, Fault, Msg, Severity, Template};
        let env = |h: u32, sender: &str, msg: Msg| Envelope {
            v: 1,
            sender: sender.into(),
            height: h,
            msg,
        };
        let b_clean = Ballot {
            acts: vec![Act {
                seat: 0,
                class: Class::Intervention,
                footage: None,
            }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let b_q6 = Ballot {
            acts: vec![Act {
                seat: 0,
                class: Class::Intervention,
                footage: None,
            }],
            outcome_achieved: false,
            misuse: false,
            faults: vec![Fault {
                seat: 0,
                severity: Severity::GrossNegligence,
                harmed: None,
            }],
            q4_faults: vec![0],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let tmpl = Template {
            pots: [10_000, 100_000, 50_000],
            intervener_pct: 70,
            good_faith_pct: 50,
            max_signers: 1,
            joining_window: 10,
            dispute_blocks: 3,
            arb_fee: 10_000,
            refund_delay: 200,
            refund_xpub: String::new(),
            commit_blocks: 6,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 10,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        };
        let mk_alert = |cid: &str| Msg::Alert {
            case_id: cid.into(),
            cell: "872830828ffffff".into(),
            registration: String::new(),
            template: tmpl.clone(),
            pre_trigger: "00".repeat(32),
            place: String::new(),
            sent_ms: 0,
        };
        let mk_roster = |cid: &str| Msg::Roster {
            case_id: cid.into(),
            set_version: 0,
            seats: vec!["r0".into()],
            musig_keys: vec![],
            payout_spks: vec![],
            oracle_nonces: vec![],
            refund_height: 500,
            incident_txid: "aa".repeat(32),
            sealed_keys: vec![],
            archivists: vec![],
            caller_musig: String::new(),
            dropped_releases: vec![],
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: vec![],
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };
        let h = vec![
            env(10, "c", mk_alert("win1")),
            env(11, "c", mk_roster("win1")),
            env(
                20,
                "r0",
                Msg::BallotReveal {
                    case_id: "win1".into(),
                    ballot: b_clean,
                    salt: "11".repeat(32),
                },
            ),
            env(30, "c", mk_alert("bad_q6")),
            env(31, "c", mk_roster("bad_q6")),
            env(
                40,
                "a1",
                Msg::VerdictReveal {
                    case_id: "bad_q6".into(),
                    tier: 1,
                    verdict: b_q6.clone(),
                    salt: "22".repeat(32),
                },
            ),
            env(
                40,
                "a2",
                Msg::VerdictReveal {
                    case_id: "bad_q6".into(),
                    tier: 1,
                    verdict: b_q6,
                    salt: "33".repeat(32),
                },
            ),
        ];
        let standings = replay_responder_standings(&h);
        assert_eq!(standings["r0"].0, 0, "panel Q6 resets labor_score to 0");
        assert_ne!(
            standings["r0"].1.status_at(50),
            StandingStatus::Suspended,
            "Q6 never excludes identity"
        );
        let exact = replay_exact_labor(&h);
        assert_eq!(
            exact["r0"].total_exact_share, 0.0,
            "panel Q6 resets exact labor share to 0"
        );
        assert!(exact["r0"].entries.is_empty());
    }
}
