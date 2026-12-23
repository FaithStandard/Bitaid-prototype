//! Read-only Backup Door Availability & Pool Health reporting (Specification Appendix B.1).
//!
//! Calls `bitaid_core::stall::pool_health` and `bitaid_core::stall::rolling_fallback_share`
//! over confirmed on-chain spends classified against their committed script templates
//! (`bitaid_core::stall::door_of` for `funding_a`,
//! `bitaid_core::layer0::protected_door_of` for `insurer-layer0`,
//! `crate::arb::holding_door_of` for two-door `entry-holding`).
//!
//! Fail-closed display rules (Spec B.1):
//! - Backup door availability is strictly `available`, `unavailable`, or `unknown`.
//!   `unknown` is never shown as `available`.
//! - Preferred signing availability and committee fallback availability are reported separately.
//! - If neither route is available, `stall_exit_state = "stall_exit_unbacked"`.
//! - Empty spend samples return `has_data = false`, `share = null` ("no data", never `0%`).
//! - Legacy one-door outputs, recovery spends, unconfirmed txs, and unrelated spends are excluded.
//! - Each eligible outpoint counts at most once.
//! - Never logs descriptors, keys, RPC addresses, or coordinates.

use crate::arb;
use crate::chain::Rpc;
use crate::node::Node;
use crate::pool::PoolView;
use crate::relock;
use crate::wire::{self, Envelope, Msg};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::stall::{
    self, ArchivistStatus, DoorSpend, Health, ACTIVITY_WINDOW, COMMITTEE_SIZE,
};
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::{OutPoint, Transaction};
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::{Path, PathBuf};
use std::str::FromStr;

/// Default reporting epoch length in Bitcoin blocks (matches difficulty adjustment interval).
pub const DEFAULT_EPOCH_BLOCKS: u32 = bitaid_core::light::DIFFICULTY_ADJUSTMENT_INTERVAL;
/// Default rolling window in epochs for trend and insurer warning calculations.
pub const DEFAULT_ROLLING_WINDOW_EPOCHS: u32 = 6;
/// Filename inside the node/Core data directory for read-only pool-health watch entries.
pub const WATCH_FILE_NAME: &str = "pool_health_watch.json";

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum DoorAvailability {
    Available,
    Unavailable,
    Unknown,
}

impl DoorAvailability {
    pub fn label(self) -> &'static str {
        match self {
            DoorAvailability::Available => "Available",
            DoorAvailability::Unavailable => "Unavailable",
            DoorAvailability::Unknown => "Not known yet",
        }
    }
}

/// Optional evidence gathered about the current pool / funding output's two doors.
/// Any `None` field represents missing evidence and resolves fail-closed to `Unknown`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct BackupDoorInput {
    pub has_preferred_key: Option<bool>,
    pub preferred_quorum_ready: Option<bool>,
    pub two_door_output_confirmed: Option<bool>,
    pub committee_keys: Option<Vec<String>>,
    pub committee_threshold: Option<usize>,
    pub archivist_statuses: Option<Vec<ArchivistStatus>>,
    pub current_height: Option<u32>,
    pub recovery_fallback_height: Option<u32>,
}

/// Assessed availability of both stall-exit doors (Spec B.1).
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct BackupDoorStatus {
    pub preferred: DoorAvailability,
    pub preferred_detail: String,
    pub fallback: DoorAvailability,
    pub fallback_detail: String,
    pub stall_exit_state: String,
    pub stall_exit_label: String,
    pub committee_active: Option<usize>,
    pub committee_threshold: Option<usize>,
    pub committee_total: Option<usize>,
    pub committee_missing: Option<usize>,
    pub needs_refresh_before_next_alert: bool,
    pub ordinary_incident_intact: bool,
    pub recovery_fallback_height: Option<u32>,
    pub blocks_until_recovery: Option<u32>,
    pub recovery_note: String,
}

impl BackupDoorStatus {
    pub fn unknown(recovery_fallback_height: Option<u32>, current_height: Option<u32>) -> Self {
        assess_backup_doors(&BackupDoorInput {
            recovery_fallback_height,
            current_height,
            ..BackupDoorInput::default()
        })
    }
}

/// Assess preferred and committee fallback door availability separately (Spec B.1).
pub fn assess_backup_doors(input: &BackupDoorInput) -> BackupDoorStatus {
    let (preferred, preferred_detail) = match (input.has_preferred_key, input.preferred_quorum_ready) {
        (Some(false), _) => (
            DoorAvailability::Unavailable,
            "No preferred co-signing key committed for this pool.".into(),
        ),
        (_, Some(false)) => (
            DoorAvailability::Unavailable,
            "Preferred signing quorum is not ready.".into(),
        ),
        (Some(true), Some(true)) => (
            DoorAvailability::Available,
            "Preferred pool key committed and quorum ready.".into(),
        ),
        (Some(true), None) => (
            DoorAvailability::Unknown,
            "The pool has its key, but nobody has tested whether enough members would sign now.".into(),
        ),
        (None, Some(true)) => (
            DoorAvailability::Unknown,
            "Preferred key commitment evidence is missing.".into(),
        ),
        (None, None) => (
            DoorAvailability::Unknown,
            "Nothing received from the pool yet.".into(),
        ),
    };

    let mut committee_active = None;
    let mut committee_threshold = None;
    let mut committee_total = None;
    let mut committee_missing = None;
    let mut needs_refresh_before_next_alert = false;
    let ordinary_incident_intact = true;

    let (fallback, fallback_detail) = if input.two_door_output_confirmed == Some(false) {
        (
            DoorAvailability::Unavailable,
            "This deposit was made before the backup existed, so it has none.".into(),
        )
    } else {
        match (
            input.committee_keys.as_deref(),
            input.current_height,
            input.archivist_statuses.as_deref(),
        ) {
            (Some(keys), Some(h), Some(statuses)) if !keys.is_empty() => {
                let threshold = input
                    .committee_threshold
                    .unwrap_or_else(|| keys.len().div_ceil(2));
                let by_key: BTreeMap<&str, &ArchivistStatus> =
                    statuses.iter().map(|s| (s.key.as_str(), s)).collect();
                let mut seen = BTreeSet::new();
                let mut active = 0usize;
                let mut missing = 0usize;
                let mut total = 0usize;
                for k in keys {
                    if !seen.insert(k.as_str()) {
                        continue;
                    }
                    total += 1;
                    match by_key.get(k.as_str()) {
                        Some(st) => {
                            if stall::is_active(st, h) {
                                active += 1;
                            }
                        }
                        None => missing += 1,
                    }
                }
                committee_active = Some(active);
                committee_threshold = Some(threshold);
                committee_total = Some(total);
                committee_missing = Some(missing);
                if active >= threshold {
                    (
                        DoorAvailability::Available,
                        format!(
                            "{active} of {total} committed archivists active within {ACTIVITY_WINDOW} blocks (need {threshold})."
                        ),
                    )
                } else if active + missing < threshold {
                    needs_refresh_before_next_alert = true;
                    (
                        DoorAvailability::Unavailable,
                        format!(
                            "Only {active} of {total} committed archivists active (need {threshold}). Renew your deposit before the next alert; normal cases still work."
                        ),
                    )
                } else {
                    (
                        DoorAvailability::Unknown,
                        format!(
                            "Only {active} confirmed active of {total}, with {missing} missing status record(s) (need {threshold})."
                        ),
                    )
                }
            }
            _ => (
                DoorAvailability::Unknown,
                "Nothing received about the backup committee yet.".into(),
            ),
        }
    };

    let (stall_exit_state, stall_exit_label) = match (preferred, fallback) {
        (DoorAvailability::Unavailable, DoorAvailability::Unavailable) => {
            ("stall_exit_unbacked", "Stall exit unbacked")
        }
        (DoorAvailability::Available, DoorAvailability::Available) => (
            "available",
            "Available (preferred + committee backup)",
        ),
        (DoorAvailability::Available, DoorAvailability::Unavailable) => (
            "backup_unavailable",
            "Preferred available · committee backup unavailable",
        ),
        (DoorAvailability::Available, DoorAvailability::Unknown) => (
            "backup_unknown",
            "Preferred available · committee backup unknown",
        ),
        (DoorAvailability::Unavailable, DoorAvailability::Available) => (
            "fallback_only",
            "Preferred unavailable · committee backup available",
        ),
        (DoorAvailability::Unknown, DoorAvailability::Available) => (
            "preferred_unknown",
            "Preferred unknown · committee backup available",
        ),
        _ => ("unknown", "Not known yet"),
    };

    let blocks_until_recovery = input
        .recovery_fallback_height
        .zip(input.current_height)
        .map(|(fb, h)| fb.saturating_sub(h));
    let recovery_note = match (input.recovery_fallback_height, blocks_until_recovery) {
        (Some(fb), Some(left)) if left == 0 => format!(
            "Wallet recovery maturity reached (block {fb}); unilateral recovery leaf is spendable. Early cooperative withdrawal still requires the pool."
        ),
        (Some(fb), Some(left)) => format!(
            "Wallet recovery matures at block {fb} ({left} blocks left). Early cooperative withdrawal still requires the pool."
        ),
        (Some(fb), None) => format!(
            "Wallet recovery fallback set at block {fb}; current chain height unknown. Early cooperative withdrawal still requires the pool."
        ),
        (None, _) => {
            "Wallet recovery maturity unknown (no output descriptor loaded). Early cooperative withdrawal still requires the pool.".into()
        }
    };

    BackupDoorStatus {
        preferred,
        preferred_detail,
        fallback,
        fallback_detail,
        stall_exit_state: stall_exit_state.into(),
        stall_exit_label: stall_exit_label.into(),
        committee_active,
        committee_threshold,
        committee_total,
        committee_missing,
        needs_refresh_before_next_alert,
        ordinary_incident_intact,
        recovery_fallback_height: input.recovery_fallback_height,
        blocks_until_recovery,
        recovery_note,
    }
}

fn default_protected_cold_delay() -> u32 {
    bitaid_core::outputs::PROTECTED_COLD_DELAY
}

/// On-chain output + committed template metadata needed to classify a confirmed spend via
/// `bitaid_core::stall::door_of`, `bitaid_core::layer0::protected_door_of`, or
/// `crate::arb::holding_door_of`.
#[derive(Clone, Debug, Serialize, Deserialize)]
#[serde(tag = "purpose")]
pub enum WatchedTemplate {
    #[serde(rename = "stall")]
    Stall {
        outpoint: String,
        spend_txid: String,
        key_generation: u32,
        wallet_key: String,
        scoped_keys: Vec<String>,
        scoped_threshold: usize,
        oracle_key: String,
        preferred_key: String,
        fallback_height: u32,
        committee: Vec<String>,
    },
    #[serde(rename = "insurer-layer0")]
    InsurerLayer0 {
        outpoint: String,
        spend_txid: String,
        key_generation: u32,
        oracle_key: String,
        preferred_key: String,
        committee: Vec<String>,
        insurer_cold_key: String,
        #[serde(default = "default_protected_cold_delay")]
        cold_delay: u32,
    },
    #[serde(rename = "entry-holding")]
    EntryHolding {
        outpoint: String,
        spend_txid: String,
        key_generation: u32,
        oracle_key: String,
        #[serde(default)]
        preferred_key: String,
        holders: Vec<String>,
        cold_key: String,
    },
}

/// Read-only watch configuration persisted at `<data_dir>/pool_health_watch.json`.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct PoolHealthWatchFile {
    #[serde(default)]
    pub epoch_blocks: Option<u32>,
    #[serde(default)]
    pub window_epochs: Option<u32>,
    #[serde(default)]
    pub backup_doors: BackupDoorInput,
    #[serde(default)]
    pub watched: Vec<WatchedTemplate>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct HealthRowJson {
    pub key_generation: u32,
    pub epoch: u32,
    pub purpose: String,
    pub preferred: usize,
    pub fallback: usize,
    pub sample_size: usize,
    pub fallback_share: Option<f64>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolGenTrend {
    pub key_generation: u32,
    pub latest_epoch: u32,
    pub rolling_fallback_share: Option<f64>,
    pub prior_fallback_share: Option<f64>,
    pub sample_in_window: usize,
    pub fallback_in_window: usize,
    pub trend: String,
    pub insurer_warning: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct PoolHealthReport {
    pub schema: u32,
    pub epoch_blocks: u32,
    pub window_epochs: u32,
    pub current_height: Option<u32>,
    pub current_epoch: Option<u32>,
    pub has_data: bool,
    pub total_spends: usize,
    pub backup_doors: BackupDoorStatus,
    pub rows: Vec<HealthRowJson>,
    pub generations: Vec<PoolGenTrend>,
    pub caveats: Vec<String>,
}

pub fn spec_b1_caveats() -> Vec<String> {
    vec![
        "Using the backup proves neither a fault in the pool nor a dishonest member.".into(),
        "If the whole pool is down, there may be no payments to count.".into(),
        "A pool taken over by dishonest members may give no warning here.".into(),
        "Withdrawal tests are not counted here.".into(),
        "Withdrawing early still needs the pool, until your wallet's own recovery time arrives.".into(),
    ]
}

fn parse_funding_a_tree(
    wallet_key: &str,
    scoped_keys: &[String],
    scoped_threshold: usize,
    oracle_key: &str,
    preferred_key: &str,
    fallback_height: u32,
    committee: &[String],
) -> Option<bitaid_core::tree::ScriptTree> {
    if committee.len() != COMMITTEE_SIZE || scoped_keys.is_empty() {
        return None;
    }
    let w = wire::xonly(wallet_key)?;
    let o = wire::xonly(oracle_key)?;
    let p = wire::xonly(preferred_key)?;
    if p == o {
        return None;
    }
    let mut sks = Vec::with_capacity(scoped_keys.len());
    for k in scoped_keys {
        sks.push(wire::xonly(k)?);
    }
    let mut comm = Vec::with_capacity(committee.len());
    let mut seen = BTreeSet::new();
    for k in committee {
        let x = wire::xonly(k)?;
        if x == o || x == p || !seen.insert(x) {
            return None;
        }
        comm.push(x);
    }
    let secp = Secp256k1::verification_only();
    let pol = KeyPolicy::of(scoped_threshold.clamp(1, sks.len()), sks);
    Some(stall::funding_a(&secp, &w, &pol, &o, &p, fallback_height, &comm))
}

fn parse_insurer_layer0_tree(
    oracle_key: &str,
    preferred_key: &str,
    committee: &[String],
    insurer_cold_key: &str,
    cold_delay: u32,
) -> Option<bitaid_core::tree::ScriptTree> {
    if committee.is_empty() {
        return None;
    }
    let o = wire::xonly(oracle_key)?;
    let p = wire::xonly(preferred_key)?;
    let c = wire::xonly(insurer_cold_key)?;
    let mut comm = Vec::with_capacity(committee.len());
    for k in committee {
        comm.push(wire::xonly(k)?);
    }
    let secp = Secp256k1::verification_only();
    bitaid_core::layer0::protected_two_door_with_delay(&secp, &comm, &o, &p, &c, cold_delay).ok()
}

fn verify_confirmed_input_witness<'a>(
    rpc: &Rpc,
    outpoint_str: &str,
    spend_txid_str: &str,
) -> Option<(OutPoint, Transaction, usize, u32)> {
    let op = OutPoint::from_str(outpoint_str.trim()).ok()?;
    let txid = bitcoin::Txid::from_str(spend_txid_str.trim()).ok()?;
    let (raw, _bh, height) = rpc.raw_tx_and_block(spend_txid_str.trim())?;
    if height == 0 {
        return None; // unconfirmed mempool spends never enter pool health
    }
    let tx: Transaction = bitcoin::consensus::deserialize(&raw).ok()?;
    if tx.compute_txid() != txid {
        return None;
    }
    let idx = tx.input.iter().position(|inp| inp.previous_output == op)?;
    Some((op, tx, idx, height))
}

/// Classifies confirmed two-door spends from `watched` against `rpc` and their committed
/// script templates. Unconfirmed, legacy, recovery, mismatched, and unrelated spends are ignored.
pub fn observe_watched_spends(
    rpc: &Rpc,
    watched: &[WatchedTemplate],
    epoch_blocks: u32,
) -> Vec<DoorSpend> {
    let eb = epoch_blocks.max(1);
    let mut out = Vec::new();
    for w in watched {
        match w {
            WatchedTemplate::Stall {
                outpoint,
                spend_txid,
                key_generation,
                wallet_key,
                scoped_keys,
                scoped_threshold,
                oracle_key,
                preferred_key,
                fallback_height,
                committee,
            } => {
                let Some((op, tx, idx, height)) =
                    verify_confirmed_input_witness(rpc, outpoint, spend_txid)
                else {
                    continue;
                };
                let Some(tree) = parse_funding_a_tree(
                    wallet_key,
                    scoped_keys,
                    *scoped_threshold,
                    oracle_key,
                    preferred_key,
                    *fallback_height,
                    committee,
                ) else {
                    continue;
                };
                let Some((_, prev_spk)) = rpc.output(&op) else {
                    continue;
                };
                if prev_spk != tree.script_pubkey() {
                    continue;
                }
                let Some(door) = stall::door_of(&tree, &tx.input[idx].witness) else {
                    continue;
                };
                out.push(DoorSpend {
                    outpoint: op,
                    key_generation: *key_generation,
                    epoch: height / eb,
                    purpose: "stall",
                    door,
                });
            }
            WatchedTemplate::InsurerLayer0 {
                outpoint,
                spend_txid,
                key_generation,
                oracle_key,
                preferred_key,
                committee,
                insurer_cold_key,
                cold_delay,
            } => {
                let Some((op, tx, idx, height)) =
                    verify_confirmed_input_witness(rpc, outpoint, spend_txid)
                else {
                    continue;
                };
                let Some(tree) = parse_insurer_layer0_tree(
                    oracle_key,
                    preferred_key,
                    committee,
                    insurer_cold_key,
                    *cold_delay,
                ) else {
                    continue;
                };
                let Some((_, prev_spk)) = rpc.output(&op) else {
                    continue;
                };
                if prev_spk != tree.script_pubkey() {
                    continue;
                }
                let Some(door) =
                    bitaid_core::layer0::protected_door_of(&tree, &tx.input[idx].witness)
                else {
                    continue;
                };
                out.push(DoorSpend {
                    outpoint: op,
                    key_generation: *key_generation,
                    epoch: height / eb,
                    purpose: "insurer-layer0",
                    door,
                });
            }
            WatchedTemplate::EntryHolding {
                outpoint,
                spend_txid,
                key_generation,
                oracle_key,
                preferred_key,
                holders,
                cold_key,
            } => {
                if preferred_key.trim().is_empty() {
                    continue; // legacy one-door holding is excluded from two-door pool health
                }
                let Some((op, tx, idx, height)) =
                    verify_confirmed_input_witness(rpc, outpoint, spend_txid)
                else {
                    continue;
                };
                let Some(o) = wire::xonly(oracle_key) else {
                    continue;
                };
                let Some(p) = wire::xonly(preferred_key) else {
                    continue;
                };
                let Some(c) = wire::xonly(cold_key) else {
                    continue;
                };
                let hs: Vec<XOnlyPublicKey> =
                    holders.iter().filter_map(|k| wire::xonly(k)).collect();
                if hs.is_empty() || hs.len() != holders.len() {
                    continue;
                }
                let Some((tree, _)) = arb::holding_tree_with(&o, Some(&p), &hs, &c) else {
                    continue;
                };
                let Some((_, prev_spk)) = rpc.output(&op) else {
                    continue;
                };
                if prev_spk != tree.script_pubkey() {
                    continue;
                }
                let Some(door) = arb::holding_door_of(&tree, &tx.input[idx].witness) else {
                    continue;
                };
                out.push(DoorSpend {
                    outpoint: op,
                    key_generation: *key_generation,
                    epoch: height / eb,
                    purpose: "entry-holding",
                    door,
                });
            }
        }
    }
    out
}

/// Scans confirmed two-door `entry-holding` moves from the node's replayed history log.
/// Legacy one-door holdings (`pref.is_none()`) are excluded per Spec B.1.
pub fn observe_history_entry_holdings(
    hist: &[Envelope],
    rpc: &Rpc,
    key_generation: u32,
    epoch_blocks: u32,
) -> Vec<DoorSpend> {
    let eb = epoch_blocks.max(1);
    let mut out = Vec::new();
    let mut seen_cases = BTreeSet::new();
    for env in hist {
        if !matches!(&env.msg, Msg::Alert { .. }) {
            continue;
        }
        let Some(a) = relock::decode_alert(env, rpc) else {
            continue;
        };
        if !seen_cases.insert(a.case_id.clone()) {
            continue;
        }
        let Some(r) = arb::pinned_roster(hist, &a, rpc) else {
            continue;
        };
        let Some(rp) = arb::Replay::build(hist, &a, &r, rpc) else {
            continue;
        };
        for (w, b, _pre, _es_tx, _d, mv, _d2, _paid, holders) in rp.entry_seizures(&a, &r) {
            let bo = rp.bond_oracle(&b.op);
            let Some(pref) = rp.entry_preferred(&a, &w, &b.op, &bo) else {
                continue; // legacy one-door holding
            };
            let mv_id = mv.compute_txid();
            let Some((raw, _bh, h)) = rpc.raw_tx_and_block(&mv_id.to_string()) else {
                continue;
            };
            if h == 0 {
                continue;
            }
            let Ok(mined) = bitcoin::consensus::deserialize::<Transaction>(&raw) else {
                continue;
            };
            if mined.compute_txid() != mv_id {
                continue;
            }
            // the holding, or what an earlier collection of no-show bills left in it
            let Some(holding_op) = mv.input.first().map(|i| i.previous_output) else { continue };
            let Some(inp) = mined.input.iter().find(|i| i.previous_output == holding_op) else {
                continue;
            };
            let Some((tree, _)) = arb::holding_tree_with(&bo, Some(&pref), &holders, &b.cold) else {
                continue;
            };
            let Some(door) = arb::holding_door_of(&tree, &inp.witness) else {
                continue;
            };
            out.push(DoorSpend {
                outpoint: holding_op,
                key_generation,
                epoch: h / eb,
                purpose: "entry-holding",
                door,
            });
        }
    }
    out
}

/// Builds the full Spec B.1 `PoolHealthReport` using `bitaid_core::stall::pool_health` and
/// `bitaid_core::stall::rolling_fallback_share`.
pub fn build_report(
    spends: &[DoorSpend],
    backup_doors: BackupDoorStatus,
    current_height: Option<u32>,
    epoch_blocks: u32,
    window_epochs: u32,
) -> PoolHealthReport {
    let eb = epoch_blocks.max(1);
    let win = window_epochs.max(1);
    let current_epoch = current_height.map(|h| h / eb);
    let health: Vec<Health> = stall::pool_health(spends);
    let rows: Vec<HealthRowJson> = health
        .iter()
        .map(|h| HealthRowJson {
            key_generation: h.key_generation,
            epoch: h.epoch,
            purpose: h.purpose.to_string(),
            preferred: h.preferred,
            fallback: h.fallback,
            sample_size: h.preferred + h.fallback,
            fallback_share: h.share,
        })
        .collect();
    let total_spends: usize = rows.iter().map(|r| r.sample_size).sum();

    let gens: BTreeSet<u32> = health.iter().map(|h| h.key_generation).collect();
    let mut generations = Vec::with_capacity(gens.len());
    for g in gens {
        let max_ep = health
            .iter()
            .filter(|h| h.key_generation == g)
            .map(|h| h.epoch)
            .max()
            .unwrap_or(0);
        let ref_epoch = current_epoch.unwrap_or(max_ep);
        let cur = stall::rolling_fallback_share(&health, g, ref_epoch, win);
        let prior = if ref_epoch >= win {
            stall::rolling_fallback_share(&health, g, ref_epoch - win, win)
                .or_else(|| (ref_epoch > 0).then(|| stall::rolling_fallback_share(&health, g, ref_epoch - 1, win)).flatten())
        } else if ref_epoch > 0 {
            stall::rolling_fallback_share(&health, g, ref_epoch - 1, win)
        } else {
            None
        };
        let (mut p_win, mut f_win) = (0usize, 0usize);
        for x in health.iter().filter(|x| {
            x.key_generation == g && x.epoch <= ref_epoch && x.epoch + win > ref_epoch
        }) {
            p_win += x.preferred;
            f_win += x.fallback;
        }
        let trend = match (cur, prior) {
            (None, _) => "no_data",
            (Some(c), Some(p)) if c > p + 0.05 => "rising",
            (Some(c), Some(p)) if c + 0.05 < p => "falling",
            (Some(_), _) => "steady",
        };
        let insurer_warning = trend == "rising" || (cur.is_some_and(|c| c >= 0.25) && f_win >= 2);
        generations.push(PoolGenTrend {
            key_generation: g,
            latest_epoch: ref_epoch,
            rolling_fallback_share: cur,
            prior_fallback_share: prior,
            sample_in_window: p_win + f_win,
            fallback_in_window: f_win,
            trend: trend.to_string(),
            insurer_warning,
        });
    }

    PoolHealthReport {
        schema: 1,
        epoch_blocks: eb,
        window_epochs: win,
        current_height,
        current_epoch,
        has_data: total_spends > 0,
        total_spends,
        backup_doors,
        rows,
        generations,
        caveats: spec_b1_caveats(),
    }
}

fn safe_tip_height(rpc: &Rpc) -> Option<u32> {
    rpc.call("getblockcount", json!([]))
        .ok()
        .and_then(|v| v.as_u64())
        .map(|h| h as u32)
}

/// Strictly read-only: reads `<data_dir>/pool_health_watch.json` (if present), verifies any
/// watched spends against `rpc` (if connected), and returns the Spec B.1 `PoolHealthReport`.
pub fn load_report_from_dir(
    data_dir: &Path,
    rpc: Option<&Rpc>,
    epoch_blocks_override: Option<u32>,
    window_override: Option<u32>,
) -> PoolHealthReport {
    load_report_from_watch_file(
        &data_dir.join(WATCH_FILE_NAME),
        rpc,
        epoch_blocks_override,
        window_override,
    )
}

/// Strictly read-only: reads `watch_path` (if present), verifies any watched spends against `rpc`,
/// and returns the Spec B.1 `PoolHealthReport`.
pub fn load_report_from_watch_file(
    watch_path: &Path,
    rpc: Option<&Rpc>,
    epoch_blocks_override: Option<u32>,
    window_override: Option<u32>,
) -> PoolHealthReport {
    let watch: PoolHealthWatchFile = fs::read_to_string(watch_path)
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_default();

    let eb = epoch_blocks_override
        .or(watch.epoch_blocks)
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_EPOCH_BLOCKS);
    let win = window_override
        .or(watch.window_epochs)
        .filter(|v| *v > 0)
        .unwrap_or(DEFAULT_ROLLING_WINDOW_EPOCHS);

    let tip = rpc.and_then(safe_tip_height);
    let mut bd_in = watch.backup_doors;
    if bd_in.current_height.is_none() {
        bd_in.current_height = tip;
    }
    let backup_doors = assess_backup_doors(&bd_in);
    let spends = match rpc {
        Some(r) if tip.is_some() => observe_watched_spends(r, &watch.watched, eb),
        _ => Vec::new(),
    };
    build_report(&spends, backup_doors, tip, eb, win)
}

/// What a node knows of the doors from its pool alone. A committed preferred key says nothing about
/// whether enough members would sign now, so its readiness stays unknown.
fn doors_from_pool(has_preferred_key: bool, tip: Option<u32>) -> BackupDoorStatus {
    assess_backup_doors(&BackupDoorInput {
        has_preferred_key: Some(has_preferred_key),
        two_door_output_confirmed: (!has_preferred_key).then_some(false),
        current_height: tip,
        ..BackupDoorInput::default()
    })
}

/// Emits `Event::PoolHealth` for a running caller or responder node once the pool is discovered.
/// It replays every past case, so it runs beside the node: an alert never waits for it.
pub fn emit_for_node(n: &Node, view: &PoolView) {
    let has_pref = view.preferred.is_some();
    let (rpc, history, name) = (n.rpc.clone(), n.history.clone(), n.name.clone());
    std::thread::spawn(move || {
        let tip = safe_tip_height(&rpc);
        let spends = if tip.is_some() {
            observe_history_entry_holdings(&history, &rpc, 0, DEFAULT_EPOCH_BLOCKS)
        } else {
            Vec::new()
        };
        let report = build_report(
            &spends,
            doors_from_pool(has_pref, tip),
            tip,
            DEFAULT_EPOCH_BLOCKS,
            DEFAULT_ROLLING_WINDOW_EPOCHS,
        );
        if let Ok(report_json) = serde_json::to_string(&report) {
            crate::events::emit(crate::events::Event::PoolHealth { node: name, report_json });
        }
    });
}

/// Fast TCP reachability check so read-only pool-health calls do not block on `Rpc::post`'s
/// 240s retry loop when local `bitcoind` is stopped. Never logs the URL.
/// For `.onion` targets returns `true` (do not direct-connect to Tor hosts).
pub fn rpc_url_reachable_fast(url: &str) -> bool {
    use std::net::{TcpStream, ToSocketAddrs};
    use std::time::Duration;

    let rest = url.split_once("://").map(|x| x.1).unwrap_or(url);
    let authority = rest.split('/').next().unwrap_or("");
    let host_port = authority.rsplit('@').next().unwrap_or("").trim();
    if host_port.is_empty() {
        return false;
    }
    let host = if let Some(after_bracket) = host_port.strip_prefix('[') {
        after_bracket.split(']').next().unwrap_or("")
    } else {
        host_port.split(':').next().unwrap_or("")
    };
    if host.ends_with(".onion") {
        return true;
    }
    let default_port = if url.starts_with("https://") { 443 } else { 80 };
    let target = if host_port.starts_with('[') {
        if host_port.contains("]:") {
            host_port.to_string()
        } else {
            format!("{host_port}:{default_port}")
        }
    } else if host_port.contains(':') {
        host_port.to_string()
    } else {
        format!("{host_port}:{default_port}")
    };
    let Ok(addrs) = target.to_socket_addrs() else {
        return false;
    };
    addrs
        .into_iter()
        .any(|addr| TcpStream::connect_timeout(&addr, Duration::from_millis(500)).is_ok())
}

/// Read-only CLI entry point: `bitaid-node --role pool-health [--data-dir DIR] [--watch-file PATH] [--epoch-blocks N] [--window N]`.
/// Prints a single `PoolHealthReport` JSON object to stdout and never prints keys, descriptors, or RPC URLs.
pub fn run_cli() -> i32 {
    let args: Vec<String> = std::env::args().collect();
    let get = |flag: &str| -> Option<String> {
        args.iter()
            .position(|a| a == flag)
            .and_then(|i| args.get(i + 1).cloned())
    };
    let watch_path = get("--watch-file")
        .map(PathBuf::from)
        .or_else(|| get("--data-dir").map(|d| PathBuf::from(d).join(WATCH_FILE_NAME)))
        .unwrap_or_else(|| PathBuf::from(WATCH_FILE_NAME));
    let eb = get("--epoch-blocks").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0);
    let win = get("--window").and_then(|v| v.parse::<u32>().ok()).filter(|v| *v > 0);

    let rpc = crate::config::var("BITAID_RPC")
        .ok()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty() && rpc_url_reachable_fast(s))
        .map(|url| {
            let wallet = crate::config::var("BITAID_WALLET").unwrap_or_else(|_| "w".into());
            Rpc::new(&url, &wallet)
        });

    let report = load_report_from_watch_file(&watch_path, rpc.as_ref(), eb, win);
    match serde_json::to_string(&report) {
        Ok(s) => {
            println!("{s}");
            0
        }
        Err(_) => 1,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitaid_core::stall::Door;
    use bitcoin::Txid;

    #[test]
    fn a_committed_preferred_key_alone_is_not_an_available_door() {
        assert_eq!(doors_from_pool(true, Some(100)).preferred, DoorAvailability::Unknown);
        let none = doors_from_pool(false, Some(100));
        assert_eq!((none.preferred, none.fallback), (DoorAvailability::Unavailable, DoorAvailability::Unavailable));
    }

    fn arch(k: &str, active: bool, last_available: Option<u32>) -> ArchivistStatus {
        ArchivistStatus {
            key: k.to_string(),
            registered: true,
            bonded: active,
            exited: false,
            suspended: false,
            labor: 100,
            last_available,
        }
    }

    fn op(n: u8) -> OutPoint {
        let h = [n; 32];
        OutPoint::new(bitcoin::hashes::Hash::from_byte_array(h), 0)
    }

    #[test]
    fn backup_doors_cover_all_nine_combinations_never_unknown_as_available() {
        let ks: Vec<String> = (1u8..=5).map(|i| format!("{:02x}", i).repeat(32)).collect();
        let all_active: Vec<_> = ks.iter().map(|k| arch(k, true, Some(1_000))).collect();
        let two_active: Vec<_> = ks
            .iter()
            .enumerate()
            .map(|(i, k)| arch(k, i < 2, Some(1_000)))
            .collect();

        let pref_cases = [
            (Some(true), Some(true), DoorAvailability::Available),
            (Some(false), Some(false), DoorAvailability::Unavailable),
            (None, None, DoorAvailability::Unknown),
        ];
        let fb_cases = [
            (Some(all_active.as_slice()), Some(1_050), DoorAvailability::Available),
            (Some(two_active.as_slice()), Some(1_050), DoorAvailability::Unavailable),
            (None, Some(1_050), DoorAvailability::Unknown),
        ];
        let expected_states = [
            ["available", "backup_unavailable", "backup_unknown"],
            ["fallback_only", "stall_exit_unbacked", "unknown"],
            ["preferred_unknown", "unknown", "unknown"],
        ];

        for (pi, (hk, qr, p_exp)) in pref_cases.iter().enumerate() {
            for (fi, (st, h, f_exp)) in fb_cases.iter().enumerate() {
                let res = assess_backup_doors(&BackupDoorInput {
                    has_preferred_key: *hk,
                    preferred_quorum_ready: *qr,
                    two_door_output_confirmed: None,
                    committee_keys: Some(ks.clone()),
                    committee_threshold: Some(3),
                    archivist_statuses: st.map(|v| v.to_vec()),
                    current_height: *h,
                    recovery_fallback_height: Some(2_000),
                });
                assert_eq!(res.preferred, *p_exp);
                assert_eq!(res.fallback, *f_exp);
                assert_eq!(res.stall_exit_state, expected_states[pi][fi]);
                if *p_exp == DoorAvailability::Unknown || *f_exp == DoorAvailability::Unknown {
                    assert_ne!(res.stall_exit_state, "available");
                }
                if *f_exp == DoorAvailability::Unavailable {
                    assert!(res.needs_refresh_before_next_alert);
                    assert!(res.ordinary_incident_intact);
                }
            }
        }
        let unbacked = assess_backup_doors(&BackupDoorInput {
            has_preferred_key: Some(false),
            preferred_quorum_ready: Some(false),
            committee_keys: Some(ks),
            committee_threshold: Some(3),
            archivist_statuses: Some(two_active),
            current_height: Some(1_050),
            recovery_fallback_height: Some(2_000),
            ..BackupDoorInput::default()
        });
        assert_eq!(unbacked.stall_exit_label, "Stall exit unbacked");
        assert_eq!(unbacked.blocks_until_recovery, Some(950));
    }

    #[test]
    fn incomplete_archivist_records_resolve_to_unknown_not_available_or_unavailable() {
        let ks: Vec<String> = (1u8..=5).map(|i| format!("{:02x}", i).repeat(32)).collect();
        // 2 active + 2 missing + 1 inactive => active (2) < 3, active + missing (4) >= 3 => Unknown
        let partial = vec![
            arch(&ks[0], true, Some(500)),
            arch(&ks[1], true, Some(500)),
            arch(&ks[2], false, Some(100)),
        ];
        let res = assess_backup_doors(&BackupDoorInput {
            has_preferred_key: Some(true),
            preferred_quorum_ready: Some(true),
            committee_keys: Some(ks),
            committee_threshold: Some(3),
            archivist_statuses: Some(partial),
            current_height: Some(510),
            ..BackupDoorInput::default()
        });
        assert_eq!(res.fallback, DoorAvailability::Unknown);
        assert_eq!(res.committee_active, Some(2));
        assert_eq!(res.committee_missing, Some(2));
        assert_eq!(res.stall_exit_state, "backup_unknown");
    }

    #[test]
    fn empty_state_reports_no_data_never_zero_percent() {
        let report = build_report(
            &[],
            BackupDoorStatus::unknown(None, Some(100)),
            Some(100),
            DEFAULT_EPOCH_BLOCKS,
            DEFAULT_ROLLING_WINDOW_EPOCHS,
        );
        assert!(!report.has_data);
        assert_eq!(report.total_spends, 0);
        assert!(report.rows.is_empty());
        assert!(report.generations.is_empty());
        assert_eq!(report.backup_doors.preferred, DoorAvailability::Unknown);
        assert_eq!(report.backup_doors.fallback, DoorAvailability::Unknown);
        assert_eq!(report.backup_doors.stall_exit_state, "unknown");
    }

    #[test]
    fn rising_steady_falling_trends_and_insurer_warning() {
        let mk = |n: u8, gen: u32, epoch: u32, purpose: &'static str, door: Door| DoorSpend {
            outpoint: op(n),
            key_generation: gen,
            epoch,
            purpose,
            door,
        };
        // Gen 1: epoch 10 has 0% fallback (2 pref), epoch 11 has 66.7% fallback (1 pref, 2 fb) => rising
        let rising = vec![
            mk(1, 1, 10, "stall", Door::Preferred),
            mk(2, 1, 10, "stall", Door::Preferred),
            mk(3, 1, 11, "stall", Door::Preferred),
            mk(4, 1, 11, "stall", Door::Fallback),
            mk(5, 1, 11, "stall", Door::Fallback),
            mk(5, 1, 11, "stall", Door::Preferred), // duplicate outpoint ignored
        ];
        let rep = build_report(&rising, BackupDoorStatus::unknown(None, Some(115)), Some(115), 10, 1);
        assert!(rep.has_data);
        assert_eq!(rep.total_spends, 5);
        assert_eq!(rep.generations[0].trend, "rising");
        assert!(rep.generations[0].insurer_warning);

        // Epoch 12 (height 120) has no spends in a window of 1 => honestly "no_data"
        let rep_empty_win = build_report(&rising, BackupDoorStatus::unknown(None, Some(120)), Some(120), 10, 1);
        assert_eq!(rep_empty_win.generations[0].trend, "no_data");
        assert_eq!(rep_empty_win.generations[0].rolling_fallback_share, None);
        assert!(!rep_empty_win.generations[0].insurer_warning);

        // Falling: epoch 10 has 100% fallback, epoch 11 has 0% fallback
        let falling = vec![
            mk(10, 2, 10, "entry-holding", Door::Fallback),
            mk(11, 2, 11, "entry-holding", Door::Preferred),
        ];
        let rep_f = build_report(&falling, BackupDoorStatus::unknown(None, Some(115)), Some(115), 10, 1);
        assert_eq!(rep_f.generations[0].trend, "falling");
        assert!(!rep_f.generations[0].insurer_warning);

        // Steady: epoch 10 and 11 both 0% fallback
        let steady = vec![
            mk(20, 3, 10, "stall", Door::Preferred),
            mk(21, 3, 11, "stall", Door::Preferred),
        ];
        let rep_s = build_report(&steady, BackupDoorStatus::unknown(None, Some(115)), Some(115), 10, 1);
        assert_eq!(rep_s.generations[0].trend, "steady");
        assert!(!rep_s.generations[0].insurer_warning);
        let _ = Txid::from_str; // silence unused import check if ever changed
    }

    #[test]
    fn rpc_url_reachable_fast_handles_closed_port_and_onion() {
        let listener = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
        let closed_port = listener.local_addr().unwrap().port();
        drop(listener);

        let closed_url = format!("http://u:p@127.0.0.1:{closed_port}");
        let start = std::time::Instant::now();
        assert!(!rpc_url_reachable_fast(&closed_url));
        assert!(start.elapsed() < std::time::Duration::from_secs(2));

        assert!(rpc_url_reachable_fast("http://u:p@example234567.onion:38332"));
        assert!(!rpc_url_reachable_fast("http://"));
    }
}
