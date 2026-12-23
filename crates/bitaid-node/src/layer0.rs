//! Node-side verification and parent-release helpers for insurer layer-0 protected two-door
//! stall payouts (Specification Appendix B.1, §3.6, C4.9).
//!
//! NOT wired into live `roles.rs` flows yet: Claude will call these functions when connecting the
//! caller-side stall exit.

use crate::chain::Rpc;
use crate::wire;
use bitaid_core::layer0::{
    attach_insurer_parent_witness, authorize_stall_with_insurers, build_insurer_child_tx,
    build_insurer_parent_tx, insurer_stall_retire_digest, verify_insurer_child_before_parent_release,
    verify_insurer_parent_sig, InsurerProtectedTemplate, InsurerSourceLog, InsurerStallAuthData,
};
use bitaid_core::oracle::verify_bip340;
use bitaid_core::outputs::buffer_leaf;
use bitaid_core::scripts::two_keys;
use bitaid_core::stall::{Door, InsurerSourceInput, StallPlan, StallRow, Terminal, TerminalLog};
use bitaid_core::tree::ScriptTree;
use bitcoin::secp256k1::XOnlyPublicKey;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use std::collections::{BTreeMap, BTreeSet};
use std::str::FromStr;

/// An anchored pre-incident insurer stall authorization (`Msg::InsurerStallAuth`).
#[derive(Clone, Debug)]
pub struct AnchoredInsurerAuth {
    pub anchor_height: u32,
    pub auth: InsurerStallAuthData,
    pub auth_sig: String,
}

/// An anchored retirement record (`Msg::InsurerStallAuthRetire`).
#[derive(Clone, Debug)]
pub struct AnchoredInsurerRetire {
    pub anchor_height: u32,
    pub caller: String,
    pub funding_a: String,
    pub a_version: u32,
    pub source_op: String,
    pub parent_txid: String,
    pub insurer_key: String,
    pub retire_sig: String,
}

/// One verified, effective insurer layer-0 source ready for `resolve` and child construction.
#[derive(Clone, Debug)]
pub struct VerifiedInsurerSource {
    pub anchor_height: u32,
    pub source_op: OutPoint,
    pub source_value: u64,
    pub authorized_amount: u64,
    pub insurer_key: XOnlyPublicKey,
    pub insurer_cold_key: XOnlyPublicKey,
    pub insurer_return_spk: ScriptBuf,
    pub parent_tx: Transaction,
    pub parent_txid: Txid,
    pub insurer_parent_sig: [u8; 64],
    pub template: InsurerProtectedTemplate,
    pub buffer_tree: ScriptTree,
}

/// Result of checking candidate insurer layer-0 authorizations against the chain, retirements,
/// and durable source locks.
#[derive(Clone, Debug, Default)]
pub struct InsurerCoverCheck {
    /// Verified effective sources, deterministically sorted by `(anchor_height, source_op)`.
    pub effective: Vec<VerifiedInsurerSource>,
    /// Plain-words warnings (each contains `"stall insurer cover unbacked"`). Never blocks A's exit.
    pub warnings: Vec<String>,
    /// The chain node could not be asked about a source: whether it backs the alert is unknown, so no
    /// plan may be resolved from this check. Asked again later.
    pub undecided: bool,
}

fn parse_sig64(hex_sig: &str) -> Option<[u8; 64]> {
    let b = hex::decode(hex_sig).ok()?;
    b.try_into().ok()
}

fn unbacked_warn(source_op: &str, why: &str) -> String {
    format!("stall insurer cover unbacked ({source_op}): {why}")
}

/// Verifies candidate insurer layer-0 authorizations against the current funding version,
/// committee, pool keys, `cold_delay`, retirement records, confirmed unspent buffer UTXOs,
/// pre-signed parent transactions, and optional durable `source_log`.
///
/// `alert_height` is the block that anchored the alert. Cover is what the insurer had authorized, and
/// not retired, by then ("before dispatch", B.1): nobody adds or withdraws it once a stall is under way,
/// and every node reads the same list whenever it looks.
///
/// Conflicting active authorizations for the same `source_op` are all rejected (fail closed) so
/// the same backing output is never counted twice.
#[allow(clippy::too_many_arguments)]
pub fn verify_insurer_sources(
    rpc: &Rpc,
    chain: &str,
    funding_a: &OutPoint,
    a_version: u32,
    caller: &str,
    alert_height: u32,
    expected_committee: &[XOnlyPublicKey],
    expected_oracle: &XOnlyPublicKey,
    expected_preferred: &XOnlyPublicKey,
    expected_cold_delay: u32,
    auths: &[AnchoredInsurerAuth],
    retires: &[AnchoredInsurerRetire],
    source_log: Option<&InsurerSourceLog>,
    buffer_trees: &BTreeMap<OutPoint, ScriptTree>,
) -> InsurerCoverCheck {
    let mut warnings = Vec::new();
    let mut undecided = false;
    let fa_str = funding_a.to_string();
    let exp_comm_hex: Vec<String> = expected_committee
        .iter()
        .map(|k| hex::encode(k.serialize()))
        .collect();
    let exp_oracle_hex = hex::encode(expected_oracle.serialize());
    let exp_pref_hex = hex::encode(expected_preferred.serialize());

    // Index valid retirements by (source_op, parent_txid, insurer_key).
    let mut retired_keys: BTreeSet<(String, String, String)> = BTreeSet::new();
    for r in retires {
        if r.anchor_height > alert_height || r.caller != caller || r.funding_a != fa_str || r.a_version != a_version {
            continue;
        }
        let Some(ins_pk) = wire::xonly(&r.insurer_key) else {
            continue;
        };
        let Some(sig) = parse_sig64(&r.retire_sig) else {
            continue;
        };
        let dig = insurer_stall_retire_digest(
            chain,
            &r.caller,
            &r.funding_a,
            r.a_version,
            &r.source_op,
            &r.parent_txid,
        );
        if verify_bip340(&ins_pk.serialize(), &dig, &sig) {
            retired_keys.insert((
                r.source_op.clone(),
                r.parent_txid.clone(),
                r.insurer_key.clone(),
            ));
        }
    }

    let mut candidates: Vec<VerifiedInsurerSource> = Vec::new();
    let mut by_source_op: BTreeMap<OutPoint, Vec<usize>> = BTreeMap::new();

    for entry in auths {
        let a = &entry.auth;
        let op_label = a.source_op.as_str();

        if entry.anchor_height > alert_height {
            warnings.push(unbacked_warn(op_label, "authorized only after the alert"));
            continue;
        }
        if a.chain != chain {
            warnings.push(unbacked_warn(op_label, "authorization is for a different chain"));
            continue;
        }
        if a.caller != caller || a.funding_a != fa_str || a.a_version != a_version {
            warnings.push(unbacked_warn(
                op_label,
                "authorization is stale or for a different funding version",
            ));
            continue;
        }
        if a.committee != exp_comm_hex
            || a.oracle_key != exp_oracle_hex
            || a.preferred_key != exp_pref_hex
            || a.cold_delay != expected_cold_delay
        {
            warnings.push(unbacked_warn(
                op_label,
                "authorization does not match this alert's pool keys, committee, or recovery wait",
            ));
            continue;
        }
        let Some(insurer_key) = wire::xonly(&a.insurer_key) else {
            warnings.push(unbacked_warn(op_label, "invalid insurer key"));
            continue;
        };
        let Some(insurer_cold_key) = wire::xonly(&a.insurer_cold_key) else {
            warnings.push(unbacked_warn(op_label, "invalid insurer recovery key"));
            continue;
        };
        let Some(auth_sig) = parse_sig64(&entry.auth_sig) else {
            warnings.push(unbacked_warn(op_label, "invalid authorization signature format"));
            continue;
        };
        if !verify_bip340(&insurer_key.serialize(), &a.digest(), &auth_sig) {
            warnings.push(unbacked_warn(op_label, "authorization signature does not verify"));
            continue;
        }
        if retired_keys.contains(&(
            a.source_op.clone(),
            a.parent_txid.clone(),
            a.insurer_key.clone(),
        )) {
            warnings.push(unbacked_warn(op_label, "insurer retired this cover before stall"));
            continue;
        }
        let Ok(source_op) = OutPoint::from_str(&a.source_op) else {
            warnings.push(unbacked_warn(op_label, "invalid backing outpoint"));
            continue;
        };
        let Some(buffer_tree) = buffer_trees.get(&source_op) else {
            warnings.push(unbacked_warn(op_label, "missing buffer script descriptor"));
            continue;
        };
        // the key that signs must be the one the buffer's own script names: otherwise anyone could
        // "authorize" somebody else's buffer, and by conflicting with the real one void it
        if buffer_tree.scripts.get(buffer_leaf::WITHDRAW) != Some(&two_keys(&insurer_key, expected_oracle)) {
            warnings.push(unbacked_warn(op_label, "signed by a key that does not own the insurer buffer"));
            continue;
        }
        let Ok(insurer_return_spk) = ScriptBuf::from_hex(&a.insurer_return_spk) else {
            warnings.push(unbacked_warn(op_label, "invalid insurer return script"));
            continue;
        };
        // already locked to this very parent: a retry after the parent went out must find the same
        // sources again, or the plan would change and the recorded decision could never be finished
        let locked = source_log.and_then(|l| l.get(&source_op).ok().flatten()).is_some_and(|p| {
            p.funding_a == fa_str && p.version == a_version && p.parent_txid == a.parent_txid
        });
        let utxo = match rpc.utxo_state(&source_op) {
            Ok(Some((_, 0))) => {
                warnings.push(unbacked_warn(op_label, "backing output is not yet confirmed"));
                continue;
            }
            Ok(Some((o, _))) => o,
            Ok(None) if locked && Txid::from_str(&a.parent_txid).is_ok_and(|t| rpc.knows(&t)) => TxOut {
                value: Amount::from_sat(a.source_value),
                script_pubkey: buffer_tree.script_pubkey(),
            },
            Ok(None) => {
                warnings.push(unbacked_warn(op_label, "backing output is already spent or missing"));
                continue;
            }
            Err(e) => {
                undecided = true;
                warnings.push(unbacked_warn(op_label, &format!("the chain node did not answer ({e}); asked again")));
                continue;
            }
        };
        if utxo.script_pubkey != buffer_tree.script_pubkey() {
            warnings.push(unbacked_warn(
                op_label,
                "backing output script does not match the insurer buffer",
            ));
            continue;
        }
        if utxo.value.to_sat() != a.source_value {
            warnings.push(unbacked_warn(
                op_label,
                "backing output amount does not match authorization",
            ));
            continue;
        }
        if a.authorized_amount < a.source_value && insurer_return_spk != utxo.script_pubkey {
            warnings.push(unbacked_warn(
                op_label,
                "shared buffer remainder must return to the original buffer script",
            ));
            continue;
        }
        let Ok(template) = InsurerProtectedTemplate::new_with_delay(
            expected_committee.to_vec(),
            *expected_oracle,
            *expected_preferred,
            insurer_cold_key,
            expected_cold_delay,
        ) else {
            warnings.push(unbacked_warn(op_label, "invalid protected two-door template"));
            continue;
        };
        let parent_tx = match build_insurer_parent_tx(
            source_op,
            a.source_value,
            &insurer_return_spk,
            a.authorized_amount,
            &template.script_pubkey(),
        ) {
            Ok(tx) => tx,
            Err(e) => {
                warnings.push(unbacked_warn(op_label, &e));
                continue;
            }
        };
        let parent_txid = parent_tx.compute_txid();
        if parent_txid.to_string() != a.parent_txid {
            warnings.push(unbacked_warn(
                op_label,
                "pre-signed parent transaction does not match authorization",
            ));
            continue;
        }
        let Some(insurer_parent_sig) = parse_sig64(&a.insurer_parent_sig) else {
            warnings.push(unbacked_warn(op_label, "invalid parent signature format"));
            continue;
        };
        if !verify_insurer_parent_sig(
            &insurer_key,
            buffer_tree,
            &parent_tx,
            a.source_value,
            &insurer_parent_sig,
        ) {
            warnings.push(unbacked_warn(
                op_label,
                "insurer pre-signed parent signature does not verify",
            ));
            continue;
        }
        if let Some(slog) = source_log {
            if let Ok(Some(prev)) = slog.get(&source_op) {
                if prev.funding_a != fa_str
                    || prev.version != a_version
                    || prev.parent_txid != a.parent_txid
                {
                    warnings.push(unbacked_warn(
                        op_label,
                        "backing output is already locked to another alert or parent transaction",
                    ));
                    continue;
                }
            }
        }
        let idx = candidates.len();
        candidates.push(VerifiedInsurerSource {
            anchor_height: entry.anchor_height,
            source_op,
            source_value: a.source_value,
            authorized_amount: a.authorized_amount,
            insurer_key,
            insurer_cold_key,
            insurer_return_spk,
            parent_tx,
            parent_txid,
            insurer_parent_sig,
            template,
            buffer_tree: buffer_tree.clone(),
        });
        by_source_op.entry(source_op).or_default().push(idx);
    }

    // Refuse conflicting active authorizations for the same source_op (never double-count).
    let mut keep = BTreeSet::new();
    for (op, idxs) in by_source_op {
        if idxs.len() == 1 {
            keep.insert(idxs[0]);
        } else {
            let first = &candidates[idxs[0]];
            let all_same = idxs[1..].iter().all(|&i| {
                let c = &candidates[i];
                c.parent_txid == first.parent_txid
                    && c.authorized_amount == first.authorized_amount
                    && c.insurer_parent_sig == first.insurer_parent_sig
            });
            if all_same {
                // Identical duplicate: keep earliest anchor height deterministically.
                let best = *idxs
                    .iter()
                    .min_by_key(|&&i| candidates[i].anchor_height)
                    .unwrap();
                keep.insert(best);
            } else {
                warnings.push(unbacked_warn(
                    &op.to_string(),
                    "conflicting active authorizations exist for the same backing output",
                ));
            }
        }
    }

    let mut effective: Vec<VerifiedInsurerSource> = candidates
        .into_iter()
        .enumerate()
        .filter_map(|(i, c)| keep.contains(&i).then_some(c))
        .collect();
    effective.sort_by(|a, b| {
        (a.anchor_height, a.source_op.to_string())
            .cmp(&(b.anchor_height, b.source_op.to_string()))
    });

    InsurerCoverCheck {
        effective,
        warnings,
        undecided,
    }
}

/// Converts verified sources to `bitaid_core::stall::InsurerSourceInput` for `stall::resolve`.
pub fn to_stall_source_inputs(effective: &[VerifiedInsurerSource]) -> Vec<InsurerSourceInput> {
    effective
        .iter()
        .map(|s| InsurerSourceInput {
            anchor_height: s.anchor_height,
            source_op: s.source_op.to_string(),
            authorized_amount: s.authorized_amount,
        })
        .collect()
}

/// Builds the canonical `StallDecision::insurer_sources` list: `(source_op, parent_txid, draw)`,
/// ordered by `(anchor_height, source_op)`.
pub fn to_decision_sources(
    plan: &StallPlan,
    effective: &[VerifiedInsurerSource],
) -> Vec<(String, String, u64)> {
    let parent_by_op: BTreeMap<String, String> = effective
        .iter()
        .map(|s| (s.source_op.to_string(), s.parent_txid.to_string()))
        .collect();
    plan.insurer_sources
        .iter()
        .filter_map(|sp| {
            let ptx = parent_by_op.get(&sp.source_op)?;
            Some((sp.source_op.clone(), ptx.clone(), sp.draw))
        })
        .collect()
}

/// Builds unsigned distribution children for every insurer source drawn by an `ActiveStall` plan,
/// locks every `source_op` first in `source_log`, and then records `Terminal::Stall` in
/// `terminal_log` with the full `source_op -> child_unsigned_txid` map.
///
/// Refuses non-`ActiveStall` rows (`Silence`, `NoWinners`) and any conflicting terminal/source lock.
#[allow(clippy::too_many_arguments)]
pub fn prepare_insurer_children(
    terminal_log: &TerminalLog,
    source_log: &InsurerSourceLog,
    funding_a: &OutPoint,
    version: u32,
    plan: &StallPlan,
    a_unsigned_txid: &str,
    effective: &[VerifiedInsurerSource],
    winner_spks: &BTreeMap<String, ScriptBuf>,
) -> Result<(BTreeMap<OutPoint, Transaction>, Terminal), String> {
    if !plan.insurer_sources.is_empty() && plan.row != StallRow::ActiveStall {
        return Err("insurer layer-0 cover can only be drawn on an active stall".into());
    }
    if plan.row != StallRow::ActiveStall {
        let term = authorize_stall_with_insurers(
            terminal_log,
            source_log,
            funding_a,
            version,
            &hex::encode(plan.digest()),
            a_unsigned_txid,
            &[],
        )?;
        return Ok((BTreeMap::new(), term));
    }

    let by_op: BTreeMap<String, &VerifiedInsurerSource> = effective
        .iter()
        .map(|s| (s.source_op.to_string(), s))
        .collect();

    let mut children = BTreeMap::new();
    let mut lock_entries = Vec::with_capacity(plan.insurer_sources.len());

    for sp in &plan.insurer_sources {
        let src = by_op
            .get(&sp.source_op)
            .ok_or_else(|| format!("missing verified insurer source {}", sp.source_op))?;
        if src.authorized_amount != sp.authorized_amount {
            return Err(format!(
                "authorized amount mismatch for insurer source {}",
                sp.source_op
            ));
        }
        let mut payout_outs = Vec::with_capacity(sp.payouts.len());
        for (winner, sat) in &sp.payouts {
            let spk = winner_spks
                .get(winner)
                .ok_or_else(|| format!("missing payout script for winner {winner}"))?;
            payout_outs.push((*sat, spk.clone()));
        }
        let unused_return = (sp.unused_return > 0)
            .then(|| (sp.unused_return, src.insurer_return_spk.clone()));
        let child = build_insurer_child_tx(
            src.parent_txid,
            src.authorized_amount,
            &payout_outs,
            unused_return,
        )?;
        let child_txid = child.compute_txid().to_string();
        lock_entries.push((src.source_op, src.parent_txid.to_string(), child_txid));
        children.insert(src.source_op, child);
    }

    let term = authorize_stall_with_insurers(
        terminal_log,
        source_log,
        funding_a,
        version,
        &hex::encode(plan.digest()),
        a_unsigned_txid,
        &lock_entries,
    )?;
    Ok((children, term))
}

/// Oracle release gate for one insurer layer-0 parent transaction:
/// 1. Confirms `terminal_log` recorded `Terminal::Stall` (never `Incident`) binding this exact
///    `source_op -> child_unsigned_txid`.
/// 2. Confirms `source_log` locked this exact `source_op` to the same `(funding_a, version,
///    parent_txid, child_unsigned_txid)`.
/// 3. Runs `verify_insurer_child_before_parent_release` (checks replication, `cold_delay`, v3
///    TRUC structure, exact output sum + P2A, and valid Preferred or Fallback witness).
/// 4. Clones `src.parent_tx` and attaches `[oracle_parent_sig, insurer_parent_sig, script, ctrl]`.
#[allow(clippy::too_many_arguments)]
pub fn release_insurer_parent(
    terminal_log: &TerminalLog,
    source_log: &InsurerSourceLog,
    funding_a: &OutPoint,
    version: u32,
    src: &VerifiedInsurerSource,
    signed_child: &Transaction,
    replicated: bool,
    expected_cold_delay: u32,
    oracle_parent_sig: [u8; 64],
) -> Result<(Transaction, Door), String> {
    let child_txid = signed_child.compute_txid().to_string();
    let op_str = src.source_op.to_string();

    let Some(Terminal::Stall {
        plan,
        insurer_children,
        ..
    }) = terminal_log.get(funding_a, version)?
    else {
        return Err("funding version is not terminally authorized as a stall".into());
    };
    match insurer_children.get(&op_str) {
        Some(locked) if locked == &child_txid => {}
        Some(locked) => {
            return Err(format!(
                "child txid {child_txid} does not match terminal-locked {locked} for {op_str}"
            ));
        }
        None => {
            return Err(format!(
                "insurer source {op_str} is not committed in Terminal::Stall"
            ));
        }
    }

    let Some(srec) = source_log.get(&src.source_op)? else {
        return Err(format!("insurer source {op_str} is not locked in source log"));
    };
    if srec.funding_a != funding_a.to_string()
        || srec.version != version
        || srec.plan != plan
        || srec.parent_txid != src.parent_txid.to_string()
        || srec.child_unsigned_txid != child_txid
    {
        return Err(format!(
            "insurer source {op_str} lock does not match parent/child authorization"
        ));
    }

    let door = verify_insurer_child_before_parent_release(
        &src.template,
        src.parent_txid,
        src.authorized_amount,
        signed_child,
        replicated,
        expected_cold_delay,
    )?;

    let mut parent = src.parent_tx.clone();
    attach_insurer_parent_witness(
        &src.buffer_tree,
        &mut parent,
        src.insurer_parent_sig,
        oracle_parent_sig,
    )?;
    Ok((parent, door))
}
