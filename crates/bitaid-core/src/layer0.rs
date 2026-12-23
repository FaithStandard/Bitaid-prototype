//! Insurer layer-0 protected two-door stall payout (Specification Appendix B.1, §3.6, C4.9).
//!
//! Each insurer layer-0 authorization backs an active stall (`StallRow::ActiveStall`) from a
//! confirmed insurer buffer output (`buffer_leaf::WITHDRAW`: `two_keys(insurer, oracle)`). At
//! funding A's creation (and each re-lock), the insurer pre-signs a zero-fee v3 TRUC parent
//! transaction moving `authorized_amount` into a two-door protected output (returning any shared
//! buffer remainder directly to `insurer_return_spk` on vout 1):
//! - Leaf 0 (`FALLBACK`): `policy_and(ceil(m/2) of committee, oracle)` — ordinary pool key plus
//!   half of A's committed archivist committee, rounded up (ratio, never a hardcoded constant);
//! - Leaf 1 (`RECOVERY`): `after_relative(cold_delay, insurer_cold)` — insurer's cold recovery key
//!   alone after `PROTECTED_COLD_DELAY` (65,535 blocks by default; configurable `1..=65_535` for
//!   tests). No claimant-only leaf and no caller key;
//! - Leaf 2 (`PREFERRED`): `single_key(preferred)` — pool's preferred key alone.
//!
//! The oracle withholds its co-signature on the parent until the single-input zero-fee v3 TRUC
//! distribution child (paying winners equally with zero second commission, returning any unused
//! balance to `insurer_return_spk`, never to the caller) is signed on either door, verified against
//! `parent_txid:0`, and replicated.
//!
//! Durable locking: [`InsurerSourceLog`] locks every `source_op` with the same OS file lock and
//! atomic write pattern as [`TerminalLog`]. [`authorize_stall_with_insurers`] fixes the full map of
//! `source_op -> child_unsigned_txid`, locks every `source_op` first, and only then records
//! [`Terminal::Stall`]. Both steps are idempotent on repeat so a crash in between can simply be
//! retried, while any conflicting decision is refused.

use crate::hashes::tagged;
use crate::oracle::verify_bip340;
use crate::outputs::{buffer_leaf, PROTECTED_COLD_DELAY};
use crate::payouts::DUST;
use crate::scripts::{after_relative, nums, p2a, policy_and, single_key, KeyPolicy};
use crate::stall::{Door, Terminal, TerminalLog};
use crate::tree::ScriptTree;
use crate::txbuild;
use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::{Secp256k1, Verification, XOnlyPublicKey};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use serde::{Deserialize, Serialize};
use std::collections::{BTreeMap, HashSet};
use std::path::PathBuf;

/// Leaf indices of the two-door insurer layer-0 protected output (Appendix B.1, C4.9).
pub mod insurer_protected_leaf {
    /// Ordinary pool key + `ceil(m/2)` of A's committed archivist committee.
    pub const FALLBACK: usize = 0;
    /// Insurer's cold recovery key alone after `cold_delay` blocks relative to parent confirmation.
    pub const RECOVERY: usize = 1;
    /// Pool's preferred key alone (`ceil(3N/4)`), distinct from the ordinary oracle key.
    pub const PREFERRED: usize = 2;
}

/// Ratio threshold for the fallback door's archivist committee: half rounded up (`ceil(m/2)`).
/// Never a hardcoded constant (5 -> 3, 7 -> 4, 4 -> 2, 3 -> 2).
pub fn committee_threshold(committee_len: usize) -> usize {
    committee_len.div_ceil(2)
}

/// Builds the two-door protected Tapscript tree with the specification default
/// `PROTECTED_COLD_DELAY` (65,535 blocks).
pub fn protected_two_door<C: Verification>(
    secp: &Secp256k1<C>,
    committee: &[XOnlyPublicKey],
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    insurer_cold: &XOnlyPublicKey,
) -> Result<ScriptTree, String> {
    protected_two_door_with_delay(
        secp,
        committee,
        oracle,
        preferred,
        insurer_cold,
        PROTECTED_COLD_DELAY,
    )
}

/// Builds the two-door protected Tapscript tree with an explicit BIP68 relative recovery delay
/// (`1..=65_535`). Validates distinct committee keys, disjoint from `oracle` and `preferred`, and
/// `oracle != preferred`. Threshold is always `committee.len().div_ceil(2)`.
pub fn protected_two_door_with_delay<C: Verification>(
    secp: &Secp256k1<C>,
    committee: &[XOnlyPublicKey],
    oracle: &XOnlyPublicKey,
    preferred: &XOnlyPublicKey,
    insurer_cold: &XOnlyPublicKey,
    cold_delay: u32,
) -> Result<ScriptTree, String> {
    if committee.is_empty() {
        return Err("insurer protected output requires a non-empty committee".into());
    }
    if oracle == preferred {
        return Err("preferred key must be distinct from the ordinary oracle key".into());
    }
    if !(1..=0xffff).contains(&cold_delay) {
        return Err("cold_delay must be within BIP68 block range 1..=65535".into());
    }
    let mut seen = HashSet::with_capacity(committee.len());
    for k in committee {
        if !seen.insert(*k) {
            return Err("duplicate committee key in insurer protected output".into());
        }
        if k == oracle || k == preferred {
            return Err("committee key must not overlap oracle or preferred pool keys".into());
        }
    }
    let threshold = committee_threshold(committee.len());
    let committee_policy = KeyPolicy::of(threshold, committee.to_vec());
    Ok(ScriptTree::new(
        secp,
        nums(),
        vec![
            policy_and(&committee_policy, oracle),
            after_relative(cold_delay, insurer_cold),
            single_key(preferred),
        ],
    ))
}

/// Classify a confirmed spend of an insurer layer-0 two-door protected output by its revealed
/// Tapscript leaf (BIP 341). Annex-safe, matching [`crate::stall::door_of`].
///
/// Returns `Some(Door::Preferred)` for leaf 2, `Some(Door::Fallback)` for leaf 0, and `None` for
/// the recovery leaf (leaf 1), legacy 2-leaf `protected` outputs, key-path spends, or malformed
/// witnesses.
pub fn protected_door_of(tree: &ScriptTree, witness: &Witness) -> Option<Door> {
    if tree.scripts.len() != 3 {
        return None; // exclude legacy 2-leaf `protected` outputs and other layouts
    }
    let mut n = witness.len();
    if n >= 3 && witness.last().is_some_and(|l| l.first() == Some(&0x50)) {
        n -= 1; // drop BIP 341 annex
    }
    if n < 2 {
        return None;
    }
    let script = witness.nth(n - 2)?;
    if script == tree.scripts[insurer_protected_leaf::PREFERRED].as_bytes() {
        Some(Door::Preferred)
    } else if script == tree.scripts[insurer_protected_leaf::FALLBACK].as_bytes() {
        Some(Door::Fallback)
    } else {
        None
    }
}

/// Validated template for an insurer layer-0 protected two-door output.
#[derive(Clone, Debug)]
pub struct InsurerProtectedTemplate {
    pub committee: Vec<XOnlyPublicKey>,
    pub threshold: usize,
    pub oracle: XOnlyPublicKey,
    pub preferred: XOnlyPublicKey,
    pub insurer_cold: XOnlyPublicKey,
    pub cold_delay: u32,
    pub tree: ScriptTree,
}

impl InsurerProtectedTemplate {
    /// Builds an [`InsurerProtectedTemplate`] with the specification default `PROTECTED_COLD_DELAY`.
    pub fn new(
        committee: Vec<XOnlyPublicKey>,
        oracle: XOnlyPublicKey,
        preferred: XOnlyPublicKey,
        insurer_cold: XOnlyPublicKey,
    ) -> Result<Self, String> {
        Self::new_with_delay(
            committee,
            oracle,
            preferred,
            insurer_cold,
            PROTECTED_COLD_DELAY,
        )
    }

    /// Builds an [`InsurerProtectedTemplate`] with an explicit BIP68 recovery delay (`1..=65_535`).
    pub fn new_with_delay(
        committee: Vec<XOnlyPublicKey>,
        oracle: XOnlyPublicKey,
        preferred: XOnlyPublicKey,
        insurer_cold: XOnlyPublicKey,
        cold_delay: u32,
    ) -> Result<Self, String> {
        let secp = Secp256k1::verification_only();
        let tree = protected_two_door_with_delay(
            &secp,
            &committee,
            &oracle,
            &preferred,
            &insurer_cold,
            cold_delay,
        )?;
        let threshold = committee_threshold(committee.len());
        Ok(Self {
            committee,
            threshold,
            oracle,
            preferred,
            insurer_cold,
            cold_delay,
            tree,
        })
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.tree.script_pubkey()
    }
}

// ------------------------------------------------------------------ parent tx (insurer buffer -> protected)

/// Builds the zero-fee v3 TRUC parent transaction moving `authorized_amount` from `source_op`
/// into `protected_spk` (vout 0), returning any shared-buffer remainder to `insurer_return_spk`
/// (vout 1), and ending with a zero-value P2A anchor.
///
/// Rejects zero or sub-dust `authorized_amount`, `authorized_amount > source_value`, and sub-dust
/// non-zero remainder.
pub fn build_insurer_parent_tx(
    source_op: OutPoint,
    source_value: u64,
    insurer_return_spk: &ScriptBuf,
    authorized_amount: u64,
    protected_spk: &ScriptBuf,
) -> Result<Transaction, String> {
    if authorized_amount == 0 {
        return Err("zero insurer authorization leaves the backing input alone".into());
    }
    if authorized_amount < DUST {
        return Err(format!(
            "authorized insurer cover {authorized_amount} below dust ({DUST})"
        ));
    }
    if authorized_amount > source_value {
        return Err(format!(
            "authorized insurer cover {authorized_amount} exceeds source value {source_value}"
        ));
    }
    let remainder = source_value - authorized_amount;
    if remainder > 0 && remainder < DUST {
        return Err(format!(
            "shared buffer remainder {remainder} below dust ({DUST})"
        ));
    }
    let mut output = vec![TxOut {
        value: Amount::from_sat(authorized_amount),
        script_pubkey: protected_spk.clone(),
    }];
    if remainder > 0 {
        output.push(TxOut {
            value: Amount::from_sat(remainder),
            script_pubkey: insurer_return_spk.clone(),
        });
    }
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: p2a(),
    });
    Ok(Transaction {
        version: txbuild::VERSION,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: source_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        }],
        output,
    })
}

/// Tapscript sighash (BIP342, `SIGHASH_DEFAULT`) for `buffer_leaf::WITHDRAW` on `parent`.
pub fn insurer_parent_sighash(
    buffer_tree: &ScriptTree,
    parent: &Transaction,
    source_value: u64,
) -> [u8; 32] {
    let prev = [txbuild::txout(source_value, buffer_tree.script_pubkey())];
    txbuild::scriptspend_digest(parent, 0, &prev, &buffer_tree.scripts[buffer_leaf::WITHDRAW])
}

/// Verifies the insurer's pre-signed BIP340 signature over `buffer_leaf::WITHDRAW`.
pub fn verify_insurer_parent_sig(
    insurer: &XOnlyPublicKey,
    buffer_tree: &ScriptTree,
    parent: &Transaction,
    source_value: u64,
    insurer_sig: &[u8; 64],
) -> bool {
    let digest = insurer_parent_sighash(buffer_tree, parent, source_value);
    verify_bip340(&insurer.serialize(), &digest, insurer_sig)
}

/// Attaches the `buffer_leaf::WITHDRAW` (`two_keys(insurer, oracle)`) witness on `parent.input[0]`.
/// Stack order matches `scripts::two_keys`: `[oracle_sig, insurer_sig, script, control]`.
pub fn attach_insurer_parent_witness(
    buffer_tree: &ScriptTree,
    parent: &mut Transaction,
    insurer_sig: [u8; 64],
    oracle_sig: [u8; 64],
) -> Result<(), String> {
    if parent.input.len() != 1 {
        return Err("insurer parent transaction must have exactly one input".into());
    }
    parent.input[0].witness = Witness::from_slice(&[
        oracle_sig.to_vec(),
        insurer_sig.to_vec(),
        buffer_tree.scripts[buffer_leaf::WITHDRAW].as_bytes().to_vec(),
        buffer_tree.control(buffer_leaf::WITHDRAW).serialize(),
    ]);
    Ok(())
}

// ------------------------------------------------------------------ draw math & child tx

/// Computes `(draw, unused_return)` for one insurer source backing `num_winners` winners.
///
/// - Returns `Ok(None)` when the source should be skipped and returned whole (no winners, zero
///   draw, or draw so small that any winner's equal share would fall below [`DUST`], including
///   after clamping down to leave a relayable unused-return output).
/// - When `0 < authorized_amount - draw < DUST`, clamps `draw` down by `DUST - unused` so
///   `unused_return == DUST`, then re-checks that every winner's share stays `>= DUST`.
pub fn compute_source_draw(
    authorized_amount: u64,
    desired_draw: u64,
    num_winners: usize,
) -> Result<Option<(u64, u64)>, String> {
    if num_winners == 0 || desired_draw == 0 || authorized_amount == 0 {
        return Ok(None);
    }
    let mut draw = desired_draw.min(authorized_amount);
    if draw / (num_winners as u64) < DUST {
        return Ok(None);
    }
    let mut unused = authorized_amount - draw;
    if unused > 0 && unused < DUST {
        let shortfall = DUST - unused;
        if draw <= shortfall {
            return Ok(None);
        }
        draw -= shortfall;
        unused = DUST;
        if draw / (num_winners as u64) < DUST {
            return Ok(None);
        }
    }
    Ok(Some((draw, unused)))
}

/// Builds the single-input zero-fee v3 TRUC distribution child spending ONLY `parent_txid:0`,
/// paying `winner_payouts` (each `>= DUST`), optional `unused_return` (to `insurer_return_spk`,
/// never the caller, `>= DUST` if `Some`), and ending with a zero-value P2A anchor.
pub fn build_insurer_child_tx(
    parent_txid: Txid,
    authorized_amount: u64,
    winner_payouts: &[(u64, ScriptBuf)],
    unused_return: Option<(u64, ScriptBuf)>,
) -> Result<Transaction, String> {
    if winner_payouts.is_empty() {
        return Err("insurer distribution child requires at least one winner output".into());
    }
    let mut sum = 0u64;
    let mut outs: Vec<(u64, ScriptBuf)> = Vec::with_capacity(winner_payouts.len() + 1);
    for (v, spk) in winner_payouts {
        if *v < DUST {
            return Err(format!("winner payout {v} below dust ({DUST})"));
        }
        sum = sum
            .checked_add(*v)
            .ok_or_else(|| "insurer child output sum overflow".to_string())?;
        outs.push((*v, spk.clone()));
    }
    if let Some((uv, uspk)) = unused_return {
        if uv < DUST {
            return Err(format!("unused insurer return {uv} below dust ({DUST})"));
        }
        sum = sum
            .checked_add(uv)
            .ok_or_else(|| "insurer child output sum overflow".to_string())?;
        outs.push((uv, uspk));
    }
    if sum != authorized_amount {
        return Err(format!(
            "insurer child outputs sum to {sum}, protected output holds {authorized_amount}"
        ));
    }
    Ok(txbuild::payout(
        OutPoint {
            txid: parent_txid,
            vout: 0,
        },
        &outs,
    ))
}

/// Tapscript sighash (BIP342, `SIGHASH_DEFAULT`) for the `PREFERRED` leaf of `child`.
pub fn insurer_child_preferred_sighash(
    tpl: &InsurerProtectedTemplate,
    child: &Transaction,
    authorized_amount: u64,
) -> [u8; 32] {
    let prev = [txbuild::txout(authorized_amount, tpl.script_pubkey())];
    txbuild::scriptspend_digest(
        child,
        0,
        &prev,
        &tpl.tree.scripts[insurer_protected_leaf::PREFERRED],
    )
}

/// Tapscript sighash (BIP342, `SIGHASH_DEFAULT`) for the `FALLBACK` leaf of `child`.
pub fn insurer_child_fallback_sighash(
    tpl: &InsurerProtectedTemplate,
    child: &Transaction,
    authorized_amount: u64,
) -> [u8; 32] {
    let prev = [txbuild::txout(authorized_amount, tpl.script_pubkey())];
    txbuild::scriptspend_digest(
        child,
        0,
        &prev,
        &tpl.tree.scripts[insurer_protected_leaf::FALLBACK],
    )
}

/// Attaches the `PREFERRED` door witness `[preferred_sig, script, control]` on `child.input[0]`.
pub fn attach_insurer_child_preferred_witness(
    tpl: &InsurerProtectedTemplate,
    child: &mut Transaction,
    preferred_sig: [u8; 64],
) -> Result<(), String> {
    if child.input.len() != 1 {
        return Err("insurer distribution child must have exactly one input".into());
    }
    child.input[0].witness = Witness::from_slice(&[
        preferred_sig.to_vec(),
        tpl.tree.scripts[insurer_protected_leaf::PREFERRED]
            .as_bytes()
            .to_vec(),
        tpl.tree
            .control(insurer_protected_leaf::PREFERRED)
            .serialize(),
    ]);
    Ok(())
}

/// Attaches the `FALLBACK` door witness (`policy_and(committee, oracle)`) on `child.input[0]`.
/// `committee_sigs` aligns by index with `tpl.committee`. Caps included signatures at
/// `tpl.threshold` (`committee.len().div_ceil(2)`) because `policy_and` uses `OP_NUMEQUALVERIFY`.
pub fn attach_insurer_child_fallback_witness(
    tpl: &InsurerProtectedTemplate,
    child: &mut Transaction,
    oracle_sig: [u8; 64],
    committee_sigs: &[Option<[u8; 64]>],
) -> Result<(), String> {
    let m = tpl.committee.len();
    if committee_sigs.len() != m {
        return Err(format!(
            "expected {m} committee signature slots, got {}",
            committee_sigs.len()
        ));
    }
    if child.input.len() != 1 {
        return Err("insurer distribution child must have exactly one input".into());
    }
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(m + 3);
    items.push(oracle_sig.to_vec());
    if m == 1 {
        let sig = committee_sigs[0].ok_or("single committee signature missing")?;
        items.push(sig.to_vec());
    } else {
        let mut given = 0usize;
        for slot in committee_sigs.iter().rev() {
            match slot.filter(|_| given < tpl.threshold) {
                Some(s) => {
                    items.push(s.to_vec());
                    given += 1;
                }
                None => items.push(Vec::new()),
            }
        }
        if given < tpl.threshold {
            return Err(format!(
                "insufficient committee signatures to attach: got {given}, need {}",
                tpl.threshold
            ));
        }
    }
    items.push(
        tpl.tree.scripts[insurer_protected_leaf::FALLBACK]
            .as_bytes()
            .to_vec(),
    );
    items.push(
        tpl.tree
            .control(insurer_protected_leaf::FALLBACK)
            .serialize(),
    );
    child.input[0].witness = Witness::from_slice(&items);
    Ok(())
}

/// Enforces the B.1 "sign the child first" oracle release gate before the oracle co-signs
/// `parent_tx`: checks replication, `cold_delay`, single-input v3 TRUC structure spending
/// `parent_txid:0`, exact output conservation + P2A anchor, and a valid witness on EITHER the
/// `PREFERRED` door OR the `FALLBACK` door (`oracle` + exact `tpl.threshold` distinct committee
/// keys). Rejects `RECOVERY`, extra items/annex, under/over threshold, and wrong keys.
///
/// Returns the verified [`Door`].
pub fn verify_insurer_child_before_parent_release(
    tpl: &InsurerProtectedTemplate,
    parent_txid: Txid,
    authorized_amount: u64,
    child: &Transaction,
    replicated: bool,
    expected_cold_delay: u32,
) -> Result<Door, String> {
    if !replicated {
        return Err("signed insurer child is not replicated".into());
    }
    if tpl.cold_delay != expected_cold_delay {
        return Err(format!(
            "unexpected cold recovery delay {}, expected {expected_cold_delay}",
            tpl.cold_delay
        ));
    }
    if child.version != txbuild::VERSION {
        return Err("insurer distribution child must be v3 TRUC".into());
    }
    if child.input.len() != 1 {
        return Err("insurer distribution child must spend exactly one input".into());
    }
    let expected_op = OutPoint {
        txid: parent_txid,
        vout: 0,
    };
    if child.input[0].previous_output != expected_op {
        return Err("insurer distribution child does not spend parent protected output vout 0".into());
    }
    let Some(last) = child.output.last() else {
        return Err("insurer distribution child has no outputs".into());
    };
    if last.value != Amount::ZERO || last.script_pubkey != p2a() {
        return Err("insurer distribution child must end with a zero-value P2A anchor".into());
    }
    let payouts = &child.output[..child.output.len() - 1];
    if payouts.is_empty() {
        return Err("insurer distribution child has no payout outputs".into());
    }
    let mut sum = 0u64;
    for o in payouts {
        let sat = o.value.to_sat();
        if sat < DUST {
            return Err(format!("insurer child output {sat} below dust ({DUST})"));
        }
        sum = sum
            .checked_add(sat)
            .ok_or_else(|| "insurer child sum overflow".to_string())?;
    }
    if sum != authorized_amount {
        return Err(format!(
            "insurer child pays {sum} sats, protected output holds {authorized_amount}"
        ));
    }

    let w = &child.input[0].witness;
    if w.len() < 3 {
        return Err("insurer child witness is too short".into());
    }
    let script_item = w.nth(w.len() - 2).ok_or("missing witness script")?;
    let ctrl_item = w.nth(w.len() - 1).ok_or("missing witness control block")?;

    if script_item == tpl.tree.scripts[insurer_protected_leaf::PREFERRED].as_bytes() {
        if w.len() != 3 {
            return Err(format!(
                "preferred door witness has {} items, expected 3",
                w.len()
            ));
        }
        if ctrl_item
            != tpl
                .tree
                .control(insurer_protected_leaf::PREFERRED)
                .serialize()
                .as_slice()
        {
            return Err("preferred door witness control block mismatch".into());
        }
        let digest = insurer_child_preferred_sighash(tpl, child, authorized_amount);
        let pref_sig: [u8; 64] = w
            .nth(0)
            .ok_or("missing preferred signature")?
            .try_into()
            .map_err(|_| "malformed preferred signature length".to_string())?;
        if !verify_bip340(&tpl.preferred.serialize(), &digest, &pref_sig) {
            return Err("invalid preferred pool BIP340 signature on insurer child".into());
        }
        return Ok(Door::Preferred);
    }

    if script_item == tpl.tree.scripts[insurer_protected_leaf::FALLBACK].as_bytes() {
        let m = tpl.committee.len();
        if w.len() != m + 3 {
            return Err(format!(
                "fallback door witness has {} items, expected {}",
                w.len(),
                m + 3
            ));
        }
        if ctrl_item
            != tpl
                .tree
                .control(insurer_protected_leaf::FALLBACK)
                .serialize()
                .as_slice()
        {
            return Err("fallback door witness control block mismatch".into());
        }
        let digest = insurer_child_fallback_sighash(tpl, child, authorized_amount);
        let oracle_sig: [u8; 64] = w
            .nth(0)
            .ok_or("missing oracle signature")?
            .try_into()
            .map_err(|_| "malformed oracle signature length".to_string())?;
        if !verify_bip340(&tpl.oracle.serialize(), &digest, &oracle_sig) {
            return Err("invalid ordinary oracle BIP340 signature on insurer child".into());
        }
        let mut valid_committee = 0usize;
        if m == 1 {
            let sig: [u8; 64] = w
                .nth(1)
                .ok_or("missing committee signature")?
                .try_into()
                .map_err(|_| "malformed committee signature length".to_string())?;
            if !verify_bip340(&tpl.committee[0].serialize(), &digest, &sig) {
                return Err("invalid single committee BIP340 signature".into());
            }
            valid_committee = 1;
        } else {
            for (idx, pk) in tpl.committee.iter().enumerate() {
                let wit_idx = m - idx;
                let raw = w.nth(wit_idx).ok_or("missing committee witness slot")?;
                if raw.is_empty() {
                    continue;
                }
                let sig: [u8; 64] = raw
                    .try_into()
                    .map_err(|_| "malformed committee signature length".to_string())?;
                if !verify_bip340(&pk.serialize(), &digest, &sig) {
                    return Err(format!("invalid committee signature for member {idx}"));
                }
                valid_committee += 1;
            }
        }
        if valid_committee != tpl.threshold {
            return Err(format!(
                "committee signature count must equal threshold {} (OP_NUMEQUALVERIFY), got {valid_committee}",
                tpl.threshold
            ));
        }
        return Ok(Door::Fallback);
    }

    Err("insurer child witness does not spend the preferred or fallback door".into())
}

/// Builds the zero-fee v3 TRUC cold recovery transaction spending `parent_txid:0` after
/// `tpl.cold_delay` blocks (BIP68) to `insurer_recovery_spk`. Returns `(tx, sighash)`.
pub fn build_insurer_cold_recovery_tx(
    tpl: &InsurerProtectedTemplate,
    parent_txid: Txid,
    authorized_amount: u64,
    insurer_recovery_spk: &ScriptBuf,
) -> (Transaction, [u8; 32]) {
    let tx = Transaction {
        version: txbuild::VERSION,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: parent_txid,
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::from_height(tpl.cold_delay as u16),
            witness: Witness::new(),
        }],
        output: vec![
            txbuild::txout(authorized_amount, insurer_recovery_spk.clone()),
            txbuild::txout(0, p2a()),
        ],
    };
    let prev = [txbuild::txout(authorized_amount, tpl.script_pubkey())];
    let digest = txbuild::scriptspend_digest(
        &tx,
        0,
        &prev,
        &tpl.tree.scripts[insurer_protected_leaf::RECOVERY],
    );
    (tx, digest)
}

/// Attaches the cold recovery witness `[cold_sig, script, control]` on `tx.input[0]`.
pub fn attach_insurer_cold_recovery_witness(
    tpl: &InsurerProtectedTemplate,
    tx: &mut Transaction,
    cold_sig: [u8; 64],
) {
    tx.input[0].witness = Witness::from_slice(&[
        cold_sig.to_vec(),
        tpl.tree.scripts[insurer_protected_leaf::RECOVERY]
            .as_bytes()
            .to_vec(),
        tpl.tree
            .control(insurer_protected_leaf::RECOVERY)
            .serialize(),
    ]);
}

// ------------------------------------------------------------------ auth digests

/// Canonical pre-incident authorization payload signed by the insurer key.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct InsurerStallAuthData {
    pub chain: String,
    pub caller: String,
    pub funding_a: String,
    pub a_version: u32,
    pub committee: Vec<String>,
    pub oracle_key: String,
    pub preferred_key: String,
    pub insurer_key: String,
    pub insurer_cold_key: String,
    pub cold_delay: u32,
    pub source_op: String,
    pub source_value: u64,
    pub authorized_amount: u64,
    pub insurer_return_spk: String,
    pub parent_txid: String,
    pub insurer_parent_sig: String,
}

impl InsurerStallAuthData {
    pub fn digest(&self) -> [u8; 32] {
        let mut b = Vec::new();
        for part in [
            self.chain.as_bytes(),
            self.caller.as_bytes(),
            self.funding_a.as_bytes(),
            self.oracle_key.as_bytes(),
            self.preferred_key.as_bytes(),
            self.insurer_key.as_bytes(),
            self.insurer_cold_key.as_bytes(),
            self.source_op.as_bytes(),
            self.insurer_return_spk.as_bytes(),
            self.parent_txid.as_bytes(),
            self.insurer_parent_sig.as_bytes(),
        ] {
            b.extend_from_slice(&(part.len() as u32).to_le_bytes());
            b.extend_from_slice(part);
        }
        b.extend_from_slice(&self.a_version.to_le_bytes());
        b.extend_from_slice(&self.cold_delay.to_le_bytes());
        b.extend_from_slice(&self.source_value.to_le_bytes());
        b.extend_from_slice(&self.authorized_amount.to_le_bytes());
        b.extend_from_slice(&(self.committee.len() as u32).to_le_bytes());
        for k in &self.committee {
            b.extend_from_slice(&(k.len() as u32).to_le_bytes());
            b.extend_from_slice(k.as_bytes());
        }
        tagged("Bitaid/insurer-stall-auth/v1", &b)
    }
}

/// Canonical digest signed by `insurer_key` to retire a pre-incident stall authorization.
pub fn insurer_stall_retire_digest(
    chain: &str,
    caller: &str,
    funding_a: &str,
    a_version: u32,
    source_op: &str,
    parent_txid: &str,
) -> [u8; 32] {
    let mut b = Vec::new();
    for part in [
        chain.as_bytes(),
        caller.as_bytes(),
        funding_a.as_bytes(),
        source_op.as_bytes(),
        parent_txid.as_bytes(),
    ] {
        b.extend_from_slice(&(part.len() as u32).to_le_bytes());
        b.extend_from_slice(part);
    }
    b.extend_from_slice(&a_version.to_le_bytes());
    tagged("Bitaid/insurer-stall-retire/v1", &b)
}

// ------------------------------------------------------------------ durable per-source_op lock

/// The one terminal authorization bound to a single insurer backing `source_op`.
#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct SourceAuthorization {
    pub funding_a: String,
    pub version: u32,
    pub plan: String,
    pub parent_txid: String,
    pub child_unsigned_txid: String,
}

/// Durable per-`source_op` lock, using the exact same OS-held exclusive lock sidecar
/// (`<log>.lock`, never deleted, never broken on timeout) and atomic write pattern
/// (temp file, fsync, rename, fsync of directory) as [`TerminalLog`].
#[derive(Debug)]
pub struct InsurerSourceLog {
    path: PathBuf,
}

struct LockGuard(#[allow(dead_code)] std::fs::File);

impl InsurerSourceLog {
    pub fn open(path: impl Into<PathBuf>) -> Result<Self, String> {
        let log = Self { path: path.into() };
        log.read()?;
        Ok(log)
    }

    fn read(&self) -> Result<BTreeMap<String, SourceAuthorization>, String> {
        match std::fs::read(&self.path) {
            Ok(b) => serde_json::from_slice(&b).map_err(|e| format!("insurer source log: {e}")),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => Ok(BTreeMap::new()),
            Err(e) => Err(format!("insurer source log: {e}")),
        }
    }

    pub fn lock_path(&self) -> PathBuf {
        self.path.with_extension("lock")
    }

    fn lock(&self) -> Result<LockGuard, String> {
        let f = std::fs::OpenOptions::new()
            .read(true)
            .write(true)
            .create(true)
            .truncate(false)
            .open(self.lock_path())
            .map_err(|e| format!("insurer source log lock: {e}"))?;
        for _ in 0..500 {
            match f.try_lock() {
                Ok(()) => return Ok(LockGuard(f)),
                Err(std::fs::TryLockError::WouldBlock) => {
                    std::thread::sleep(std::time::Duration::from_millis(10))
                }
                Err(std::fs::TryLockError::Error(e)) => {
                    return Err(format!("insurer source log lock: {e}"))
                }
            }
        }
        Err("insurer source log is locked by another writer".into())
    }

    fn write_atomic(&self, map: &BTreeMap<String, SourceAuthorization>) -> Result<(), String> {
        let bytes = serde_json::to_vec_pretty(map).expect("source log serializes");
        let tmp = self.path.with_extension("tmp");
        let dir = match self.path.parent() {
            Some(d) if !d.as_os_str().is_empty() => d.to_path_buf(),
            _ => PathBuf::from("."),
        };
        std::fs::write(&tmp, &bytes)
            .and_then(|_| std::fs::File::open(&tmp).and_then(|f| f.sync_all()))
            .and_then(|_| std::fs::rename(&tmp, &self.path))
            .and_then(|_| std::fs::File::open(&dir).and_then(|d| d.sync_all()))
            .map_err(|e| format!("insurer source log not written: {e}"))
    }

    /// Reads the recorded authorization for `source_op` fresh from disk.
    pub fn get(&self, source_op: &OutPoint) -> Result<Option<SourceAuthorization>, String> {
        Ok(self.read()?.remove(&source_op.to_string()))
    }

    /// Records `auth` for `source_op`. Idempotent on identical repeat; refuses any conflict.
    pub fn authorize(&self, source_op: &OutPoint, auth: SourceAuthorization) -> Result<(), String> {
        self.authorize_batch(&[(*source_op, auth)])
    }

    /// Atomically locks all `entries` under one OS lock. All-or-nothing: if any `source_op`
    /// conflicts with an existing record or with another entry in the batch, nothing is written.
    /// Re-recording identical entries is idempotent.
    pub fn authorize_batch(&self, entries: &[(OutPoint, SourceAuthorization)]) -> Result<(), String> {
        if entries.is_empty() {
            return Ok(());
        }
        let _guard = self.lock()?;
        let mut map = self.read()?;
        let mut changed = false;
        let mut seen_batch: BTreeMap<String, &SourceAuthorization> = BTreeMap::new();
        for (op, auth) in entries {
            let k = op.to_string();
            if let Some(prev_in_batch) = seen_batch.get(&k) {
                if *prev_in_batch != auth {
                    return Err(format!(
                        "conflicting insurer source authorizations for {k} in the same batch"
                    ));
                }
                continue;
            }
            seen_batch.insert(k.clone(), auth);
            match map.get(&k) {
                Some(prev) if prev == auth => {}
                Some(prev) => {
                    return Err(format!(
                        "insurer source {k} already locked to a different authorization: {prev:?}"
                    ));
                }
                None => {
                    map.insert(k, auth.clone());
                    changed = true;
                }
            }
        }
        if changed {
            self.write_atomic(&map)?;
        }
        Ok(())
    }
}

/// Fixes the full `insurer_children` map (`source_op -> child_unsigned_txid`), locks every
/// `source_op` in `source_log` first, and only then records `Terminal::Stall` in `terminal_log`.
///
/// Both writes are idempotent on repeat of the identical decision, so a crash between locking the
/// sources and recording the terminal can simply be retried. Any conflict in either log fails
/// closed.
pub fn authorize_stall_with_insurers(
    terminal_log: &TerminalLog,
    source_log: &InsurerSourceLog,
    funding_a: &OutPoint,
    version: u32,
    plan_hex: &str,
    a_unsigned_txid: &str,
    sources: &[(OutPoint, String, String)],
) -> Result<Terminal, String> {
    let mut insurer_children = BTreeMap::new();
    let mut entries = Vec::with_capacity(sources.len());
    let fa = funding_a.to_string();
    for (op, parent_txid, child_unsigned_txid) in sources {
        let k = op.to_string();
        if let Some(prev) = insurer_children.insert(k.clone(), child_unsigned_txid.clone()) {
            if prev != *child_unsigned_txid {
                return Err(format!(
                    "conflicting child transactions for insurer source {k}"
                ));
            }
        }
        entries.push((
            *op,
            SourceAuthorization {
                funding_a: fa.clone(),
                version,
                plan: plan_hex.to_string(),
                parent_txid: parent_txid.clone(),
                child_unsigned_txid: child_unsigned_txid.clone(),
            },
        ));
    }
    // Lock every insurer source first.
    source_log.authorize_batch(&entries)?;
    // Then record the terminal decision with the complete fixed map of children.
    let term = Terminal::Stall {
        plan: plan_hex.to_string(),
        unsigned_txid: a_unsigned_txid.to_string(),
        insurer_children,
    };
    terminal_log.authorize(funding_a, version, term.clone())?;
    Ok(term)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{random_scalar, sign_bip340};
    use crate::outputs;
    use bitcoin::hashes::Hash;
    use musig2::secp::{Scalar, G};

    fn xpk(s: &Scalar) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&(*s * G).serialize_xonly()).unwrap()
    }

    fn spk(b: u8) -> ScriptBuf {
        ScriptBuf::from_bytes([0x51, 0x20].into_iter().chain([b; 32]).collect())
    }

    fn op(b: u8) -> OutPoint {
        OutPoint {
            txid: Txid::from_slice(&[b; 32]).unwrap(),
            vout: 0,
        }
    }

    #[test]
    fn committee_threshold_is_always_ratio_half_rounded_up() {
        for (m, want) in [(1usize, 1usize), (2, 1), (3, 2), (4, 2), (5, 3), (6, 3), (7, 4), (9, 5)] {
            assert_eq!(committee_threshold(m), want, "m = {m}");
        }
        // Build a 7-member committee template: threshold must be 4, not literal 3.
        let secs: Vec<Scalar> = (0..7).map(|_| random_scalar()).collect();
        let comm: Vec<XOnlyPublicKey> = secs.iter().map(xpk).collect();
        let oracle_s = random_scalar();
        let pref_s = random_scalar();
        let cold_s = random_scalar();
        let tpl = InsurerProtectedTemplate::new_with_delay(
            comm,
            xpk(&oracle_s),
            xpk(&pref_s),
            xpk(&cold_s),
            12,
        )
        .unwrap();
        assert_eq!(tpl.threshold, 4);

        let parent_txid = Txid::from_slice(&[9u8; 32]).unwrap();
        let mut child =
            build_insurer_child_tx(parent_txid, 100_000, &[(50_000, spk(1)), (50_000, spk(2))], None)
                .unwrap();
        let dig = insurer_child_fallback_sighash(&tpl, &child, 100_000);
        let osig = sign_bip340(&oracle_s, &dig);
        let sigs: Vec<_> = secs.iter().map(|s| sign_bip340(s, &dig)).collect();
        // 3 of 7 must be refused!
        assert!(attach_insurer_child_fallback_witness(
            &tpl,
            &mut child,
            osig,
            &[Some(sigs[0]), Some(sigs[1]), Some(sigs[2]), None, None, None, None],
        )
        .is_err());
        // 4 of 7 passes!
        attach_insurer_child_fallback_witness(
            &tpl,
            &mut child,
            osig,
            &[Some(sigs[0]), Some(sigs[1]), Some(sigs[2]), Some(sigs[3]), None, None, None],
        )
        .unwrap();
        assert_eq!(
            verify_insurer_child_before_parent_release(&tpl, parent_txid, 100_000, &child, true, 12)
                .unwrap(),
            Door::Fallback
        );
    }

    #[test]
    fn compute_source_draw_handles_tiny_draws_and_unused_dust_clamping() {
        // Normal full draw.
        assert_eq!(compute_source_draw(100_000, 100_000, 3).unwrap(), Some((100_000, 0)));
        // Partial draw with dust-safe remainder.
        assert_eq!(compute_source_draw(100_000, 40_000, 2).unwrap(), Some((40_000, 60_000)));
        // Sub-dust unused (200 < 330): clamp draw down by 130 so unused == 330.
        assert_eq!(compute_source_draw(100_000, 99_800, 2).unwrap(), Some((99_670, DUST)));
        // Tiny draw (900 across 3 winners -> 300 < 330): skip source.
        assert_eq!(compute_source_draw(100_000, 900, 3).unwrap(), None);
        // Draw passes initially (700/2 = 350 >= 330), fails after clamping unused (200 -> 330, draw 570/2 = 285 < 330): skip!
        assert_eq!(compute_source_draw(900, 700, 2).unwrap(), None);
        // Zero winners or zero desired draw: skip!
        assert_eq!(compute_source_draw(100_000, 100_000, 0).unwrap(), None);
        assert_eq!(compute_source_draw(100_000, 0, 2).unwrap(), None);
    }

    #[test]
    fn protected_door_of_excludes_legacy_two_leaf_and_recovery_and_handles_annex() {
        let secs: Vec<Scalar> = (0..5).map(|_| random_scalar()).collect();
        let comm: Vec<XOnlyPublicKey> = secs.iter().map(xpk).collect();
        let oracle_s = random_scalar();
        let pref_s = random_scalar();
        let cold_s = random_scalar();
        let tpl = InsurerProtectedTemplate::new_with_delay(
            comm.clone(),
            xpk(&oracle_s),
            xpk(&pref_s),
            xpk(&cold_s),
            10,
        )
        .unwrap();
        let ptx = Txid::from_slice(&[7u8; 32]).unwrap();

        // Preferred door (with and without annex).
        let mut child_p =
            build_insurer_child_tx(ptx, 50_000, &[(50_000, spk(1))], None).unwrap();
        let pdig = insurer_child_preferred_sighash(&tpl, &child_p, 50_000);
        attach_insurer_child_preferred_witness(&tpl, &mut child_p, sign_bip340(&pref_s, &pdig))
            .unwrap();
        assert_eq!(protected_door_of(&tpl.tree, &child_p.input[0].witness), Some(Door::Preferred));

        let mut items: Vec<Vec<u8>> = child_p.input[0].witness.iter().map(|x| x.to_vec()).collect();
        items.push(vec![0x50, 0x01]);
        assert_eq!(
            protected_door_of(&tpl.tree, &Witness::from_slice(&items)),
            Some(Door::Preferred)
        );

        // Cold recovery leaf must be excluded.
        let (mut rtx, rdig) = build_insurer_cold_recovery_tx(&tpl, ptx, 50_000, &spk(9));
        attach_insurer_cold_recovery_witness(&tpl, &mut rtx, sign_bip340(&cold_s, &rdig));
        assert_eq!(protected_door_of(&tpl.tree, &rtx.input[0].witness), None);

        // Legacy 2-leaf protected output must be excluded.
        let legacy_tree = outputs::protected_with_delay(
            &Secp256k1::verification_only(),
            &KeyPolicy::of(3, comm),
            &xpk(&oracle_s),
            &xpk(&cold_s),
            10,
        );
        let dummy_wit = Witness::from_slice(&[
            vec![1u8; 64],
            legacy_tree.scripts[0].as_bytes().to_vec(),
            legacy_tree.control(0).serialize(),
        ]);
        assert_eq!(protected_door_of(&legacy_tree, &dummy_wit), None);
    }

    #[test]
    fn parent_witness_and_crash_retry_locking_work() {
        let secp = Secp256k1::new();
        let ins_s = random_scalar();
        let client_s = random_scalar();
        let oracle_s = random_scalar();
        let buf = outputs::buffer(&secp, &xpk(&client_s), &xpk(&ins_s), &xpk(&oracle_s), 500);
        let parent = build_insurer_parent_tx(op(1), 200_000, &spk(5), 100_000, &spk(6)).unwrap();
        let pdig = insurer_parent_sighash(&buf, &parent, 200_000);
        let isig = sign_bip340(&ins_s, &pdig);
        assert!(verify_insurer_parent_sig(&xpk(&ins_s), &buf, &parent, 200_000, &isig));
        assert!(!verify_insurer_parent_sig(&xpk(&oracle_s), &buf, &parent, 200_000, &isig));

        let dir = std::env::temp_dir().join(format!("bitaid-l0-lock-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        std::fs::create_dir_all(&dir).unwrap();
        let tlog = TerminalLog::open(dir.join("terminal.json")).unwrap();
        let slog = InsurerSourceLog::open(dir.join("sources.json")).unwrap();
        let fa = op(10);
        let s1 = op(20);
        let s2 = op(21);

        // Simulate crash after locking sources before recording terminal.
        slog.authorize_batch(&[
            (
                s1,
                SourceAuthorization {
                    funding_a: fa.to_string(),
                    version: 0,
                    plan: "aa".repeat(32),
                    parent_txid: "11".repeat(32),
                    child_unsigned_txid: "c1".repeat(32),
                },
            ),
            (
                s2,
                SourceAuthorization {
                    funding_a: fa.to_string(),
                    version: 0,
                    plan: "aa".repeat(32),
                    parent_txid: "22".repeat(32),
                    child_unsigned_txid: "c2".repeat(32),
                },
            ),
        ])
        .unwrap();
        assert_eq!(tlog.get(&fa, 0).unwrap(), None);

        // Retry completes cleanly and idempotently.
        let sources = vec![
            (s1, "11".repeat(32), "c1".repeat(32)),
            (s2, "22".repeat(32), "c2".repeat(32)),
        ];
        authorize_stall_with_insurers(
            &tlog,
            &slog,
            &fa,
            0,
            &"aa".repeat(32),
            &"ff".repeat(32),
            &sources,
        )
        .unwrap();
        // Repeat again: idempotent.
        authorize_stall_with_insurers(
            &tlog,
            &slog,
            &fa,
            0,
            &"aa".repeat(32),
            &"ff".repeat(32),
            &sources,
        )
        .unwrap();
        // Alternate child txid: refused!
        assert!(authorize_stall_with_insurers(
            &tlog,
            &slog,
            &fa,
            0,
            &"aa".repeat(32),
            &"ff".repeat(32),
            &[(s1, "11".repeat(32), "dd".repeat(32)), (s2, "22".repeat(32), "c2".repeat(32))],
        )
        .is_err());
        // Reusing s1 for a different funding_a: refused!
        assert!(authorize_stall_with_insurers(
            &tlog,
            &slog,
            &op(99),
            0,
            &"bb".repeat(32),
            &"ee".repeat(32),
            &[(s1, "11".repeat(32), "c1".repeat(32))],
        )
        .is_err());
        let _ = std::fs::remove_dir_all(&dir);
    }
}
