//! Cold-wallet + oracle PSBT withdrawal flow for Taproot bonds & funding outputs (§2.1, §3.1, §10.8, B.1, B.4).
//!
//! Neither device hot keys nor the oracle alone can withdraw a bond or funding output prior to the
//! 365-day fallback height. Every withdrawal uses the `WITHDRAW` Tapscript leaf
//! (`<cold> OP_CHECKSIGVERIFY <oracle> OP_CHECKSIG`) via BIP-174 / BIP-371 PSBT:
//! - Order A (normal): Home Node builds PSBT -> anchors `Msg::WithdrawalRequest` (freezing `op`) ->
//!   oracle pool writes `Msg::WithdrawalAuth` and FROST co-signs -> cold wallet signs PSBT -> broadcast.
//! - Order B (lost devices): Cold wallet signs PSBT first -> owner submits `WithdrawalRequest` with
//!   `cold_tx_hex` + `auth_sig` from any identity -> oracle verifies cold signature & eligibility,
//!   writes `WithdrawalAuth`, FROST co-signs -> broadcast.

use crate::arb::{self, Replay};
use crate::chain::Rpc;
use crate::external_bond::ExternalBondDescriptor;
use crate::relock::{
    self, alert_oracle_pair, decode_alert, find_seed_bond_info, has_open_exposure_at, parse_op,
    RelockChain, SeedBondInfo,
};
use crate::wire::{self, Envelope, Msg, RelockBondDesc, WithdrawKind};
use bitaid_core::hashes::tagged;
use bitaid_core::outputs::{bond_leaf, funding_leaf, funding_with};
use bitaid_core::scripts::{nums, KeyPolicy};
use bitaid_core::tree::ScriptTree;
use bitcoin::absolute::LockTime;
use bitcoin::bip32::{DerivationPath, Fingerprint};
use bitcoin::hashes::Hash;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

const ALERT_EXPIRY_BLOCKS: u32 = 144;

/// Tagged digest used when authenticating a `WithdrawalRequest` via `auth_sig`.
pub fn withdraw_auth_digest(op: &OutPoint, txid: &Txid) -> [u8; 32] {
    let mut buf = Vec::with_capacity(68);
    buf.extend_from_slice(op.txid.as_byte_array());
    buf.extend_from_slice(&op.vout.to_le_bytes());
    buf.extend_from_slice(txid.as_byte_array());
    tagged("Bitaid/withdraw-req", &buf)
}

/// Rebuilds the Taproot `ScriptTree` and returns `(tree, withdraw_leaf_index)`.
pub fn build_tree_for(
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
) -> Result<(ScriptTree, usize), String> {
    match kind {
        WithdrawKind::Bond => Ok((desc.build_tree()?, bond_leaf::WITHDRAW)),
        WithdrawKind::Funding => {
            if desc.scoped_keys.is_empty() {
                return Err("scoped_keys must not be empty".into());
            }
            if desc.scoped_threshold == 0 || desc.scoped_threshold > desc.scoped_keys.len() {
                return Err(format!(
                    "invalid scoped_threshold {} for {} key(s)",
                    desc.scoped_threshold,
                    desc.scoped_keys.len()
                ));
            }
            let mut devices = Vec::with_capacity(desc.scoped_keys.len());
            for (i, k) in desc.scoped_keys.iter().enumerate() {
                let x = wire::xonly(k)
                    .ok_or_else(|| format!("invalid scoped_key[{i}] x-only pubkey"))?;
                devices.push(x);
            }
            let scoped = KeyPolicy::of(desc.scoped_threshold, devices);
            let wallet =
                wire::xonly(&desc.cold_key).ok_or_else(|| "invalid wallet/cold key".to_string())?;
            let oracle =
                wire::xonly(&desc.oracle_key).ok_or_else(|| "invalid oracle_key".to_string())?;
            let secp = Secp256k1::verification_only();
            Ok((
                funding_with(&secp, &wallet, &scoped, &oracle, desc.fallback_height),
                funding_leaf::WITHDRAW,
            ))
        }
    }
}

/// Parses a BIP-32 key origin string such as `"[deadbeef/86'/1'/0'/2/0]"` or `"deadbeef/86h/1h/0h/2/0"`.
pub fn parse_key_origin(s: &str) -> Result<(Fingerprint, DerivationPath), String> {
    let trimmed = s.trim();
    let inner = trimmed
        .strip_prefix('[')
        .and_then(|x| x.strip_suffix(']'))
        .unwrap_or(trimmed)
        .trim();
    if inner.is_empty() {
        return Err("empty key origin".into());
    }
    let (fp_s, path_s) = match inner.split_once('/') {
        Some((fp, rest)) => (fp.trim(), rest.trim()),
        None => (inner, ""),
    };
    let fp = Fingerprint::from_str(fp_s)
        .map_err(|e| format!("invalid BIP-32 fingerprint '{fp_s}': {e}"))?;
    let path = if path_s.is_empty() {
        DerivationPath::master()
    } else {
        let stripped = path_s
            .strip_prefix("m/")
            .or_else(|| path_s.strip_prefix("M/"))
            .unwrap_or(path_s);
        let norm = stripped.replace('H', "'");
        DerivationPath::from_str(&format!("m/{norm}"))
            .map_err(|e| format!("invalid BIP-32 derivation path '{path_s}': {e}"))?
    };
    Ok((fp, path))
}

/// Builds a standard v2 RBF withdrawal transaction spending `op` (`op_value_sats`) to `dest_spk` minus `fee_sats`.
pub fn build_withdrawal_tx(
    op: OutPoint,
    op_value_sats: u64,
    dest_spk: ScriptBuf,
    fee_sats: u64,
) -> Result<Transaction, String> {
    if dest_spk.is_op_return() {
        return Err("withdrawal destination must not be OP_RETURN".into());
    }
    if fee_sats >= op_value_sats {
        return Err(format!(
            "fee {fee_sats} sats meets or exceeds output value {op_value_sats} sats"
        ));
    }
    let out_sats = op_value_sats - fee_sats;
    let dust = dest_spk.minimal_non_dust().to_sat();
    if out_sats < dust {
        return Err(format!(
            "withdrawal output {out_sats} sats below dust threshold {dust} sats"
        ));
    }
    Ok(Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence::ENABLE_RBF_NO_LOCKTIME,
            witness: Witness::new(),
        }],
        output: vec![TxOut {
            value: Amount::from_sat(out_sats),
            script_pubkey: dest_spk,
        }],
    })
}

/// Validates structural invariants of a withdrawal transaction spending `op` (`op_value_sats`).
pub fn verify_withdrawal_tx(
    tx: &Transaction,
    op: &OutPoint,
    op_value_sats: u64,
) -> Result<(), String> {
    if tx.input.len() != 1 || tx.input[0].previous_output != *op {
        return Err("withdrawal tx must spend exactly one input matching op".into());
    }
    if tx.lock_time != LockTime::ZERO {
        return Err("withdrawal tx must have lock_time == 0".into());
    }
    if tx.input[0].sequence.is_relative_lock_time() {
        return Err("withdrawal tx input sequence must not set a relative timelock".into());
    }
    if crate::ledger::record_of(tx).is_some() {
        return Err("withdrawal tx must not carry a Bitaid OP_RETURN record".into());
    }
    if tx.output.is_empty() {
        return Err("withdrawal tx must have at least one output".into());
    }
    let mut sum: u64 = 0;
    for (idx, out) in tx.output.iter().enumerate() {
        if out.script_pubkey.is_op_return() {
            return Err(format!("withdrawal output {idx} must not be OP_RETURN"));
        }
        let val = out.value.to_sat();
        let dust = out.script_pubkey.minimal_non_dust().to_sat();
        if val < dust {
            return Err(format!(
                "withdrawal output {idx} value {val} sats is below dust {dust} sats"
            ));
        }
        sum = sum
            .checked_add(val)
            .ok_or_else(|| "withdrawal output sum overflow".to_string())?;
    }
    if sum == 0 || sum > op_value_sats {
        return Err(format!(
            "withdrawal output sum {sum} sats exceeds input value {op_value_sats} sats"
        ));
    }
    Ok(())
}

/// Computes the BIP-342 script-path digest on the `WITHDRAW` leaf of `desc` for `sighash_type`
/// (`TapSighashType::Default` or `TapSighashType::All`).
pub fn withdraw_tx_digest(
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
    op_value_sats: u64,
    tx: &Transaction,
    sighash_type: TapSighashType,
) -> Result<[u8; 32], String> {
    if !matches!(sighash_type, TapSighashType::Default | TapSighashType::All) {
        return Err(format!(
            "unsupported withdrawal sighash type {sighash_type:?}; only Default or All allowed"
        ));
    }
    if tx.input.is_empty() {
        return Err("withdrawal tx has no inputs".into());
    }
    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    let prevout = TxOut {
        value: Amount::from_sat(op_value_sats),
        script_pubkey: tree.script_pubkey(),
    };
    let lh = TapLeafHash::from_script(&tree.scripts[leaf_idx], LeafVersion::TapScript);
    let mut cache = SighashCache::new(tx);
    let h = cache
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&[prevout]), lh, sighash_type)
        .map_err(|e| format!("taproot script sighash failed: {e}"))?;
    Ok(*h.as_ref())
}

/// Builds a BIP-174 / BIP-371 PSBT for withdrawing `op` via the `WITHDRAW` Tapscript leaf.
pub fn build_withdrawal_psbt(
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
    op: OutPoint,
    op_value_sats: u64,
    tx: Transaction,
    oracle_sig: Option<[u8; 64]>,
) -> Result<Psbt, String> {
    verify_withdrawal_tx(&tx, &op, op_value_sats)?;
    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    let spk = tree.script_pubkey();
    let leaf_script = tree.scripts[leaf_idx].clone();
    let leaf_hash = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);

    let mut psbt =
        Psbt::from_unsigned_tx(tx).map_err(|e| format!("cannot create PSBT from tx: {e}"))?;
    {
        let inp = &mut psbt.inputs[0];
        inp.witness_utxo = Some(TxOut {
            value: Amount::from_sat(op_value_sats),
            script_pubkey: spk,
        });
        inp.tap_internal_key = Some(nums());
        inp.tap_merkle_root = tree.info.merkle_root();
        inp.tap_scripts.insert(
            tree.control(leaf_idx),
            (leaf_script, LeafVersion::TapScript),
        );
        if let Some(orig) = desc.cold_origin.as_deref().filter(|s| !s.trim().is_empty()) {
            let (fp, path) = parse_key_origin(orig)?;
            let cold =
                wire::xonly(&desc.cold_key).ok_or_else(|| "invalid cold_key hex".to_string())?;
            inp.tap_key_origins
                .insert(cold, (vec![leaf_hash], (fp, path)));
        }
    }
    if let Some(osig) = oracle_sig {
        attach_oracle_sig_to_psbt(&mut psbt, kind, desc, &osig)?;
    }
    Ok(psbt)
}

/// Verifies `oracle_sig` against `desc.oracle_key` (over `TapSighashType::Default`) and inserts
/// it into `psbt.inputs[0].tap_script_sigs`.
pub fn attach_oracle_sig_to_psbt(
    psbt: &mut Psbt,
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
    oracle_sig: &[u8; 64],
) -> Result<(), String> {
    let inp = psbt
        .inputs
        .first()
        .ok_or_else(|| "PSBT has no inputs".to_string())?;
    let wutxo = inp
        .witness_utxo
        .as_ref()
        .ok_or_else(|| "PSBT input 0 missing witness_utxo".to_string())?;
    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    if wutxo.script_pubkey != tree.script_pubkey() {
        return Err("PSBT witness_utxo script_pubkey mismatches descriptor".into());
    }
    let val = wutxo.value.to_sat();
    let digest = withdraw_tx_digest(kind, desc, val, &psbt.unsigned_tx, TapSighashType::Default)?;
    let oracle_x = wire::xonly(&desc.oracle_key).ok_or("invalid oracle_key hex")?;
    let sig = schnorr::Signature::from_slice(oracle_sig)
        .map_err(|e| format!("invalid oracle schnorr signature: {e}"))?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(digest), &oracle_x)
        .map_err(|e| format!("oracle signature failed verification: {e}"))?;
    let lh = TapLeafHash::from_script(&tree.scripts[leaf_idx], LeafVersion::TapScript);
    psbt.inputs[0].tap_script_sigs.insert(
        (oracle_x, lh),
        bitcoin::taproot::Signature {
            signature: sig,
            sighash_type: TapSighashType::Default,
        },
    );
    Ok(())
}

/// Extracts and cryptographically verifies the cold key's Taproot signature from `psbt`
/// (either from `tap_script_sigs` or from an already-finalized `final_script_witness`).
pub fn extract_cold_sig_from_psbt(
    psbt: &Psbt,
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
) -> Result<Option<bitcoin::taproot::Signature>, String> {
    let inp = psbt
        .inputs
        .first()
        .ok_or_else(|| "PSBT has no inputs".to_string())?;
    let wutxo = inp
        .witness_utxo
        .as_ref()
        .ok_or_else(|| "PSBT input 0 missing witness_utxo".to_string())?;
    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    if wutxo.script_pubkey != tree.script_pubkey() {
        return Err("PSBT witness_utxo script_pubkey mismatches descriptor".into());
    }
    let val = wutxo.value.to_sat();
    let cold_x = wire::xonly(&desc.cold_key).ok_or("invalid cold_key hex")?;
    let lh = TapLeafHash::from_script(&tree.scripts[leaf_idx], LeafVersion::TapScript);

    let sig = if let Some(s) = inp.tap_script_sigs.get(&(cold_x, lh)) {
        *s
    } else if let Some(w) = inp.final_script_witness.as_ref() {
        if w.len() != 4 {
            return Err(format!(
                "final_script_witness has {} items (expected 4)",
                w.len()
            ));
        }
        bitcoin::taproot::Signature::from_slice(&w[1])
            .map_err(|e| format!("bad cold signature in final witness: {e}"))?
    } else {
        return Ok(None);
    };

    let digest = withdraw_tx_digest(kind, desc, val, &psbt.unsigned_tx, sig.sighash_type)?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig.signature, &Message::from_digest(digest), &cold_x)
        .map_err(|e| format!("cold signature failed verification: {e}"))?;
    Ok(Some(sig))
}

/// Finalizes a signed withdrawal PSBT (supporting both unfinalized `tap_script_sigs` and already-finalized
/// `final_script_witness` from Bitcoin Core `finalizepsbt`/Sparrow), verifying both oracle and cold signatures.
pub fn finalize_withdrawal_psbt(
    psbt: &Psbt,
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
) -> Result<Transaction, String> {
    if psbt.inputs.len() != 1 {
        return Err(format!("expected 1 PSBT input, got {}", psbt.inputs.len()));
    }
    let inp = &psbt.inputs[0];
    let wutxo = inp
        .witness_utxo
        .as_ref()
        .ok_or_else(|| "PSBT input 0 missing witness_utxo".to_string())?;
    let op = psbt.unsigned_tx.input[0].previous_output;
    verify_withdrawal_tx(&psbt.unsigned_tx, &op, wutxo.value.to_sat())?;

    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    if wutxo.script_pubkey != tree.script_pubkey() {
        return Err("PSBT witness_utxo script_pubkey mismatches descriptor".into());
    }
    let val = wutxo.value.to_sat();
    let oracle_x = wire::xonly(&desc.oracle_key).ok_or("invalid oracle_key hex")?;
    let cold_x = wire::xonly(&desc.cold_key).ok_or("invalid cold_key hex")?;
    let leaf_script = tree.scripts[leaf_idx].clone();
    let lh = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);
    let ctrl = tree.control(leaf_idx).serialize();

    let secp = Secp256k1::verification_only();

    let (osig, csig) = if let Some(w) = inp.final_script_witness.as_ref() {
        if w.len() != 4 {
            return Err(format!("final witness must have 4 items, got {}", w.len()));
        }
        if &w[2] != leaf_script.as_bytes() || &w[3] != ctrl.as_slice() {
            return Err("final witness script/control block mismatch".into());
        }
        let os = bitcoin::taproot::Signature::from_slice(&w[0])
            .map_err(|e| format!("bad oracle sig in final witness: {e}"))?;
        let cs = bitcoin::taproot::Signature::from_slice(&w[1])
            .map_err(|e| format!("bad cold sig in final witness: {e}"))?;
        (os, cs)
    } else {
        let os = inp
            .tap_script_sigs
            .get(&(oracle_x, lh))
            .copied()
            .ok_or_else(|| "PSBT missing oracle signature".to_string())?;
        let cs = inp
            .tap_script_sigs
            .get(&(cold_x, lh))
            .copied()
            .ok_or_else(|| "PSBT missing cold signature".to_string())?;
        (os, cs)
    };

    let odigest = withdraw_tx_digest(kind, desc, val, &psbt.unsigned_tx, osig.sighash_type)?;
    secp.verify_schnorr(&osig.signature, &Message::from_digest(odigest), &oracle_x)
        .map_err(|e| format!("oracle signature invalid: {e}"))?;

    let cdigest = withdraw_tx_digest(kind, desc, val, &psbt.unsigned_tx, csig.sighash_type)?;
    secp.verify_schnorr(&csig.signature, &Message::from_digest(cdigest), &cold_x)
        .map_err(|e| format!("cold signature invalid: {e}"))?;

    let mut tx = psbt.unsigned_tx.clone();
    tx.input[0].witness =
        Witness::from_slice(&[osig.to_vec(), csig.to_vec(), leaf_script.to_bytes(), ctrl]);
    Ok(tx)
}

fn find_funding_info(hist: &[Envelope], op: &OutPoint) -> Option<(String, RelockBondDesc)> {
    for e in hist {
        if let Msg::Alert { registration, .. } = &e.msg {
            if let Some(raw) = wire::unb64(registration) {
                if let Ok(reg) = wire::verify(&raw) {
                    if let Msg::Registration {
                        funding,
                        wallet_key,
                        scoped_key,
                        oracle_key,
                        fallback_height,
                        ..
                    } = reg.msg
                    {
                        if parse_op(&funding).as_ref() == Some(op) {
                            return Some((
                                e.sender.clone(),
                                RelockBondDesc {
                                    scoped_keys: vec![scoped_key],
                                    scoped_threshold: 1,
                                    cold_key: wallet_key,
                                    oracle_key,
                                    fallback_height,
                                },
                            ));
                        }
                    }
                }
            }
        }
    }
    None
}

fn desc_matches_historical(hist: &RelockBondDesc, req: &RelockBondDesc) -> bool {
    hist.scoped_keys == req.scoped_keys
        && hist.scoped_threshold == req.scoped_threshold
        && hist.cold_key == req.cold_key
        && hist.fallback_height == req.fallback_height
        && (hist.oracle_key == req.oracle_key || hist.oracle_key.is_empty())
}

fn penalty_uncollected(
    rp: &Replay,
    a: &crate::case::Alerted,
    r: &crate::case::Rostered,
    chain: &RelockChain,
    anc_set: &HashSet<OutPoint>,
    owner: Option<&str>,
    rpc: &Rpc,
    review_confirmed: bool,
) -> Result<(), String> {
    let base_oracle = wire::xonly(&a.oracle_key).ok_or("bad case oracle key")?;
    for p in rp.penalties() {
        let root = chain.root_of(&p.bond.op);
        let matches_anc = anc_set.contains(&p.bond.op) || anc_set.contains(&root);
        if !matches_anc {
            continue;
        }
        // Check if released cleanly (never happens when penalized, but check unit release on chain)
        let (rel_tx, _) = p.bond.release_tx(&base_oracle);
        if rpc.tx_height(&rel_tx.compute_txid().to_string()).is_some() {
            continue;
        }
        let base_txid = p.tx.compute_txid();
        let moved_confirmed = chain
            .active_forfeit_candidates(&p.bond, base_oracle, &[], &rp.case, p.tier, rpc)
            .iter()
            .any(|(b, _, _)| {
                let mut tx = p.tx.clone();
                if !tx.input.is_empty() {
                    tx.input[0].previous_output = b.op;
                }
                rpc.tx_height(&tx.compute_txid().to_string()).is_some()
            });
        let base_confirmed = rpc.tx_height(&base_txid.to_string()).is_some();
        if !base_confirmed && !moved_confirmed {
            // Check also whether `p.tx` already spent `p.bond.op` (or a descendant) via confirmed tx.
            let any_desc_spent = chain
                .descendants(&root)
                .iter()
                .all(|op| rpc.confirmed_utxo(op).is_none());
            if !any_desc_spent {
                return Err(format!(
                    "case {}: pending penalty on bond is not yet settled on chain",
                    crate::pre(&rp.case, 8)
                ));
            }
        }
    }
    if review_confirmed {
        for p in rp.review_penalties() {
            let root = chain.root_of(&p.bond.op);
            if anc_set.contains(&p.bond.op) || anc_set.contains(&root) {
                if rpc.tx_height(&p.tx.compute_txid().to_string()).is_none() {
                    return Err(format!(
                        "case {}: confirmed review penalty is not yet settled on chain",
                        crate::pre(&rp.case, 8)
                    ));
                }
            }
        }
        for (w, b, _, tx, _, _, _, _, _) in rp.entry_seizures(a, r) {
            let root = chain.root_of(&b.op);
            let touches =
                anc_set.contains(&b.op) || anc_set.contains(&root) || owner.is_some_and(|o| o == w);
            if touches && rpc.tx_height(&tx.compute_txid().to_string()).is_none() {
                return Err(format!(
                    "case {}: confirmed review entry-bond seizure is not yet settled on chain",
                    crate::pre(&rp.case, 8)
                ));
            }
        }
    }
    Ok(())
}

/// Evaluates whether `op` (`Bond` or `Funding`) is eligible to be withdrawn as of height `as_of`
/// using FULL `hist` up to `as_of` so review pools are counted accurately.
pub fn withdrawal_eligible_at(
    hist: &[Envelope],
    chain: &RelockChain,
    op: &OutPoint,
    kind: WithdrawKind,
    owner: Option<&str>,
    rpc: &Rpc,
    as_of: u32,
) -> Result<(), String> {
    let upto: Vec<Envelope> = hist.iter().filter(|e| e.height <= as_of).cloned().collect();
    let reg = arb::registry_case();

    match kind {
        WithdrawKind::Funding => {
            let mut alerts: HashMap<String, (&Envelope, crate::case::Alerted)> = HashMap::new();
            let mut cancels: HashMap<String, HashSet<String>> = HashMap::new();
            let mut has_deadlock: HashSet<String> = HashSet::new();
            let mut has_accept: HashSet<String> = HashSet::new();
            for e in &upto {
                match &e.msg {
                    Msg::Alert { case_id, .. } if *case_id != reg => {
                        if let Some(a) = decode_alert(e, rpc) {
                            if a.funding == *op {
                                alerts.insert(case_id.clone(), (e, a));
                            }
                        }
                    }
                    Msg::Cancel { case_id, .. } => {
                        cancels
                            .entry(case_id.clone())
                            .or_default()
                            .insert(e.sender.clone());
                    }
                    Msg::Deadlock { case_id } => {
                        has_deadlock.insert(case_id.clone());
                    }
                    Msg::Accept { case_id, .. } | Msg::Roster { case_id, .. } => {
                        has_accept.insert(case_id.clone());
                    }
                    _ => {}
                }
            }
            let (_order, by_case) = relock::group_cases_by_id(&upto, &reg);
            for (case_id, (alert_env, a)) in alerts {
                let sub = by_case.get(&case_id).map(Vec::as_slice).unwrap_or(&[]);
                if let Some(r) = arb::pinned_roster(sub, &a, rpc) {
                    if rpc
                        .tx_height(&r.incident_txid.to_string())
                        .is_some_and(|h| h <= as_of)
                    {
                        continue; // Incident tx spent funding; only open if somehow unspent.
                    }
                }
                if relock::case_close_height_for_sub(sub, &upto, rpc, as_of).is_some() {
                    continue;
                }
                let caller_cancelled = cancels
                    .get(&case_id)
                    .is_some_and(|senders| senders.contains(&a.caller));
                if (caller_cancelled || has_deadlock.contains(&case_id))
                    && !has_accept.contains(&case_id)
                {
                    continue;
                }
                if has_accept.contains(&case_id)
                    || as_of < alert_env.height.saturating_add(ALERT_EXPIRY_BLOCKS)
                {
                    return Err(format!(
                        "funding output still backs an active alert ({})",
                        crate::pre(&case_id, 8)
                    ));
                }
            }
            Ok(())
        }
        WithdrawKind::Bond => {
            let ancestry = chain.ancestry(op);
            let anc_set: HashSet<OutPoint> = ancestry.iter().copied().collect();
            if has_open_exposure_at(&upto, &ancestry, rpc, as_of) {
                return Err("bond still backs an open case, alert, offer, or roster".into());
            }
            let hold = relock::hold_blocks();
            let (case_order, by_case) = relock::group_cases_by_id(&upto, &reg);
            for c in &case_order {
                let sub = &by_case[c];
                if !relock::case_touches_bond_or_owner(sub, &anc_set, owner) {
                    continue;
                }
                let Some(alert_env) = sub.iter().find(|x| matches!(&x.msg, Msg::Alert { .. }))
                else {
                    continue;
                };
                let Some(a) = decode_alert(alert_env, rpc) else {
                    continue;
                };
                let Some(r) = arb::pinned_roster(sub, &a, rpc) else {
                    continue;
                };
                // Always pass full history (`upto`) so Replay sizes the review pool accurately.
                let Some(rp) = Replay::build_core_with_relock(&upto, &a, &r, rpc, Some(chain))
                else {
                    continue;
                };

                let responder_sender = sub.iter().find_map(|x| {
                    if let Msg::Accept { bond, .. } = &x.msg {
                        if parse_op(bond).is_some_and(|bop| anc_set.contains(&bop))
                            && r.seats.contains(&x.sender)
                        {
                            return Some(x.sender.clone());
                        }
                    }
                    None
                });
                let arb_sender = rp.tiers.iter().find_map(|(tier, t)| {
                    if arb::is_review(*tier) {
                        return None;
                    }
                    t.forfeits
                        .iter()
                        .find(|(_, (b, _))| anc_set.contains(&b.op))
                        .map(|(w, _)| w.clone())
                        .or_else(|| {
                            t.raw_forfeits
                                .iter()
                                .find(|(_, s, _, _)| {
                                    parse_op(s).is_some_and(|bop| anc_set.contains(&bop))
                                })
                                .map(|(w, _, _, _)| w.clone())
                        })
                });
                let case_owner = responder_sender
                    .as_deref()
                    .or(arb_sender.as_deref())
                    .or(owner);
                let backed_by_unit = responder_sender.is_some() || arb_sender.is_some();
                let entry_overturned =
                    owner.is_some_and(|ow| rp.overturned_voters().iter().any(|(_, w)| w == ow));
                if !backed_by_unit && !entry_overturned {
                    continue;
                }

                let Some(close_h) =
                    relock::case_close_height_with_replay(sub, &a, &r, &rp, rpc, as_of)
                else {
                    return Err(format!(
                        "case {} backed by bond is not closed",
                        crate::pre(c, 8)
                    ));
                };
                if backed_by_unit && as_of <= close_h.saturating_add(hold) {
                    return Err(format!(
                        "bond in post-case hold for case {} until block {}",
                        crate::pre(c, 8),
                        close_h.saturating_add(hold).saturating_add(1)
                    ));
                }
                let review_st = rp.review_state(&a, rpc);
                let review_active = matches!(review_st, arb::ReviewState::Pending(_));
                let review_unsettled = review_active
                    || (rp.final_ruling().is_some() && rp.review_draw(&a, rpc).is_none());
                if review_unsettled {
                    return Err(format!(
                        "case {}: a review is open or its draw is unsettled; withdraw after it ends",
                        crate::pre(c, 8)
                    ));
                }
                let review_confirmed = matches!(review_st, arb::ReviewState::Confirmed(_));
                penalty_uncollected(
                    &rp,
                    &a,
                    &r,
                    chain,
                    &anc_set,
                    case_owner,
                    rpc,
                    review_confirmed,
                )?;
            }
            Ok(())
        }
    }
}

fn verify_withdrawal_auth(
    env: &Envelope,
    op: &OutPoint,
    txid: &Txid,
    kind: WithdrawKind,
    desc: &RelockBondDesc,
    op_val: Option<u64>,
    expected_owner: Option<&str>,
    auth_sig: Option<&str>,
    cold_tx_hex: Option<&str>,
) -> Result<(), String> {
    if let Some(owner) = expected_owner {
        if owner == env.sender {
            return Ok(());
        }
    }
    if desc.cold_key == env.sender || desc.scoped_keys.iter().any(|k| k == &env.sender) {
        return Ok(());
    }
    let Some(sig_hex) = auth_sig else {
        return Err("withdrawal request sender not authorized for output".into());
    };
    let sig_bytes =
        hex::decode(sig_hex.trim()).map_err(|_| "invalid withdrawal auth_sig hex".to_string())?;
    let secp = Secp256k1::verification_only();

    // 1. Custom 64-byte Schnorr signature over withdraw_auth_digest(op, txid) by cold or scoped key.
    if sig_bytes.len() == 64 {
        if let Ok(sig) = schnorr::Signature::from_slice(&sig_bytes) {
            let msg = Message::from_digest(withdraw_auth_digest(op, txid));
            if let Some(cold_x) = wire::xonly(&desc.cold_key) {
                if secp.verify_schnorr(&sig, &msg, &cold_x).is_ok() {
                    return Ok(());
                }
            }
            for k in &desc.scoped_keys {
                if let Some(kx) = wire::xonly(k) {
                    if secp.verify_schnorr(&sig, &msg, &kx).is_ok() {
                        return Ok(());
                    }
                }
            }
        }
    }

    // 2. Order B (lost devices): BIP-340 cold-key signature over the WITHDRAW leaf digest of `cold_tx_hex`.
    if let (Some(tx_hex), Some(val)) = (cold_tx_hex, op_val) {
        let raw_tx = hex::decode(tx_hex.trim())
            .map_err(|_| "invalid cold_tx_hex in WithdrawalRequest".to_string())?;
        let tx: Transaction = bitcoin::consensus::encode::deserialize(&raw_tx)
            .map_err(|e| format!("cannot decode cold_tx_hex: {e}"))?;
        if tx.compute_txid() != *txid {
            return Err("cold_tx_hex txid does not match WithdrawalRequest txid".into());
        }
        verify_withdrawal_tx(&tx, op, val)?;
        let ts = bitcoin::taproot::Signature::from_slice(&sig_bytes)
            .map_err(|e| format!("invalid taproot auth_sig: {e}"))?;
        let ext = desc.to_external_desc(val);
        let digest = withdraw_tx_digest(kind, &ext, val, &tx, ts.sighash_type)?;
        let cold_x = wire::xonly(&desc.cold_key).ok_or("invalid cold_key")?;
        if secp
            .verify_schnorr(&ts.signature, &Message::from_digest(digest), &cold_x)
            .is_ok()
        {
            return Ok(());
        }
    }

    Err("withdrawal request signature invalid".into())
}

/// Validates one anchored `Msg::WithdrawalRequest` during `RelockChain::from_history`.
/// Returns `Ok(op)` when valid & authenticated so `RelockChain` freezes `op` from `env.height` onward.
pub(crate) fn validate_anchored_withdrawal_request(
    env: &Envelope,
    hist: &[Envelope],
    chain: &RelockChain,
    rpc: &Rpc,
    case_oracles: &HashMap<String, String>,
    default_oracle: &str,
) -> Result<OutPoint, (Option<OutPoint>, String)> {
    let Msg::WithdrawalRequest {
        op: op_s,
        txid: txid_s,
        kind,
        desc,
        auth_sig,
        cold_tx_hex,
        ..
    } = &env.msg
    else {
        return Err((None, "not a WithdrawalRequest".into()));
    };
    let Some(op) = parse_op(op_s) else {
        return Err((None, "invalid withdrawal outpoint".into()));
    };
    let Ok(txid) = Txid::from_str(txid_s.trim()) else {
        return Err((Some(op), "invalid withdrawal txid".into()));
    };
    if chain.hops_by_old.contains_key(&op) {
        return Err((Some(op), "op already re-locked".into()));
    }

    let seed_opt: Option<SeedBondInfo> = if let Some(prev) = chain.hops_by_new.get(&op) {
        Some(SeedBondInfo {
            owner: Some(prev.owner.clone()),
            desc: prev.new_desc.clone(),
            payout_spk: prev.payout_spk.clone(),
            is_entry_bond: prev.is_entry_bond,
            holders: prev.holders.clone(),
        })
    } else {
        match kind {
            WithdrawKind::Bond => find_seed_bond_info(hist, &op, case_oracles, default_oracle),
            WithdrawKind::Funding => find_funding_info(hist, &op).map(|(owner, d)| SeedBondInfo {
                owner: Some(owner),
                desc: d,
                payout_spk: ScriptBuf::new(),
                is_entry_bond: false,
                holders: vec![],
            }),
        }
    };

    if let Some(seed) = seed_opt.as_ref() {
        if !desc_matches_historical(&seed.desc, desc) {
            return Err((
                Some(op),
                "withdrawal descriptor mismatches historical record".into(),
            ));
        }
    }

    let (op_val, op_spk) = match rpc.output(&op) {
        Some((v, s)) => (v, s),
        None => {
            return Err((Some(op), "withdrawal outpoint not found on chain".into()));
        }
    };
    let ext = desc.to_external_desc(op_val);
    let Ok((tree, _)) = build_tree_for(*kind, &ext) else {
        return Err((Some(op), "invalid withdrawal descriptor tree".into()));
    };
    if tree.script_pubkey() != op_spk {
        return Err((
            Some(op),
            "on-chain scriptPubKey mismatches withdrawal descriptor".into(),
        ));
    }

    let owner_opt = seed_opt.as_ref().and_then(|s| s.owner.as_deref());
    if let Err(why) = verify_withdrawal_auth(
        env,
        &op,
        &txid,
        *kind,
        desc,
        Some(op_val),
        owner_opt,
        auth_sig.as_deref(),
        cold_tx_hex.as_deref(),
    ) {
        return Err((Some(op), why));
    }

    if let Err(why) = withdrawal_eligible_at(hist, chain, &op, *kind, owner_opt, rpc, env.height) {
        return Err((Some(op), why));
    }

    Ok(op)
}

/// Oracle pool member co-sign check for a withdrawal transaction spending `op` via the `WITHDRAW` leaf:
/// - Verifies `op` is confirmed & unspent on chain (`conf >= min_conf.max(1)`), not already re-locked;
/// - Verifies `tx` against `verify_withdrawal_tx`;
/// - Verifies a matching authenticated `Msg::WithdrawalRequest` anchored in `hist` at `req_h`;
/// - Re-checks `withdrawal_eligible_at` up to chain `tip` (hold, open cases/alerts, open/unsettled reviews, uncollected penalties);
/// - Returns `(withdraw_leaf_digest, Msg::WithdrawalAuth)` so the pool writes `WithdrawalAuth` before FROST commit.
pub fn verify_withdrawal_cosign(
    hist: &[Envelope],
    rpc: &Rpc,
    tx: &Transaction,
    default_oracle: &str,
    already_relocked: &HashMap<OutPoint, Txid>,
    min_conf: u32,
) -> Result<([u8; 32], Msg), String> {
    if tx.input.len() != 1 {
        return Err("withdrawal tx must spend exactly one input".into());
    }
    let op = tx.input[0].previous_output;
    let txid = tx.compute_txid();
    if already_relocked.contains_key(&op) {
        return Err("oracle already co-signed a re-lock for this output".into());
    }
    let (out, conf) = rpc
        .confirmed_utxo(&op)
        .ok_or_else(|| "outpoint must be confirmed and unspent on chain to withdraw".to_string())?;
    if conf < min_conf.max(1) {
        return Err(format!(
            "outpoint has {conf} confirmations (need at least {})",
            min_conf.max(1)
        ));
    }
    let val = out.value.to_sat();
    verify_withdrawal_tx(tx, &op, val)?;

    let reg = arb::registry_case();
    let chain = RelockChain::from_history(hist, rpc, default_oracle);
    if chain.hops_by_old.contains_key(&op) {
        return Err("outpoint already re-locked".into());
    }

    let mut case_oracles: HashMap<String, String> = HashMap::new();
    for e in hist {
        if let Msg::Alert { case_id, .. } = &e.msg {
            if let Some((cosign_key, _)) = alert_oracle_pair(&e.msg) {
                case_oracles.insert(case_id.clone(), cosign_key);
            }
        }
    }

    let op_str = op.to_string();
    let txid_str = txid.to_string();
    let req_env = hist
        .iter()
        .rev()
        .find(|e| match &e.msg {
            Msg::WithdrawalRequest {
                case_id,
                op: rop,
                txid: rtxid,
                ..
            } => *case_id == reg && *rop == op_str && *rtxid == txid_str,
            _ => false,
        })
        .ok_or_else(|| {
            chain
                .rejected_requests
                .get(&op)
                .and_then(|v| v.last().cloned())
                .unwrap_or_else(|| {
                    "no valid anchored WithdrawalRequest found for (op, txid)".into()
                })
        })?;

    let Msg::WithdrawalRequest { kind, desc, .. } = &req_env.msg else {
        unreachable!();
    };
    if desc.oracle_key != default_oracle {
        return Err("withdrawal descriptor oracle_key does not match pool key".into());
    }
    validate_anchored_withdrawal_request(req_env, hist, &chain, rpc, &case_oracles, default_oracle)
        .map_err(|(_, why)| why)?;

    let seed_owner = if let Some(prev) = chain.hops_by_new.get(&op) {
        Some(prev.owner.clone())
    } else {
        match kind {
            WithdrawKind::Bond => {
                find_seed_bond_info(hist, &op, &case_oracles, default_oracle).and_then(|s| s.owner)
            }
            WithdrawKind::Funding => find_funding_info(hist, &op).map(|(ow, _)| ow),
        }
    };
    let tip = rpc.height().max(req_env.height);
    withdrawal_eligible_at(hist, &chain, &op, *kind, seed_owner.as_deref(), rpc, tip)?;

    let ext = desc.to_external_desc(val);
    let digest = withdraw_tx_digest(*kind, &ext, val, tx, TapSighashType::Default)?;
    let auth = Msg::WithdrawalAuth {
        case_id: reg,
        op: op_str,
        txid: txid_str,
        kind: *kind,
        request_height: req_env.height,
    };
    Ok((digest, auth))
}

/// Checks `n.history` for any anchored `Msg::WithdrawalRequest` matching `tx`'s single input & txid.
pub fn find_matching_request(
    hist: &[Envelope],
    op: &OutPoint,
    txid: &Txid,
) -> Option<(u32, WithdrawKind)> {
    let reg = arb::registry_case();
    let op_str = op.to_string();
    let txid_str = txid.to_string();
    hist.iter().rev().find_map(|e| match &e.msg {
        Msg::WithdrawalRequest {
            case_id,
            op: rop,
            txid: rtxid,
            kind,
            ..
        } if *case_id == reg && *rop == op_str && *rtxid == txid_str => Some((e.height, *kind)),
        _ => None,
    })
}

/// Signs the withdrawal transaction in a PSBT using `cold_sk` (used by unit/regtest helpers).
pub fn sign_psbt_with_cold_key(
    psbt: &mut Psbt,
    kind: WithdrawKind,
    desc: &ExternalBondDescriptor,
    cold_sk: &bitcoin::secp256k1::Keypair,
    sighash_type: TapSighashType,
) -> Result<[u8; 64], String> {
    let val = psbt
        .inputs
        .first()
        .and_then(|i| i.witness_utxo.as_ref())
        .ok_or("PSBT input 0 missing witness_utxo")?
        .value
        .to_sat();
    let digest = withdraw_tx_digest(kind, desc, val, &psbt.unsigned_tx, sighash_type)?;
    let sig = Secp256k1::new().sign_schnorr(&Message::from_digest(digest), cold_sk);
    let (tree, leaf_idx) = build_tree_for(kind, desc)?;
    let lh = TapLeafHash::from_script(&tree.scripts[leaf_idx], LeafVersion::TapScript);
    let cold_x = wire::xonly(&desc.cold_key).ok_or("invalid cold_key")?;
    psbt.inputs[0].tap_script_sigs.insert(
        (cold_x, lh),
        bitcoin::taproot::Signature {
            signature: sig,
            sighash_type,
        },
    );
    Ok(*sig.as_ref())
}

pub fn psbt_to_base64(psbt: &Psbt) -> String {
    use base64::Engine;
    base64::engine::general_purpose::STANDARD.encode(psbt.serialize())
}

pub fn psbt_from_base64(s: &str) -> Result<Psbt, String> {
    use base64::Engine;
    let raw = base64::engine::general_purpose::STANDARD
        .decode(s.trim())
        .map_err(|e| format!("invalid PSBT base64: {e}"))?;
    Psbt::deserialize(&raw).map_err(|e| format!("invalid PSBT bytes: {e}"))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::SecretKey;

    fn kp(seed: u8) -> bitcoin::secp256k1::Keypair {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        bitcoin::secp256k1::Keypair::from_secret_key(&secp, &sk)
    }

    fn xhex(seed: u8) -> String {
        hex::encode(kp(seed).x_only_public_key().0.serialize())
    }

    fn sample_op() -> OutPoint {
        OutPoint {
            txid: Txid::from_raw_hash(Hash::from_byte_array([0x42u8; 32])),
            vout: 0,
        }
    }

    fn sample_desc() -> ExternalBondDescriptor {
        ExternalBondDescriptor {
            scoped_keys: vec![xhex(0x11), xhex(0x12)],
            scoped_threshold: 2,
            cold_key: xhex(0x22),
            oracle_key: xhex(0x33),
            fallback_height: 950_000,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: Some("[deadbeef/86'/1'/0'/2/0]".into()),
        }
    }

    fn dest_p2tr() -> ScriptBuf {
        let secp = Secp256k1::verification_only();
        ScriptBuf::new_p2tr(&secp, kp(0x99).x_only_public_key().0, None)
    }

    #[test]
    fn parse_key_origin_accepts_brackets_and_h_notation() {
        let (fp1, p1) = parse_key_origin("[deadbeef/86'/1'/0'/2/0]").unwrap();
        let (fp2, p2) = parse_key_origin("deadbeef/86h/1h/0h/2/0").unwrap();
        let (fp3, p3) = parse_key_origin("deadbeef/m/86'/1'/0'/2/0").unwrap();
        assert_eq!(fp1, fp2);
        assert_eq!(fp1, fp3);
        assert_eq!(p1, p2);
        assert_eq!(p1, p3);
        assert_eq!(p1.len(), 5);
    }

    #[test]
    fn psbt_roundtrip_oracle_and_cold_for_bond_and_funding() {
        for kind in [WithdrawKind::Bond, WithdrawKind::Funding] {
            let desc = sample_desc();
            let op = sample_op();
            let val = 2_000_000;
            let tx = build_withdrawal_tx(op, val, dest_p2tr(), 500).unwrap();
            let oracle_sk = kp(0x33);
            let cold_sk = kp(0x22);
            let od = withdraw_tx_digest(kind, &desc, val, &tx, TapSighashType::Default).unwrap();
            let osig: [u8; 64] = *Secp256k1::new()
                .sign_schnorr(&Message::from_digest(od), &oracle_sk)
                .as_ref();

            let psbt = build_withdrawal_psbt(kind, &desc, op, val, tx, Some(osig)).unwrap();
            assert!(!psbt.inputs[0].tap_key_origins.is_empty());
            assert_eq!(psbt.inputs[0].tap_scripts.len(), 1);
            assert!(extract_cold_sig_from_psbt(&psbt, kind, &desc)
                .unwrap()
                .is_none());

            // Serialize -> parse base64, add cold signature with SIGHASH_ALL, finalize.
            let b64 = psbt_to_base64(&psbt);
            let mut psbt2 = psbt_from_base64(&b64).unwrap();
            sign_psbt_with_cold_key(&mut psbt2, kind, &desc, &cold_sk, TapSighashType::All)
                .unwrap();
            assert!(extract_cold_sig_from_psbt(&psbt2, kind, &desc)
                .unwrap()
                .is_some());

            let finalized = finalize_withdrawal_psbt(&psbt2, kind, &desc).unwrap();
            assert_eq!(finalized.input[0].witness.len(), 4);
            // Witness item 0 = oracle sig (64B Default), item 1 = cold sig (65B All)
            assert_eq!(finalized.input[0].witness[0].len(), 64);
            assert_eq!(finalized.input[0].witness[1].len(), 65);
        }
    }

    #[test]
    fn tx_invariants_reject_dust_inflation_op_return_multi_input_timelock() {
        let op = sample_op();
        let desc = sample_desc();
        let spk = dest_p2tr();

        // Inflation
        let mut tx_inf = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_inf.output[0].value = Amount::from_sat(1_000_001);
        assert!(verify_withdrawal_tx(&tx_inf, &op, 1_000_000).is_err());

        // Dust
        let mut tx_dust = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_dust.output[0].value = Amount::from_sat(100);
        assert!(verify_withdrawal_tx(&tx_dust, &op, 1_000_000).is_err());

        // OP_RETURN output refused
        let mut tx_opret = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_opret.output.push(TxOut {
            value: Amount::from_sat(1_000),
            script_pubkey: ScriptBuf::new_op_return([0xab, 0xcd]),
        });
        assert!(verify_withdrawal_tx(&tx_opret, &op, 1_000_000).is_err());

        // Multi-input refused
        let mut tx_multi = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_multi.input.push(tx_multi.input[0].clone());
        assert!(verify_withdrawal_tx(&tx_multi, &op, 1_000_000).is_err());

        // Non-zero locktime refused
        let mut tx_lt = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_lt.lock_time = LockTime::from_height(10).unwrap();
        assert!(verify_withdrawal_tx(&tx_lt, &op, 1_000_000).is_err());

        // Relative CSV sequence refused
        let mut tx_csv = build_withdrawal_tx(op, 1_000_000, spk.clone(), 500).unwrap();
        tx_csv.input[0].sequence = Sequence::from_height(5);
        assert!(verify_withdrawal_tx(&tx_csv, &op, 1_000_000).is_err());

        // Non-All sighash refused
        let ok_tx = build_withdrawal_tx(op, 1_000_000, spk, 500).unwrap();
        assert!(withdraw_tx_digest(
            WithdrawKind::Bond,
            &desc,
            1_000_000,
            &ok_tx,
            TapSighashType::None
        )
        .is_err());
        assert!(withdraw_tx_digest(
            WithdrawKind::Bond,
            &desc,
            1_000_000,
            &ok_tx,
            TapSighashType::SinglePlusAnyoneCanPay
        )
        .is_err());
    }
}
