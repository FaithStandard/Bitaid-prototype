//! Chain-anchored bond re-lock verification & multi-hop resolution (Spec PR #60, §2.1, §B.1, §B.4).
//!
//! Rules enforced strictly from anchored messages and confirmed chain outputs:
//! 1. Atomic `RelockRequest`: MUST carry `cold_auth_sig` signed by `old_desc.cold_key` on
//!    `bond_leaf::WITHDRAW` over the canonical v3+P2A `relock_tx` (`Default` or `All`).
//!    Compromised hot devices cannot freeze `old_op`, block withdrawals, or spam re-lock hops.
//!    Refused if any open case, alert, seat offer, or roster backed by `old_op` (or its ancestry)
//!    is anchored at or before `H_req` (same-block ties refuse re-lock).
//! 2. Dual-live forfeitures until confirmation: BOTH `old_op` forfeitures and moved `new_op`
//!    forfeitures remain valid until `relock_tx` confirms; whichever outpoint is on chain is seized.
//!    Oracle co-signs only `bond_leaf::WITHDRAW` (with the user's manual cold-wallet PSBT), only
//!    after replaying `H_req`, only for a **confirmed** `old_op` (`conf >= 1`), and at most once per
//!    `old_op`. Rosters and `SeatOffer`s accept `new_op` only once confirmed.
//! 3. `verify_relock_tx`: strict v3 TRUC + 0-sat P2A anchor, single input == `old_op`,
//!    `lock_time == 0`, non-CSV sequence, exact `old_value_sats`, same cold key, current oracle.
//! 4. Arbitrator entry bond seizure (`§10.8`) moves on **every** arbitrator re-lock (idle or inside
//!    hold), targeting `holding_tree(new_oracle, current_holders, cold)`.
//! 5. Multi-hop (`op_0 -> op_1 -> op_2`): every pending forfeiture across full ancestry moves
//!    forward, partial-forfeiture remainders route to `new_op`'s script, and every outpoint
//!    resolves to canonical root `op_0` for holds, reviews, lookbacks, and duplicate checks.
//! 6. Cooldown: `144` blocks between re-locks of one stake, waived on pool `oracle_key` rotation.

use crate::arb::{self, Bond, Replay};
use crate::case::{Alerted, Rostered};
use crate::chain::Rpc;
use crate::external_bond::{build_relock_tx, verify_relock_tx, ExternalBondDescriptor};
use crate::wire::{self, Envelope, Hex32, MovedForfeit, Msg, RelockBondDesc};
use bitaid_core::outputs::bond_leaf;
use bitaid_core::scripts::nums;
use bitcoin::psbt::Psbt;
use bitcoin::secp256k1::{schnorr, Message, Secp256k1, XOnlyPublicKey};
use bitcoin::sighash::{Prevouts, SighashCache, TapSighashType};
use bitcoin::taproot::{LeafVersion, TapLeafHash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Transaction, TxOut, Txid};
use std::collections::{HashMap, HashSet};
use std::str::FromStr;

/// Minimum blocks between consecutive re-locks of the same stake unless pool `oracle_key` rotated.
pub const RELOCK_COOLDOWN_BLOCKS: u32 = 144;

/// Remaining lifetime of a bond before its active-use cutoff (`fallback_height - margin`) and
/// unilateral fallback exit height (`fallback_height`).
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct FallbackStatus {
    pub fallback_height: u32,
    pub blocks_left: i64,
    pub active_use_cutoff_height: u32,
    pub blocks_until_cutoff: i64,
    pub days_until_cutoff: i64,
    pub can_take_new_cases: bool,
    pub relock_recommended: bool,
}

/// Computes how many blocks/days remain until a bond stops accepting new cases (`fallback - window/2`)
/// and whether the node should prompt the operator to perform a manual cold-wallet re-lock.
pub fn fallback_status(
    fallback_height: u32,
    current_height: u32,
    fallback_window_blocks: u32,
) -> FallbackStatus {
    let margin = fallback_window_blocks / 2;
    let active_use_cutoff_height = fallback_height.saturating_sub(margin);
    let blocks_left = fallback_height as i64 - current_height as i64;
    let blocks_until_cutoff = active_use_cutoff_height as i64 - current_height as i64;
    let days_until_cutoff = blocks_until_cutoff / 144;
    let can_take_new_cases = blocks_until_cutoff >= 0;
    let warn_window = (30 * 144).min((fallback_window_blocks / 6).max(1)) as i64;
    let relock_recommended = blocks_until_cutoff <= warn_window;
    FallbackStatus {
        fallback_height,
        blocks_left,
        active_use_cutoff_height,
        blocks_until_cutoff,
        days_until_cutoff,
        can_take_new_cases,
        relock_recommended,
    }
}

/// Active cooldown in blocks (defaults to `RELOCK_COOLDOWN_BLOCKS`, overridable for regtest).
pub fn cooldown_blocks() -> u32 {
    crate::config::var("BITAID_RELOCK_COOLDOWN_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(RELOCK_COOLDOWN_BLOCKS)
}

/// Active post-case hold in blocks (`arb::HOLD_RETURN` in production, overridable for regtest).
pub fn hold_blocks() -> u32 {
    if crate::production() {
        return arb::HOLD_RETURN;
    }
    crate::config::var("BITAID_HOLD_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(arb::HOLD_RETURN)
}

impl RelockBondDesc {
    pub fn from_external(d: &ExternalBondDescriptor) -> Self {
        Self {
            scoped_keys: d.scoped_keys.clone(),
            scoped_threshold: d.scoped_threshold,
            cold_key: d.cold_key.clone(),
            oracle_key: d.oracle_key.clone(),
            preferred_key: String::new(),
            fallback_height: d.fallback_height,
        }
    }

    pub fn from_bond(b: &Bond, oracle_key: &str) -> Self {
        let pol = b.policy();
        Self {
            scoped_keys: pol.devices.iter().map(|k| hex::encode(k.serialize())).collect(),
            scoped_threshold: pol.threshold,
            cold_key: hex::encode(b.cold.serialize()),
            oracle_key: oracle_key.to_string(),
            preferred_key: String::new(),
            fallback_height: b.fallback,
        }
    }

    pub fn to_external_desc(&self, sats: u64) -> ExternalBondDescriptor {
        ExternalBondDescriptor {
            scoped_keys: self.scoped_keys.clone(),
            scoped_threshold: self.scoped_threshold,
            cold_key: self.cold_key.clone(),
            oracle_key: self.oracle_key.clone(),
            fallback_height: self.fallback_height,
            sats,
            scoped_secret_hex: None,
            cold_origin: None,
        }
    }

    pub fn oracle_xonly(&self) -> Result<XOnlyPublicKey, String> {
        wire::xonly(&self.oracle_key).ok_or_else(|| "invalid relock oracle_key".to_string())
    }

    pub fn preferred_xonly(&self) -> Result<Option<XOnlyPublicKey>, String> {
        if self.preferred_key.is_empty() {
            return Ok(None);
        }
        let pref = wire::xonly(&self.preferred_key)
            .ok_or_else(|| "invalid relock preferred_key".to_string())?;
        let ord = self.oracle_xonly()?;
        if pref == ord {
            return Err("relock preferred_key must differ from oracle_key".into());
        }
        Ok(Some(pref))
    }

    pub fn cold_xonly(&self) -> Result<XOnlyPublicKey, String> {
        wire::xonly(&self.cold_key).ok_or_else(|| "invalid relock cold_key".to_string())
    }

    pub fn script_pubkey(&self) -> Result<ScriptBuf, String> {
        self.to_external_desc(0).script_pubkey()
    }

    pub fn to_bond(&self, op: OutPoint, value: u64, payout: ScriptBuf) -> Result<Bond, String> {
        if self.scoped_keys.is_empty() || self.scoped_threshold == 0 || self.scoped_threshold > self.scoped_keys.len() {
            return Err("invalid relock scoped key policy".into());
        }
        let _ = self.to_external_desc(value).build_tree()?;
        let mut devices = Vec::with_capacity(self.scoped_keys.len());
        let mut seen = HashSet::with_capacity(self.scoped_keys.len());
        for k in &self.scoped_keys {
            let x = wire::xonly(k).ok_or("invalid relock scoped key")?;
            if !seen.insert(x) {
                return Err("duplicate relock scoped key".into());
            }
            devices.push(x);
        }
        let pol = bitaid_core::scripts::KeyPolicy::of(self.scoped_threshold, devices);
        let cold = self.cold_xonly()?;
        Ok(Bond::with_policy(
            op,
            value,
            pol,
            cold,
            self.fallback_height,
            payout,
        ))
    }
}

/// One validated, chain-anchored bond re-lock hop (`old_op -> new_op`).
#[derive(Clone, Debug)]
pub struct RelockHop {
    pub old_op: OutPoint,
    pub new_op: OutPoint,
    pub owner: String,
    pub request_height: u32,
    pub old_value_sats: u64,
    pub old_desc: RelockBondDesc,
    pub new_desc: RelockBondDesc,
    pub payout_spk: ScriptBuf,
    pub moved_forfeits: HashMap<(String, u32), Vec<String>>,
    pub is_entry_bond: bool,
    pub entry_seizure: Option<String>,
    pub holders: Vec<XOnlyPublicKey>,
}

impl RelockHop {
    pub fn new_bond(&self) -> Option<Bond> {
        self.new_desc
            .to_bond(self.new_op, self.old_value_sats, self.payout_spk.clone())
            .ok()
    }

    pub fn new_oracle(&self) -> Option<XOnlyPublicKey> {
        self.new_desc.oracle_xonly().ok()
    }

    pub fn new_preferred(&self) -> Option<XOnlyPublicKey> {
        self.new_desc.preferred_xonly().ok().flatten()
    }
}

#[derive(Clone, Debug)]
pub(crate) struct SeedBondInfo {
    pub(crate) owner: Option<String>,
    pub(crate) desc: RelockBondDesc,
    pub(crate) payout_spk: ScriptBuf,
    pub(crate) is_entry_bond: bool,
    pub(crate) holders: Vec<XOnlyPublicKey>,
}

/// Full re-lock DAG / chain reconstructed deterministically from the anchored log + chain.
#[derive(Clone, Debug, Default)]
pub struct RelockChain {
    pub hops_by_old: HashMap<OutPoint, RelockHop>,
    pub hops_by_new: HashMap<OutPoint, RelockHop>,
    pub frozen_at: HashMap<OutPoint, u32>,
    pub withdrawn_at: HashMap<OutPoint, u32>,
    pub bond_oracles: HashMap<OutPoint, XOnlyPublicKey>,
    pub rejected_requests: HashMap<OutPoint, Vec<String>>,
}

pub(crate) fn parse_op(s: &str) -> Option<OutPoint> {
    OutPoint::from_str(s.trim()).ok()
}

/// Extracts `(cosign_oracle_key, pool_id)` from a `Msg::Alert`'s embedded `Registration`.
pub(crate) fn alert_oracle_pair(msg: &Msg) -> Option<(String, String)> {
    let Msg::Alert { registration, .. } = msg else {
        return None;
    };
    let raw = wire::unb64(registration)?;
    let reg = wire::verify(&raw).ok()?;
    let Msg::Registration {
        oracle_key,
        attest_key,
        preferred_key,
        ..
    } = reg.msg
    else {
        return None;
    };
    let pool_id = crate::case::pool_id_full(&oracle_key, &attest_key, &preferred_key);
    Some((oracle_key, pool_id))
}

pub(crate) fn decode_alert(env: &Envelope, rpc: &Rpc) -> Option<crate::case::Alerted> {
    let (_, pool_id) = alert_oracle_pair(&env.msg)?;
    crate::case::Alerted::check(&env.sender, &env.msg, |op| rpc.output(op), &pool_id).ok()
}

/// Signs a single-key `FORFEIT` leaf spend or digest with `sk_bytes` (for worker helpers and tests).
pub fn sign_forfeit_leaf_digest(sk: &bitcoin::secp256k1::Keypair, digest: &[u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::new();
    *secp
        .sign_schnorr(&Message::from_digest(*digest), sk)
        .as_ref()
}

/// Computes the BIP-342 script-spend digest on the `bond_leaf::WITHDRAW` leaf of `old_desc` for
/// `relock_tx` and `sighash_type` (`TapSighashType::Default` or `TapSighashType::All`).
pub fn relock_tx_digest_with_sighash(
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    relock_tx: &Transaction,
    sighash_type: TapSighashType,
) -> Result<[u8; 32], String> {
    if !matches!(sighash_type, TapSighashType::Default | TapSighashType::All) {
        return Err(format!(
            "unsupported re-lock sighash type {sighash_type:?}; only Default or All allowed"
        ));
    }
    if relock_tx.input.is_empty() {
        return Err("re-lock tx has no inputs".into());
    }
    let tree = old_desc.build_tree()?;
    let prevout = TxOut {
        value: Amount::from_sat(old_value_sats),
        script_pubkey: tree.script_pubkey(),
    };
    let lh = TapLeafHash::from_script(&tree.scripts[bond_leaf::WITHDRAW], LeafVersion::TapScript);
    let mut cache = SighashCache::new(relock_tx);
    let h = cache
        .taproot_script_spend_signature_hash(0, &Prevouts::All(&[prevout]), lh, sighash_type)
        .map_err(|e| format!("taproot re-lock script sighash failed: {e}"))?;
    Ok(*h.as_ref())
}

/// Computes the Taproot script-spend digest (`TapSighashType::Default`) on `bond_leaf::WITHDRAW`
/// of `old_desc` for `relock_tx`.
pub fn relock_tx_digest(
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    relock_tx: &Transaction,
) -> Result<[u8; 32], String> {
    relock_tx_digest_with_sighash(old_desc, old_value_sats, relock_tx, TapSighashType::Default)
}

/// Attaches the cold-key signature (64B `Default` or 65B `All`) + 64B oracle co-signature onto
/// `relock_tx` via `bond_leaf::WITHDRAW` (`<cold> OP_CHECKSIGVERIFY <oracle> OP_CHECKSIG`).
pub fn complete_relock_witness(
    old_desc: &ExternalBondDescriptor,
    tx: &mut Transaction,
    cold_sig: &[u8],
    oracle_sig: &[u8; 64],
) -> Result<(), String> {
    let cs = bitcoin::taproot::Signature::from_slice(cold_sig)
        .map_err(|e| format!("invalid cold signature: {e}"))?;
    if !matches!(cs.sighash_type, TapSighashType::Default | TapSighashType::All) {
        return Err(format!(
            "unsupported cold re-lock sighash type {:?}; only Default or All allowed",
            cs.sighash_type
        ));
    }
    let tree = old_desc.build_tree()?;
    tx.input[0].witness = bitcoin::Witness::from_slice(&[
        oracle_sig.to_vec(),
        cs.to_vec(),
        tree.scripts[bond_leaf::WITHDRAW].to_bytes(),
        tree.control(bond_leaf::WITHDRAW).serialize(),
    ]);
    Ok(())
}

fn relock_psbt_context(
    psbt: &Psbt,
    old_desc: &ExternalBondDescriptor,
) -> Result<(u64, ScriptBuf, TapLeafHash, Vec<u8>), String> {
    let inp = psbt
        .inputs
        .first()
        .ok_or_else(|| "PSBT has no inputs".to_string())?;
    let wutxo = inp
        .witness_utxo
        .as_ref()
        .ok_or_else(|| "PSBT input 0 missing witness_utxo".to_string())?;
    let tree = old_desc.build_tree()?;
    if wutxo.script_pubkey != tree.script_pubkey() {
        return Err("PSBT witness_utxo script_pubkey mismatches old bond descriptor".into());
    }
    let leaf_script = tree.scripts[bond_leaf::WITHDRAW].clone();
    let lh = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);
    let ctrl = tree.control(bond_leaf::WITHDRAW).serialize();
    Ok((wutxo.value.to_sat(), leaf_script, lh, ctrl))
}

/// Builds a BIP-174 / BIP-371 PSBT for re-locking `old_op` via `bond_leaf::WITHDRAW` (manual
/// cold-wallet + oracle co-sign).
pub fn build_relock_psbt(
    old_desc: &ExternalBondDescriptor,
    old_op: OutPoint,
    old_value_sats: u64,
    relock_tx: Transaction,
    oracle_sig: Option<[u8; 64]>,
) -> Result<Psbt, String> {
    if relock_tx.input.len() != 1
        || relock_tx.input[0].previous_output != old_op
        || relock_tx.version != Version(3)
        || relock_tx.output.len() != 2
    {
        return Err("relock_tx must be a canonical single-input v3+P2A tx spending old_op".into());
    }
    let tree = old_desc.build_tree()?;
    let spk = tree.script_pubkey();
    let leaf_script = tree.scripts[bond_leaf::WITHDRAW].clone();
    let leaf_hash = TapLeafHash::from_script(&leaf_script, LeafVersion::TapScript);

    let mut psbt =
        Psbt::from_unsigned_tx(relock_tx).map_err(|e| format!("cannot create re-lock PSBT: {e}"))?;
    {
        let inp = &mut psbt.inputs[0];
        inp.witness_utxo = Some(TxOut {
            value: Amount::from_sat(old_value_sats),
            script_pubkey: spk,
        });
        inp.tap_internal_key = Some(nums());
        inp.tap_merkle_root = tree.info.merkle_root();
        inp.tap_scripts
            .insert(tree.control(bond_leaf::WITHDRAW), (leaf_script, LeafVersion::TapScript));
        if let Some(orig) = old_desc.cold_origin.as_deref().filter(|s| !s.trim().is_empty()) {
            let (fp, path) = crate::withdraw::parse_key_origin(orig)?;
            let cold = wire::xonly(&old_desc.cold_key)
                .ok_or_else(|| "invalid old_desc cold_key hex".to_string())?;
            inp.tap_key_origins
                .insert(cold, (vec![leaf_hash], (fp, path)));
        }
    }
    if let Some(osig) = oracle_sig {
        attach_oracle_sig_to_relock_psbt(&mut psbt, old_desc, &osig)?;
    }
    Ok(psbt)
}

/// Verifies `oracle_sig` against `old_desc.oracle_key` (over `TapSighashType::Default` on
/// `bond_leaf::WITHDRAW`) and inserts it into `psbt.inputs[0].tap_script_sigs`.
pub fn attach_oracle_sig_to_relock_psbt(
    psbt: &mut Psbt,
    old_desc: &ExternalBondDescriptor,
    oracle_sig: &[u8; 64],
) -> Result<(), String> {
    let (val, _, lh, _) = relock_psbt_context(psbt, old_desc)?;
    let digest = relock_tx_digest(old_desc, val, &psbt.unsigned_tx)?;
    let oracle_x = wire::xonly(&old_desc.oracle_key).ok_or("invalid old_desc oracle_key hex")?;
    let sig = schnorr::Signature::from_slice(oracle_sig)
        .map_err(|e| format!("invalid oracle schnorr signature: {e}"))?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig, &Message::from_digest(digest), &oracle_x)
        .map_err(|e| format!("oracle re-lock signature failed verification: {e}"))?;
    psbt.inputs[0].tap_script_sigs.insert(
        (oracle_x, lh),
        bitcoin::taproot::Signature {
            signature: sig,
            sighash_type: TapSighashType::Default,
        },
    );
    Ok(())
}

/// Extracts and cryptographically verifies `old_desc.cold_key`'s Taproot signature from `psbt`
/// (`tap_script_sigs` or already-finalized `final_script_witness`).
pub fn extract_cold_sig_from_relock_psbt(
    psbt: &Psbt,
    old_desc: &ExternalBondDescriptor,
) -> Result<Option<bitcoin::taproot::Signature>, String> {
    let (val, leaf_script, lh, ctrl) = relock_psbt_context(psbt, old_desc)?;
    let inp = &psbt.inputs[0];
    let cold_x = wire::xonly(&old_desc.cold_key).ok_or("invalid old_desc cold_key hex")?;

    let sig = if let Some(s) = inp.tap_script_sigs.get(&(cold_x, lh)) {
        *s
    } else if let Some(w) = inp.final_script_witness.as_ref() {
        if w.len() != 4 || &w[2] != leaf_script.as_bytes() || &w[3] != ctrl.as_slice() {
            return Err("re-lock final_script_witness script/control block mismatch".into());
        }
        bitcoin::taproot::Signature::from_slice(&w[1])
            .map_err(|e| format!("bad cold signature in re-lock final witness: {e}"))?
    } else {
        return Ok(None);
    };

    let digest =
        relock_tx_digest_with_sighash(old_desc, val, &psbt.unsigned_tx, sig.sighash_type)?;
    Secp256k1::verification_only()
        .verify_schnorr(&sig.signature, &Message::from_digest(digest), &cold_x)
        .map_err(|e| format!("cold re-lock signature failed verification: {e}"))?;
    Ok(Some(sig))
}

/// Finalizes a signed re-lock PSBT (unfinalized `tap_script_sigs` or already-finalized
/// `final_script_witness`), verifying both `oracle_key` and `cold_key` signatures on
/// `bond_leaf::WITHDRAW`.
pub fn finalize_relock_psbt(
    psbt: &Psbt,
    old_desc: &ExternalBondDescriptor,
) -> Result<Transaction, String> {
    if psbt.inputs.len() != 1 {
        return Err(format!("expected 1 PSBT input, got {}", psbt.inputs.len()));
    }
    let (val, leaf_script, lh, ctrl) = relock_psbt_context(psbt, old_desc)?;
    let inp = &psbt.inputs[0];
    let oracle_x = wire::xonly(&old_desc.oracle_key).ok_or("invalid old_desc oracle_key hex")?;
    let cold_x = wire::xonly(&old_desc.cold_key).ok_or("invalid old_desc cold_key hex")?;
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
            .ok_or_else(|| "re-lock PSBT missing oracle signature".to_string())?;
        let cs = inp
            .tap_script_sigs
            .get(&(cold_x, lh))
            .copied()
            .ok_or_else(|| "re-lock PSBT missing cold signature".to_string())?;
        (os, cs)
    };

    let odigest =
        relock_tx_digest_with_sighash(old_desc, val, &psbt.unsigned_tx, osig.sighash_type)?;
    secp.verify_schnorr(&osig.signature, &Message::from_digest(odigest), &oracle_x)
        .map_err(|e| format!("oracle re-lock signature invalid: {e}"))?;

    let cdigest =
        relock_tx_digest_with_sighash(old_desc, val, &psbt.unsigned_tx, csig.sighash_type)?;
    secp.verify_schnorr(&csig.signature, &Message::from_digest(cdigest), &cold_x)
        .map_err(|e| format!("cold re-lock signature invalid: {e}"))?;

    let mut tx = psbt.unsigned_tx.clone();
    complete_relock_witness(old_desc, &mut tx, &csig.to_vec(), &osig.signature.serialize())?;
    Ok(tx)
}

/// Extracts initial bond descriptor, owner, entry-bond flag, and archivist holders from history.
pub(crate) fn find_seed_bond_info(
    hist: &[Envelope],
    op: &OutPoint,
    case_oracles: &HashMap<String, String>,
    default_oracle: &str,
) -> Option<SeedBondInfo> {
    let reg = arb::registry_case();
    let mut info: Option<SeedBondInfo> = None;
    for e in hist {
        match &e.msg {
            Msg::SeatOffer {
                case_id,
                bond,
                bond_scoped,
                bond_cold,
                bond_fallback,
                bond_scoped_keys,
                bond_scoped_threshold,
                payout_spk,
                ..
            } if parse_op(bond).as_ref() == Some(op) => {
                let oracle_key = case_oracles
                    .get(case_id)
                    .cloned()
                    .filter(|k| !k.is_empty())
                    .unwrap_or_else(|| default_oracle.to_string());
                if oracle_key.is_empty() {
                    continue;
                }
                let Some(pol) = wire::bond_policy_from_fields(
                    bond_scoped,
                    bond_scoped_keys,
                    *bond_scoped_threshold,
                ) else {
                    continue;
                };
                let spk = ScriptBuf::from_hex(payout_spk).ok()?;
                let desc = RelockBondDesc {
                    scoped_keys: pol.devices.iter().map(|k| hex::encode(k.serialize())).collect(),
                    scoped_threshold: pol.threshold,
                    cold_key: bond_cold.clone(),
                    oracle_key,
                    preferred_key: String::new(),
                    fallback_height: *bond_fallback,
                };
                let is_reg = *case_id == reg;
                info.get_or_insert(SeedBondInfo {
                    owner: Some(e.sender.clone()),
                    desc,
                    payout_spk: spk,
                    is_entry_bond: is_reg,
                    holders: vec![],
                });
                if is_reg {
                    if let Some(s) = info.as_mut() {
                        s.is_entry_bond = true;
                    }
                }
            }
            Msg::Accept {
                case_id,
                bond,
                bond_scoped,
                bond_cold,
                bond_fallback,
                bond_scoped_keys,
                bond_scoped_threshold,
                payout_spk,
                ..
            } if parse_op(bond).as_ref() == Some(op) => {
                let oracle_key = case_oracles
                    .get(case_id)
                    .cloned()
                    .filter(|k| !k.is_empty())
                    .unwrap_or_else(|| default_oracle.to_string());
                if oracle_key.is_empty() {
                    continue;
                }
                let Some(pol) = wire::bond_policy_from_fields(
                    bond_scoped,
                    bond_scoped_keys,
                    *bond_scoped_threshold,
                ) else {
                    continue;
                };
                let spk = ScriptBuf::from_hex(payout_spk).ok()?;
                let desc = RelockBondDesc {
                    scoped_keys: pol.devices.iter().map(|k| hex::encode(k.serialize())).collect(),
                    scoped_threshold: pol.threshold,
                    cold_key: bond_cold.clone(),
                    oracle_key,
                    preferred_key: String::new(),
                    fallback_height: *bond_fallback,
                };
                info.get_or_insert(SeedBondInfo {
                    owner: Some(e.sender.clone()),
                    desc,
                    payout_spk: spk,
                    is_entry_bond: false,
                    holders: vec![],
                });
            }
            Msg::Forfeits {
                case_id,
                stake,
                holders,
                preferred,
                ..
            } if *case_id == reg && parse_op(stake).as_ref() == Some(op) => {
                let hx: Vec<XOnlyPublicKey> = holders.iter().filter_map(|h| wire::xonly(h)).collect();
                if let Some(s) = info.as_mut() {
                    s.is_entry_bond = true;
                    if !hx.is_empty() {
                        s.holders = hx;
                    }
                    if !preferred.is_empty() {
                        s.desc.preferred_key = preferred.clone();
                    }
                }
            }
            _ => {}
        }
    }
    info
}

/// Groups non-registry envelopes in `hist` by `case_id` in a single `O(H)` pass, preserving
/// first-seen case order and per-case envelope order.
pub(crate) fn group_cases_by_id(
    hist: &[Envelope],
    reg: &str,
) -> (Vec<String>, HashMap<String, Vec<Envelope>>) {
    let mut order = Vec::new();
    let mut map: HashMap<String, Vec<Envelope>> = HashMap::new();
    for e in hist {
        let Some(c) = e.msg.case_id() else { continue };
        if c == reg {
            continue;
        }
        if let Some(bucket) = map.get_mut(c) {
            bucket.push(e.clone());
        } else {
            order.push(c.to_string());
            map.insert(c.to_string(), vec![e.clone()]);
        }
    }
    (order, map)
}

/// Fast pre-filter before running a full `Replay`: returns `true` iff any envelope in `sub`
/// references an outpoint in `anc_set` or names `owner` as sender or seated party.
pub(crate) fn case_touches_bond_or_owner(
    sub: &[Envelope],
    anc_set: &HashSet<OutPoint>,
    owner: Option<&str>,
) -> bool {
    sub.iter().any(|e| {
        owner.is_some_and(|ow| e.sender == ow)
            || match &e.msg {
                Msg::Accept { bond, .. } | Msg::SeatOffer { bond, .. } => {
                    parse_op(bond).is_some_and(|op| anc_set.contains(&op))
                }
                Msg::Forfeits { stake, .. } => {
                    parse_op(stake).is_some_and(|op| anc_set.contains(&op))
                }
                Msg::Roster { seats, .. } | Msg::Seated { seats, .. } => {
                    owner.is_some_and(|ow| seats.iter().any(|s| s == ow))
                }
                _ => false,
            }
    })
}

/// Computes a case's close height as of `as_of` from an already-built `Replay` (no extra history clones or replays).
pub(crate) fn case_close_height_with_replay(
    sub: &[Envelope],
    a: &Alerted,
    r: &Rostered,
    rp: &Replay,
    rpc: &Rpc,
    as_of: u32,
) -> Option<u32> {
    if let Some(h) = sub.iter().find_map(|e| match &e.msg {
        Msg::Deadlock { .. } => Some(e.height),
        _ => None,
    }) {
        return Some(h);
    }
    if let Some((max_k, max_t)) = rp.tiers.iter().next_back() {
        let tier_closed = max_t
            .commit_txid
            .as_ref()
            .and_then(|t| rpc.tx_height(t))
            .is_some_and(|h| h <= as_of)
            || max_t
                .lapsed_at
                .is_some_and(|l| l + a.template.dispute_blocks <= as_of);
        if !tier_closed {
            return None;
        }
        if let Some((_, _)) = rp.final_ruling() {
            if let Some(h) = rp
                .tiers
                .values()
                .filter_map(|t| t.commit_txid.as_ref().and_then(|x| rpc.tx_height(x)))
                .filter(|h| *h <= as_of)
                .max()
            {
                return Some(h);
            }
        }
        let _ = max_k;
    }
    if let Some(h) = sub
        .iter()
        .filter_map(|e| match &e.msg {
            Msg::AttestShare { .. } => Some(e.height),
            _ => None,
        })
        .min()
    {
        return Some(h);
    }
    let mine: Vec<&Envelope> = sub.iter().collect();
    if let Some(v) = arb::attending_vote(&mine, a, r, rpc) {
        if let Some(close_f) = v.close {
            if close_f + a.template.dispute_blocks <= as_of && rp.tiers.is_empty() {
                return Some(close_f);
            }
        }
    }
    None
}

/// Computes a case's close height using pre-grouped `sub` and pre-filtered `upto`.
pub(crate) fn case_close_height_for_sub(
    sub: &[Envelope],
    upto: &[Envelope],
    rpc: &Rpc,
    as_of: u32,
) -> Option<u32> {
    if let Some(h) = sub.iter().find_map(|e| match &e.msg {
        Msg::Deadlock { .. } => Some(e.height),
        _ => None,
    }) {
        return Some(h);
    }
    let alert_env = sub.iter().find(|e| matches!(&e.msg, Msg::Alert { .. }))?;
    let a = decode_alert(alert_env, rpc)?;
    let r = arb::pinned_roster(sub, &a, rpc)?;
    let rp = Replay::build_core_with_relock(upto, &a, &r, rpc, None)?;
    case_close_height_with_replay(sub, &a, &r, &rp, rpc, as_of)
}

/// Checks if any case / alert / offer / roster backed by `ancestry` is still open at height <= `req_height`.
/// Same-block ties (`height <= req_height`) go AGAINST the re-lock.
pub(crate) fn has_open_exposure_at(
    hist: &[Envelope],
    ancestry: &[OutPoint],
    rpc: &Rpc,
    req_height: u32,
) -> bool {
    let reg = arb::registry_case();
    let anc_set: HashSet<OutPoint> = ancestry.iter().copied().collect();
    let mut touched_cases: HashMap<String, (Vec<(String, u32)>, Vec<(u32, String, u32)>)> = HashMap::new();
    for e in hist {
        if e.height > req_height {
            continue;
        }
        match &e.msg {
            Msg::Accept { case_id, bond, .. } if *case_id != reg => {
                if let Some(op) = parse_op(bond) {
                    if anc_set.contains(&op) {
                        touched_cases
                            .entry(case_id.clone())
                            .or_default()
                            .0
                            .push((e.sender.clone(), e.height));
                    }
                }
            }
            Msg::SeatOffer { case_id, tier, bond, .. } if *case_id != reg => {
                if let Some(op) = parse_op(bond) {
                    if anc_set.contains(&op) {
                        touched_cases
                            .entry(case_id.clone())
                            .or_default()
                            .1
                            .push((*tier, e.sender.clone(), e.height));
                    }
                }
            }
            Msg::Forfeits { case_id, tier, stake, .. } if *case_id != reg => {
                if let Some(op) = parse_op(stake) {
                    if anc_set.contains(&op) {
                        touched_cases
                            .entry(case_id.clone())
                            .or_default()
                            .1
                            .push((*tier, e.sender.clone(), e.height));
                    }
                }
            }
            _ => {}
        }
    }
    if touched_cases.is_empty() {
        return false;
    }
    let upto: Vec<Envelope> = hist.iter().filter(|e| e.height <= req_height).cloned().collect();
    let (_order, by_case) = group_cases_by_id(&upto, &reg);
    for (case_id, (accepts, offers)) in touched_cases {
        let sub = by_case.get(&case_id).map(Vec::as_slice).unwrap_or(&[]);
        // Check if case is closed by req_height.
        if case_close_height_for_sub(sub, &upto, rpc, req_height).is_some() {
            continue;
        }
        // Check responder accepts: open unless caller replaced them out of an already-pinned roster, or funding spent with no roster.
        for (sender, _h) in accepts {
            let excluded_cleanly = (|| -> Option<bool> {
                let alert_env = sub.iter().find(|e| matches!(&e.msg, Msg::Alert { .. }))?;
                let a = decode_alert(alert_env, rpc)?;
                if let Some(r) = arb::pinned_roster(sub, &a, rpc) {
                    let confirmed = rpc.tx_height(&r.incident_txid.to_string()).is_some_and(|h| h <= req_height);
                    return Some(confirmed && !r.seats.contains(&sender));
                }
                // Alert's funding spent without any confirmed roster (e.g. caller withdrew/refunded): case never started.
                Some(rpc.utxo(&a.funding).is_none() && rpc.tx_height(&a.funding.txid.to_string()).is_some())
            })()
            .unwrap_or(false);
            if !excluded_cleanly {
                return true;
            }
        }
        // Check open arbitration tier offers: open unless another panel without sender was seated & finalized on that tier, or tier lapsed.
        for (tier, sender, _h) in offers {
            if arb::is_review(tier) {
                continue;
            }
            let tier_passed_without_sender = sub.iter().any(|e| {
                match &e.msg {
                    Msg::Seated { tier: kt, seats, .. } if *kt == tier => !seats.contains(&sender),
                    Msg::TierCommitted { tier: kt, .. } if *kt == tier => true,
                    _ => false,
                }
            });
            if !tier_passed_without_sender {
                return true;
            }
        }
    }
    false
}

/// Validates that all pending forfeitures (closed cases in hold/review + arbitrator entry bond) across
/// `ancestry` have valid `MovedForfeit` / `entry_seizure` counterparts targeting `new_bond`.
fn verify_pending_forfeitures_moved(
    hist: &[Envelope],
    rpc: &Rpc,
    ancestry: &[OutPoint],
    owner: &str,
    new_bond: &Bond,
    new_oracle: &XOnlyPublicKey,
    new_preferred: Option<&XOnlyPublicKey>,
    req_height: u32,
    moved_forfeits: &[MovedForfeit],
    is_entry_bond: bool,
    prior_holders: &[XOnlyPublicKey],
    entry_seizure: Option<&str>,
    holders: &[Hex32],
    announced_archivists: &HashSet<String>,
) -> Result<(HashMap<(String, u32), Vec<String>>, Vec<XOnlyPublicKey>), String> {
    let reg = arb::registry_case();
    let anc_set: HashSet<OutPoint> = ancestry.iter().copied().collect();
    let mut moved_map: HashMap<(String, u32), Vec<String>> = HashMap::new();
    for mf in moved_forfeits {
        moved_map.insert((mf.case_id.clone(), mf.tier), mf.sigs.clone());
    }

    // 1. Arbitrator entry bond seizure must move on EVERY re-lock (idle OR inside hold).
    let mut active_holders = Vec::new();
    if is_entry_bond {
        let sig = entry_seizure.ok_or("arbitrator entry-bond re-lock requires moved entry_seizure signature")?;
        if holders.is_empty() {
            return Err("arbitrator entry-bond re-lock requires non-empty archivist holders".into());
        }
        if !announced_archivists.is_empty() {
            if !holders.iter().all(|h| announced_archivists.contains(h)) {
                return Err("relock entry_seizure holders must belong to known archivists".into());
            }
        } else if !prior_holders.is_empty() {
            let hx: Vec<XOnlyPublicKey> = holders.iter().filter_map(|h| wire::xonly(h)).collect();
            if hx != prior_holders {
                return Err("relock entry_seizure holders mismatch registered committee".into());
            }
        }
        for h in holders {
            active_holders.push(wire::xonly(h).ok_or("invalid holder key in relock")?);
        }
        let (_, digest) = new_bond
            .entry_seizure(new_oracle, new_preferred, &active_holders)
            .ok_or("could not build moved entry_seizure holding_tree")?;
        if !new_bond.verify_forfeit_sig(&digest, sig) {
            return Err("invalid moved entry_seizure signature on new bond".into());
        }
    }

    // 2. Closed cases in hold / review / unconfirmed forfeiture backed by any outpoint in ancestry.
    let upto: Vec<Envelope> = hist.iter().filter(|e| e.height <= req_height).cloned().collect();
    let (case_order, by_case) = group_cases_by_id(&upto, &reg);
    for c in &case_order {
        let sub = &by_case[c];
        if !case_touches_bond_or_owner(sub, &anc_set, Some(owner)) {
            continue;
        }
        let Some(alert_env) = sub.iter().find(|x| matches!(&x.msg, Msg::Alert { .. })) else {
            continue;
        };
        let Some(a) = decode_alert(alert_env, rpc) else {
            continue;
        };
        let Some(r) = arb::pinned_roster(sub, &a, rpc) else {
            continue;
        };
        // whole history up to the request: the replay filters to the case, and counts the review
        // pool from every registered arbitrator (a case's own messages alone undercount it, so a
        // drawn review would read as one that cannot be seated)
        let Some(rp) = Replay::build_core_with_relock(&upto, &a, &r, rpc, None) else {
            continue;
        };
        if anc_set.iter().any(|op| rp.bill_holds(op, req_height)) {
            return Err("entry bond still reserves review liability".into());
        }
        let Some(close_h) = case_close_height_with_replay(sub, &a, &r, &rp, rpc, req_height) else {
            continue;
        };
        let in_hold = req_height <= close_h + arb::HOLD_RETURN;
        let review_st = rp.review_state(&a, rpc);
        let review_active = rp.review_holds(&a, rpc) || matches!(review_st, arb::ReviewState::Confirmed(_));
        // No re-lock while a review of a case this stake backed is open, or while that case's review
        // draw is not yet settled (B.1): the stake would move just when a finding is most likely.
        let review_unsettled = review_active || (rp.final_ruling().is_some() && rp.review_draw(&a, rpc).is_none());
        let Some(seizure_spk) = rp.seizure_spk() else {
            continue;
        };

        // 2a. Tier 0 (responder seat backed by ancestry)
        let responder_backed = sub.iter().any(|x| {
            x.sender == owner
                && matches!(&x.msg, Msg::Accept { bond, .. } if parse_op(bond).is_some_and(|op| anc_set.contains(&op)))
        }) && r.seats.contains(&owner.to_string());
        if responder_backed && review_unsettled {
            return Err(format!("case {c}: a review is open or its draw is unsettled; re-lock after it ends"));
        }
        if responder_backed && (in_hold || review_active) {
            let fee = arb::loser_fee(&a);
            let caller_spk = arb::caller_restitution_spk(&a);
            // Check whether ANY tier-0 forfeiture of this case already confirmed on chain across ancestry.
            let old_forfeit_confirmed = ancestry.iter().any(|old_hop_op| {
                // Use old bond script/desc if needed — even simpler, check if any pre-signed penalty on old_hop_op confirmed,
                // wait: if old_hop_op is spent AND a fee/fault/noshow tx spending old_hop_op is confirmed, old_hop_op wouldn't be
                // unspent anymore! Still, check moved sigs must be present whenever the bond is inside hold or active review.
                let _ = old_hop_op;
                false
            });
            let _ = old_forfeit_confirmed;
            let ds = match caller_spk.as_ref() {
                Some(cspk) => arb::attendee_forfeit_digests_with_noshow(new_bond, new_oracle, fee, cspk, &seizure_spk),
                None => arb::attendee_forfeit_digests(new_bond, new_oracle, fee, &seizure_spk),
            };
            let sigs = moved_map
                .get(&(c.to_string(), 0))
                .ok_or_else(|| format!("missing moved tier-0 forfeiture for case {} inside hold", crate::pre(c, 8)))?;
            if sigs.len() != ds.len()
                || !ds.iter().zip(sigs.iter()).all(|(d, s)| new_bond.verify_forfeit_sig(d, s))
            {
                return Err(format!(
                    "invalid moved tier-0 forfeiture signatures for case {}",
                    crate::pre(c, 8)
                ));
            }
        }

        // 2b. Arbitration tiers 1..99 (stake backed by ancestry)
        let case_oracle = wire::xonly(&a.oracle_key).ok_or("bad case oracle key")?;
        for (tier, t) in &rp.tiers {
            if arb::is_review(*tier) || !t.seats.contains(&owner.to_string()) {
                continue;
            }
            let Some(old_stake_op) = t
                .forfeits
                .get(owner)
                .map(|(b, _)| b.op)
                .or_else(|| {
                    t.raw_forfeits
                        .iter()
                        .find(|(s, _, _, _)| s == owner)
                        .and_then(|(_, stake_s, _, _)| parse_op(stake_s))
                })
            else {
                continue;
            };
            if !anc_set.contains(&old_stake_op) {
                continue;
            }
            if let Some((old_stake_bond, _)) = t.forfeits.get(owner) {
                let (rel_tx, _) = old_stake_bond.release_tx(&case_oracle);
                if rpc.tx_height(&rel_tx.compute_txid().to_string()).is_some() {
                    continue;
                }
            }
            if review_unsettled {
                return Err(format!("case {c}: a review is open or its draw is unsettled; re-lock after it ends"));
            }
            let Some(refund_spk) = t.refund.as_ref() else {
                continue;
            };
            if in_hold || review_active {
                let fee = arb::seat_fee(a.template.arb_fee, *tier);
                let max = arb::max_step(t.momentum.get(owner).copied().unwrap_or(0.0));
                let ds = new_bond.forfeit_digests(new_oracle, fee, &seizure_spk, refund_spk, max);
                let sigs = moved_map
                    .get(&(c.to_string(), *tier))
                    .ok_or_else(|| format!("missing moved tier-{tier} forfeiture for case {} inside hold", crate::pre(c, 8)))?;
                if sigs.len() != ds.len()
                    || !ds.iter().zip(sigs.iter()).all(|(d, s)| new_bond.verify_forfeit_sig(d, s))
                {
                    return Err(format!(
                        "invalid moved tier-{tier} forfeiture signatures for case {}",
                        crate::pre(c, 8)
                    ));
                }
            }
        }
    }

    Ok((moved_map, active_holders))
}

impl RelockChain {
    /// Deterministically reconstructs every valid re-lock hop from the anchored log + chain.
    pub fn from_history(hist: &[Envelope], rpc: &Rpc, default_oracle: &str) -> Self {
        let mut chain = RelockChain::default();
        let mut case_oracles: HashMap<String, String> = HashMap::new();
        let mut announced_archivists: HashSet<String> = HashSet::new();
        for e in hist {
            match &e.msg {
                Msg::Alert { case_id, .. } => {
                    if let Some((cosign_key, _)) = alert_oracle_pair(&e.msg) {
                        case_oracles.insert(case_id.clone(), cosign_key);
                    }
                }
                Msg::Announce { role, key, .. } if role == "archivist" => {
                    announced_archivists.insert(key.clone());
                }
                _ => {}
            }
        }

        let reg = arb::registry_case();
        let mut requests: Vec<&Envelope> = hist
            .iter()
            .filter(|e| {
                matches!(
                    &e.msg,
                    Msg::RelockRequest { case_id, .. } | Msg::WithdrawalRequest { case_id, .. }
                        if *case_id == reg
                )
            })
            .collect();
        requests.sort_by_key(|e| {
            (
                e.height,
                if matches!(&e.msg, Msg::WithdrawalRequest { .. }) {
                    0u8
                } else {
                    1u8
                },
            )
        });

        let min_new_fallback_floor = crate::checkpoint_blocks();
        let cooldown = cooldown_blocks();

        for env in requests {
            if matches!(&env.msg, Msg::WithdrawalRequest { .. }) {
                match crate::withdraw::validate_anchored_withdrawal_request(
                    env,
                    hist,
                    &chain,
                    rpc,
                    &case_oracles,
                    default_oracle,
                ) {
                    Ok(op) => {
                        chain.withdrawn_at.entry(op).or_insert(env.height);
                        chain.frozen_at.entry(op).or_insert(env.height);
                    }
                    Err((maybe_op, why)) => {
                        if let Some(op) = maybe_op {
                            chain.rejected_requests.entry(op).or_default().push(why);
                        }
                    }
                }
                continue;
            }
            let Msg::RelockRequest {
                old_op: old_op_s,
                new_op: new_op_s,
                old_desc: req_old_desc,
                new_desc,
                moved_forfeits,
                entry_seizure,
                holders,
                cold_auth_sig,
                ..
            } = &env.msg
            else {
                continue;
            };
            let (Some(old_op), Some(new_op)) = (parse_op(old_op_s), parse_op(new_op_s)) else {
                continue;
            };
            if chain.withdrawn_at.contains_key(&old_op) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("old_op already frozen for withdrawal".into());
                continue;
            }
            // Rule 2: at most one valid re-lock per old_op.
            if chain.hops_by_old.contains_key(&old_op) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("old_op already re-locked".into());
                continue;
            }
            // Resolve old bond details from prior valid hop or seed registration / acceptance.
            let seed = if let Some(prev) = chain.hops_by_new.get(&old_op) {
                Some(SeedBondInfo {
                    owner: Some(prev.owner.clone()),
                    desc: prev.new_desc.clone(),
                    payout_spk: prev.payout_spk.clone(),
                    is_entry_bond: prev.is_entry_bond,
                    holders: prev.holders.clone(),
                })
            } else {
                find_seed_bond_info(hist, &old_op, &case_oracles, default_oracle).or_else(|| {
                    req_old_desc.as_ref().map(|d| SeedBondInfo {
                        owner: Some(env.sender.clone()),
                        desc: d.clone(),
                        payout_spk: ScriptBuf::new(),
                        is_entry_bond: false,
                        holders: vec![],
                    })
                })
            };
            let Some(mut seed) = seed else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("unknown old_op bond descriptor".into());
                continue;
            };
            if let Some(ref owner) = seed.owner {
                if *owner != env.sender {
                    chain
                        .rejected_requests
                        .entry(old_op)
                        .or_default()
                        .push("relock sender does not own old_op".into());
                    continue;
                }
            }
            // Require old_op confirmed on chain (and match its scriptPubKey to old_desc).
            let Some(conf_h) = rpc.tx_height(&old_op.txid.to_string()) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("old_op is not confirmed on chain".into());
                continue;
            };
            let Some((old_value_sats, old_spk)) = rpc.output(&old_op) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("old_op output missing from chain".into());
                continue;
            };
            // When old_op was registered under registry_case (whose SeatOffer has no oracle field)
            // before an oracle rotation, verify req_old_desc preserves anchored keys/fallback and
            // hashes to the exact confirmed on-chain old_spk.
            if seed.desc.script_pubkey().ok().as_ref() != Some(&old_spk) {
                if let Some(od) = req_old_desc {
                    if od.scoped_keys == seed.desc.scoped_keys
                        && od.scoped_threshold == seed.desc.scoped_threshold
                        && od.cold_key == seed.desc.cold_key
                        && od.fallback_height == seed.desc.fallback_height
                        && od.script_pubkey().ok().as_ref() == Some(&old_spk)
                    {
                        seed.desc.oracle_key = od.oracle_key.clone();
                    }
                }
            }
            let Ok(expected_old_spk) = seed.desc.script_pubkey() else {
                continue;
            };
            if old_spk != expected_old_spk {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("old_op scriptPubKey mismatch".into());
                continue;
            }
            // Rule 6: cooldown between re-locks (144 blocks), waived on pool oracle_key rotation.
            let oracle_rotated = new_desc.oracle_key != seed.desc.oracle_key;
            if !oracle_rotated && env.height < conf_h.saturating_add(cooldown) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push(format!(
                        "relock cooldown active until block {}",
                        conf_h.saturating_add(cooldown)
                    ));
                continue;
            }

            // Full ancestry up to root (op_0 .. old_op)
            let ancestry = chain.ancestry(&old_op);

            // Rule 1: refuse if any open case, alert, seat offer, or roster backed by ancestry <= req_height (ties against relock).
            if has_open_exposure_at(hist, &ancestry, rpc, env.height) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("bond still backs an open case, alert, offer, or roster".into());
                continue;
            }

            // Rule 3: canonical v3+P2A relock_tx matches new_op and passes verify_relock_tx.
            let old_ext = seed.desc.to_external_desc(old_value_sats);
            let new_ext = new_desc.to_external_desc(old_value_sats);
            let Ok(rtx) = build_relock_tx(old_op, old_value_sats, &new_ext) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("cannot build relock_tx".into());
                continue;
            };
            if OutPoint::new(rtx.compute_txid(), 0) != new_op {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock new_op does not match canonical v3+P2A txid:0".into());
                continue;
            }
            let min_fb = env.height.saturating_add(min_new_fallback_floor);
            if let Err(why) = verify_relock_tx(
                &rtx,
                &old_op,
                &old_ext,
                old_value_sats,
                &new_desc.scoped_keys,
                new_desc.scoped_threshold,
                &new_desc.oracle_key,
                new_desc.fallback_height,
                min_fb,
                true,
            ) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push(why);
                continue;
            }

            // Require valid cold-key BIP-340 signature on bond_leaf::WITHDRAW over canonical `rtx`
            // so compromised hot devices cannot freeze `old_op`, block withdrawals, or spam hops.
            let Some(cold_sig_hex) = cold_auth_sig.as_deref() else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request missing cold_auth_sig".into());
                continue;
            };
            let Ok(cold_sig_raw) = hex::decode(cold_sig_hex.trim()) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request invalid cold_auth_sig hex".into());
                continue;
            };
            let Ok(csig) = bitcoin::taproot::Signature::from_slice(&cold_sig_raw) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request invalid cold_auth_sig taproot signature".into());
                continue;
            };
            if !matches!(csig.sighash_type, TapSighashType::Default | TapSighashType::All) {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request cold_auth_sig must use Default or All sighash".into());
                continue;
            }
            let (Ok(cold_x), Ok(cdigest)) = (
                seed.desc.cold_xonly(),
                relock_tx_digest_with_sighash(&old_ext, old_value_sats, &rtx, csig.sighash_type),
            ) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request cannot verify cold_auth_sig digest".into());
                continue;
            };
            if Secp256k1::verification_only()
                .verify_schnorr(&csig.signature, &Message::from_digest(cdigest), &cold_x)
                .is_err()
            {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("relock request cold_auth_sig failed verification against old_desc.cold_key".into());
                continue;
            }

            // Rule 4 & 5: verify all pending forfeitures + entry seizure across full ancestry.
            let (Ok(new_bond), Ok(new_oracle)) = (
                new_desc.to_bond(new_op, old_value_sats, seed.payout_spk.clone()),
                new_desc.oracle_xonly(),
            ) else {
                chain
                    .rejected_requests
                    .entry(old_op)
                    .or_default()
                    .push("invalid new bond parameters".into());
                continue;
            };
            let new_preferred = match new_desc.preferred_xonly() {
                Ok(p) => p,
                Err(why) => {
                    chain
                        .rejected_requests
                        .entry(old_op)
                        .or_default()
                        .push(why);
                    continue;
                }
            };
            let (moved_map, active_holders) = match verify_pending_forfeitures_moved(
                hist,
                rpc,
                &ancestry,
                &env.sender,
                &new_bond,
                &new_oracle,
                new_preferred.as_ref(),
                env.height,
                moved_forfeits,
                seed.is_entry_bond,
                &seed.holders,
                entry_seizure.as_deref(),
                holders,
                &announced_archivists,
            ) {
                Ok(x) => x,
                Err(why) => {
                    chain
                        .rejected_requests
                        .entry(old_op)
                        .or_default()
                        .push(why);
                    continue;
                }
            };

            let hop = RelockHop {
                old_op,
                new_op,
                owner: env.sender.clone(),
                request_height: env.height,
                old_value_sats,
                old_desc: seed.desc,
                new_desc: new_desc.clone(),
                payout_spk: seed.payout_spk,
                moved_forfeits: moved_map,
                is_entry_bond: seed.is_entry_bond,
                entry_seizure: entry_seizure.clone(),
                holders: active_holders,
            };
            chain.frozen_at.insert(old_op, env.height);
            chain.bond_oracles.insert(new_op, new_oracle);
            chain.hops_by_old.insert(old_op, hop.clone());
            chain.hops_by_new.insert(new_op, hop);
        }
        chain
    }

    /// Resolves any re-locked outpoint backward to its canonical root (`op_0`).
    pub fn root_of(&self, op: &OutPoint) -> OutPoint {
        let mut cur = *op;
        let mut seen = HashSet::new();
        while let Some(hop) = self.hops_by_new.get(&cur) {
            if !seen.insert(cur) {
                break;
            }
            cur = hop.old_op;
        }
        cur
    }

    /// Returns all outpoints in `op`'s ancestry from `op` back to canonical root `op_0`.
    pub fn ancestry(&self, op: &OutPoint) -> Vec<OutPoint> {
        let mut v = vec![*op];
        let mut cur = *op;
        while let Some(hop) = self.hops_by_new.get(&cur) {
            if v.contains(&hop.old_op) {
                break;
            }
            v.push(hop.old_op);
            cur = hop.old_op;
        }
        v
    }

    /// Walks forward from `op` through every validated hop `[op, op_1, op_2, ...]`.
    pub fn descendants(&self, op: &OutPoint) -> Vec<OutPoint> {
        let mut v = vec![*op];
        let mut cur = *op;
        while let Some(hop) = self.hops_by_old.get(&cur) {
            if v.contains(&hop.new_op) {
                break;
            }
            v.push(hop.new_op);
            cur = hop.new_op;
        }
        v
    }

    /// The last output of `op`'s re-lock chain that a block created. Each one spends the one before
    /// it, so this is where the bond is or, once seized or withdrawn, where it last was. A re-lock
    /// only asked for, or only in the mempool, never counts.
    pub fn confirmed_tip(&self, op: &OutPoint, rpc: &Rpc) -> Option<OutPoint> {
        self.descendants(op).into_iter().rev().find(|o| rpc.tx_height(&o.txid.to_string()).is_some())
    }

    /// True if `old_op` was frozen by a valid anchored `RelockRequest` or `WithdrawalRequest`.
    pub fn is_frozen(&self, op: &OutPoint) -> bool {
        self.frozen_at.contains_key(op)
    }

    /// True if `op` was frozen by a valid anchored `WithdrawalRequest`.
    pub fn is_withdrawn(&self, op: &OutPoint) -> bool {
        self.withdrawn_at.contains_key(op)
    }

    /// True if `old_op` is frozen at height `h`.
    pub fn is_frozen_at(&self, op: &OutPoint, h: u32) -> bool {
        self.frozen_at.get(op).is_some_and(|fh| h >= *fh)
    }

    /// True if `op` was created as the destination of a `RelockRequest` (must wait for `conf >= 1` before seating).
    pub fn is_relock_output(&self, op: &OutPoint) -> bool {
        self.hops_by_new.contains_key(op)
    }

    /// Returns the oracle key governing `op` (`new_desc.oracle_key` if re-locked, else `default`).
    pub fn bond_oracle(&self, op: &OutPoint, default: XOnlyPublicKey) -> XOnlyPublicKey {
        self.bond_oracles.get(op).copied().unwrap_or(default)
    }

    /// Resolves all live `(Bond, oracle_key, sigs)` forfeiture candidates for a `(case_id, tier)`
    /// across `base_bond`'s re-lock chain:
    /// - Confirmed live tip candidate comes FIRST so primary penalties target the confirmed on-chain UTXO.
    /// - Both unspent `old_op` AND any unconfirmed/moved `new_op` hops remain present so dual-live
    ///   co-signing/enforcement handles both withheld and mempool-raced `relock_tx`.
    pub fn active_forfeit_candidates(
        &self,
        base_bond: &Bond,
        base_oracle: XOnlyPublicKey,
        base_sigs: &[String],
        case_id: &str,
        tier: u32,
        rpc: &Rpc,
    ) -> Vec<(Bond, XOnlyPublicKey, Vec<String>)> {
        let mut confirmed = Vec::new();
        let mut pending = Vec::new();
        let tip = self.confirmed_tip(&base_bond.op, rpc);
        for op in self.descendants(&base_bond.op) {
            let candidate = if op == base_bond.op {
                Some((base_bond.clone(), base_oracle, base_sigs.to_vec()))
            } else {
                self.hops_by_new.get(&op).and_then(|hop| {
                    let b = hop.new_desc.to_bond(hop.new_op, base_bond.value, base_bond.payout.clone()).ok()?;
                    let ok = hop.new_oracle()?;
                    let sigs = hop.moved_forfeits.get(&(case_id.to_string(), tier))?.clone();
                    Some((b, ok, sigs))
                })
            };
            if let Some((b, ok, sigs)) = candidate {
                if Some(op) == tip {
                    confirmed.push((b, ok, sigs));
                } else {
                    pending.push((b, ok, sigs));
                }
            }
        }
        confirmed.extend(pending);
        if confirmed.is_empty() {
            vec![(base_bond.clone(), base_oracle, base_sigs.to_vec())]
        } else {
            confirmed
        }
    }

    /// Whether the bond at `op` came, through re-locks the chain confirmed, from one held under
    /// `oracle` with that pool's own preferred key or none. Every such move was co-signed by the pool
    /// before it, starting with `oracle`, so the preferred key it names was checked by that pool and
    /// not only by the bond's owner.
    pub fn vouched_by(
        &self,
        op: &OutPoint,
        oracle: &XOnlyPublicKey,
        preferred: Option<&XOnlyPublicKey>,
        rpc: &Rpc,
    ) -> bool {
        let mut cur = *op;
        let mut seen = HashSet::new();
        while let Some(hop) = self.hops_by_new.get(&cur) {
            if !seen.insert(cur) || rpc.tx_height(&cur.txid.to_string()).is_none() {
                return false;
            }
            if hop.old_desc.oracle_xonly().ok().as_ref() == Some(oracle) {
                return match hop.old_desc.preferred_xonly() {
                    Ok(None) => true,
                    Ok(Some(p)) => Some(&p) == preferred,
                    Err(_) => false,
                };
            }
            cur = hop.old_op;
        }
        false
    }

    /// Resolves all live `(Bond, oracle_key, preferred_key, entry_sig, holders)` candidates for an arbitrator entry bond.
    pub fn active_entry_candidates(
        &self,
        base_bond: &Bond,
        base_oracle: XOnlyPublicKey,
        base_preferred: Option<XOnlyPublicKey>,
        base_sig: &str,
        base_holders: &[XOnlyPublicKey],
        rpc: &Rpc,
    ) -> Vec<(Bond, XOnlyPublicKey, Option<XOnlyPublicKey>, String, Vec<XOnlyPublicKey>)> {
        let mut confirmed = Vec::new();
        let mut pending = Vec::new();
        let tip = self.confirmed_tip(&base_bond.op, rpc);
        for op in self.descendants(&base_bond.op) {
            let candidate = if op == base_bond.op {
                Some((
                    base_bond.clone(),
                    base_oracle,
                    base_preferred,
                    base_sig.to_string(),
                    base_holders.to_vec(),
                ))
            } else {
                self.hops_by_new.get(&op).and_then(|hop| {
                    let b = hop.new_desc.to_bond(hop.new_op, base_bond.value, base_bond.payout.clone()).ok()?;
                    let ok = hop.new_oracle()?;
                    let pref = hop.new_preferred();
                    let sig = hop.entry_seizure.clone()?;
                    Some((b, ok, pref, sig, hop.holders.clone()))
                })
            };
            if let Some((b, ok, pref, sig, hs)) = candidate {
                if Some(op) == tip {
                    confirmed.push((b, ok, pref, sig, hs));
                } else {
                    pending.push((b, ok, pref, sig, hs));
                }
            }
        }
        confirmed.extend(pending);
        if confirmed.is_empty() {
            vec![(
                base_bond.clone(),
                base_oracle,
                base_preferred,
                base_sig.to_string(),
                base_holders.to_vec(),
            )]
        } else {
            confirmed
        }
    }
}

/// Oracle co-sign check for a bond re-lock transaction (PR #60, §B.1, §B.4):
/// - Strictly verifies `old_op` is confirmed & unspent via `rpc.confirmed_utxo` (never mempool-inclusive `utxo()`).
/// - Refuses co-signing a second conflicting tx for the same `old_op`.
/// - Verifies a matching validated `RelockHop` exists in `RelockChain::from_history` (which already
///   verified `cold_auth_sig` on `bond_leaf::WITHDRAW`).
/// - Re-runs `verify_relock_tx` directly on the candidate `tx` with `min_new_fallback`.
/// - Returns `(withdraw_leaf_digest, Msg::Relocked)` ready to log before FROST commitment.
pub fn verify_relock_cosign(
    hist: &[Envelope],
    rpc: &Rpc,
    tx: &Transaction,
    default_oracle: &str,
    already_cosigned_old_ops: &HashMap<OutPoint, Txid>,
    min_new_fallback: u32,
) -> Result<([u8; 32], Msg), String> {
    verify_relock_cosign_with_preferred(
        hist,
        rpc,
        tx,
        default_oracle,
        already_cosigned_old_ops,
        min_new_fallback,
        None,
    )
}

/// Oracle co-sign check for a bond re-lock transaction, validating any committed `preferred_key`
/// against the target pool's committed preferred co-signing key (`expected_preferred`).
pub fn verify_relock_cosign_with_preferred(
    hist: &[Envelope],
    rpc: &Rpc,
    tx: &Transaction,
    default_oracle: &str,
    already_cosigned_old_ops: &HashMap<OutPoint, Txid>,
    min_new_fallback: u32,
    expected_preferred: Option<&str>,
) -> Result<([u8; 32], Msg), String> {
    if tx.input.len() != 1 {
        return Err("re-lock tx must spend exactly one input".into());
    }
    let old_op = tx.input[0].previous_output;
    let txid = tx.compute_txid();
    let new_op = OutPoint::new(txid, 0);
    if let Some(prev_txid) = already_cosigned_old_ops.get(&old_op) {
        if *prev_txid != txid {
            return Err("oracle already co-signed another re-lock for old_op".into());
        }
    }
    let (old_out, conf) = rpc
        .confirmed_utxo(&old_op)
        .ok_or_else(|| "old_op must be confirmed and unspent on chain to co-sign re-lock".to_string())?;
    if conf == 0 {
        return Err("old_op has 0 confirmations".into());
    }
    let chain = RelockChain::from_history(hist, rpc, default_oracle);
    let hop = chain.hops_by_old.get(&old_op).ok_or_else(|| {
        chain
            .rejected_requests
            .get(&old_op)
            .and_then(|v| v.last().cloned())
            .unwrap_or_else(|| "no valid anchored RelockRequest found for old_op".to_string())
    })?;
    if hop.new_op != new_op {
        return Err("co-sign txid does not match anchored RelockRequest new_op".into());
    }
    hop.new_desc.preferred_xonly()?;
    if !hop.new_desc.preferred_key.is_empty()
        && expected_preferred != Some(hop.new_desc.preferred_key.as_str())
    {
        return Err("relock preferred_key does not match target pool's committed preferred key".into());
    }
    let old_val = old_out.value.to_sat();
    let old_ext = hop.old_desc.to_external_desc(old_val);
    if old_out.script_pubkey != old_ext.script_pubkey()? {
        return Err("on-chain old_op scriptPubKey does not match old bond descriptor".into());
    }
    // Check live open exposure up to chain tip too so nothing opened between request block and tip is missed.
    let tip = rpc.height().max(hop.request_height);
    let ancestry = chain.ancestry(&old_op);
    if has_open_exposure_at(hist, &ancestry, rpc, tip) {
        return Err("bond backed a newly opened case or alert before co-sign".into());
    }
    verify_relock_tx(
        tx,
        &old_op,
        &old_ext,
        old_val,
        &hop.new_desc.scoped_keys,
        hop.new_desc.scoped_threshold,
        default_oracle,
        hop.new_desc.fallback_height,
        min_new_fallback,
        true,
    )?;
    let digest = relock_tx_digest(&old_ext, old_val, tx)?;
    let relocked = Msg::Relocked {
        case_id: arb::registry_case(),
        old_op: old_op.to_string(),
        new_op: new_op.to_string(),
        new_desc: hop.new_desc.clone(),
        request_height: hop.request_height,
    };
    Ok((digest, relocked))
}

/// Worker-side builder for an anchored `Msg::RelockRequest` carrying all moved forfeitures
/// (and entry seizure for arbitrators) across `old_op`'s full ancestry.
///
/// Supports single-device (`1-of-1`) and multi-device (`k-of-n`) `new_desc.scoped_keys` via
/// [`prepare_relock_request_with_signers`].
#[allow(clippy::too_many_arguments)]
pub fn prepare_relock_request(
    hist: &[Envelope],
    rpc: &Rpc,
    owner: &str,
    old_op: OutPoint,
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    new_desc: &ExternalBondDescriptor,
    new_scoped_sk: &bitcoin::secp256k1::Keypair,
    cold_sk: Option<&bitcoin::secp256k1::Keypair>,
    holders_override: Option<Vec<String>>,
) -> Result<(Transaction, [u8; 32], Msg), String> {
    prepare_relock_request_with_preferred(
        hist,
        rpc,
        owner,
        old_op,
        old_desc,
        old_value_sats,
        new_desc,
        new_scoped_sk,
        cold_sk,
        holders_override,
        None,
    )
}

/// Worker-side builder for `Msg::RelockRequest` targeting a pool with an optional committed
/// `preferred_key` (B.1 two-door holding output for arbitrator entry bonds).
#[allow(clippy::too_many_arguments)]
pub fn prepare_relock_request_with_preferred(
    hist: &[Envelope],
    rpc: &Rpc,
    owner: &str,
    old_op: OutPoint,
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    new_desc: &ExternalBondDescriptor,
    new_scoped_sk: &bitcoin::secp256k1::Keypair,
    cold_sk: Option<&bitcoin::secp256k1::Keypair>,
    holders_override: Option<Vec<String>>,
    new_preferred: Option<&str>,
) -> Result<(Transaction, [u8; 32], Msg), String> {
    prepare_relock_request_with_signers_and_preferred(
        hist,
        rpc,
        owner,
        old_op,
        old_desc,
        old_value_sats,
        new_desc,
        &[new_scoped_sk],
        cold_sk,
        holders_override,
        new_preferred,
    )
}

fn sign_policy_digest(
    bond: &Bond,
    signers: &[&bitcoin::secp256k1::Keypair],
    digest: &[u8; 32],
) -> Result<String, String> {
    let pol = bond.policy();
    let mut signed = 0usize;
    let mut slots: Vec<Option<[u8; 64]>> = Vec::with_capacity(pol.devices.len());
    for dev in &pol.devices {
        if signed < pol.threshold {
            if let Some(kp) = signers.iter().find(|kp| kp.x_only_public_key().0 == *dev) {
                slots.push(Some(sign_forfeit_leaf_digest(kp, digest)));
                signed += 1;
                continue;
            }
        }
        slots.push(None);
    }
    if signed < pol.threshold {
        return Err(format!(
            "need {} scoped signers for new bond, only {signed} matched",
            pol.threshold
        ));
    }
    Ok(Bond::encode_policy_sigs(&slots))
}

/// Multi-signer builder for `Msg::RelockRequest` (for 1-of-1, 2-of-2, or k-of-n bonds).
#[allow(clippy::too_many_arguments)]
pub fn prepare_relock_request_with_signers(
    hist: &[Envelope],
    rpc: &Rpc,
    owner: &str,
    old_op: OutPoint,
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    new_desc: &ExternalBondDescriptor,
    new_scoped_sks: &[&bitcoin::secp256k1::Keypair],
    cold_sk: Option<&bitcoin::secp256k1::Keypair>,
    holders_override: Option<Vec<String>>,
) -> Result<(Transaction, [u8; 32], Msg), String> {
    prepare_relock_request_with_signers_and_preferred(
        hist,
        rpc,
        owner,
        old_op,
        old_desc,
        old_value_sats,
        new_desc,
        new_scoped_sks,
        cold_sk,
        holders_override,
        None,
    )
}

/// Multi-signer builder for `Msg::RelockRequest` carrying an optional target-pool `preferred_key`
/// so re-locked arbitrator entry bonds commit to the two-door holding output (B.1).
#[allow(clippy::too_many_arguments)]
pub fn prepare_relock_request_with_signers_and_preferred(
    hist: &[Envelope],
    rpc: &Rpc,
    owner: &str,
    old_op: OutPoint,
    old_desc: &ExternalBondDescriptor,
    old_value_sats: u64,
    new_desc: &ExternalBondDescriptor,
    new_scoped_sks: &[&bitcoin::secp256k1::Keypair],
    cold_sk: Option<&bitcoin::secp256k1::Keypair>,
    holders_override: Option<Vec<String>>,
    new_preferred: Option<&str>,
) -> Result<(Transaction, [u8; 32], Msg), String> {
    let relock_tx = build_relock_tx(old_op, old_value_sats, new_desc)?;
    let new_op = OutPoint::new(relock_tx.compute_txid(), 0);
    let mut new_wire = RelockBondDesc::from_external(new_desc);
    if let Some(p) = new_preferred {
        new_wire.preferred_key = p.to_string();
    }
    let new_pref = new_wire.preferred_xonly()?;
    let old_wire = RelockBondDesc::from_external(old_desc);
    let new_bond = new_wire.to_bond(new_op, old_value_sats, ScriptBuf::new())?;
    let new_oracle = new_wire.oracle_xonly()?;
    let reg = arb::registry_case();

    let default_oracle = &old_desc.oracle_key;
    let chain = RelockChain::from_history(hist, rpc, default_oracle);
    let ancestry = chain.ancestry(&old_op);
    let anc_set: HashSet<OutPoint> = ancestry.iter().copied().collect();

    // Determine whether this bond is a registered arbitrator entry bond + its holder committee.
    let mut is_entry = chain.hops_by_new.get(&old_op).is_some_and(|h| h.is_entry_bond);
    let mut reg_holders: Vec<String> = chain
        .hops_by_new
        .get(&old_op)
        .map(|h| h.holders.iter().map(|k| hex::encode(k.serialize())).collect())
        .unwrap_or_default();
    for e in hist {
        if e.msg.case_id() == Some(reg.as_str()) {
            match &e.msg {
                Msg::SeatOffer { bond, .. } if parse_op(bond).is_some_and(|op| anc_set.contains(&op)) => {
                    is_entry = true;
                }
                Msg::Forfeits { stake, holders, .. } if parse_op(stake).is_some_and(|op| anc_set.contains(&op)) => {
                    is_entry = true;
                    if !holders.is_empty() {
                        reg_holders = holders.clone();
                    }
                }
                _ => {}
            }
        }
    }
    if let Some(h) = holders_override {
        reg_holders = h;
    }
    let entry_seizure = if is_entry {
        let hx: Vec<XOnlyPublicKey> = reg_holders.iter().filter_map(|h| wire::xonly(h)).collect();
        let (_, digest) = new_bond
            .entry_seizure(&new_oracle, new_pref.as_ref(), &hx)
            .ok_or("cannot build entry_seizure for new bond")?;
        Some(sign_policy_digest(&new_bond, new_scoped_sks, &digest)?)
    } else {
        None
    };

    let tip = rpc.height();
    let mut moved_forfeits = Vec::new();
    let (case_order, by_case) = group_cases_by_id(hist, &reg);
    for c in &case_order {
        let sub = &by_case[c];
        if !case_touches_bond_or_owner(sub, &anc_set, Some(owner)) {
            continue;
        }
        let Some(alert_env) = sub.iter().find(|x| matches!(&x.msg, Msg::Alert { .. })) else {
            continue;
        };
        let Some(a) = decode_alert(alert_env, rpc) else {
            continue;
        };
        let Some(r) = arb::pinned_roster(sub, &a, rpc) else {
            continue;
        };
        let Some(rp) = Replay::build_core_with_relock(hist, &a, &r, rpc, None) else {
            continue;
        };
        let Some(close_h) = case_close_height_with_replay(sub, &a, &r, &rp, rpc, tip) else {
            continue;
        };
        let in_hold = tip <= close_h + arb::HOLD_RETURN;
        let review_st = rp.review_state(&a, rpc);
        let review_active = rp.review_holds(&a, rpc) || matches!(review_st, arb::ReviewState::Confirmed(_));
        if !in_hold && !review_active {
            continue;
        }
        let Some(seizure_spk) = rp.seizure_spk() else {
            continue;
        };

        let responder_backed = sub.iter().any(|x| {
            x.sender == owner
                && matches!(&x.msg, Msg::Accept { bond, .. } if parse_op(bond).is_some_and(|op| anc_set.contains(&op)))
        }) && r.seats.contains(&owner.to_string());
        if responder_backed {
            let fee = arb::loser_fee(&a);
            let ds = arb::attendee_forfeit_digests_for_case(&a, &new_bond, &new_oracle, fee, &seizure_spk);
            let sigs = ds
                .iter()
                .map(|d| sign_policy_digest(&new_bond, new_scoped_sks, d))
                .collect::<Result<Vec<_>, _>>()?;
            moved_forfeits.push(MovedForfeit {
                case_id: c.to_string(),
                tier: 0,
                sigs,
            });
        }

        let case_oracle = wire::xonly(&a.oracle_key).ok_or("bad case oracle key")?;
        for (tier, t) in &rp.tiers {
            if arb::is_review(*tier) || !t.seats.contains(&owner.to_string()) {
                continue;
            }
            let Some(old_stake_op) = t
                .forfeits
                .get(owner)
                .map(|(b, _)| b.op)
                .or_else(|| {
                    t.raw_forfeits
                        .iter()
                        .find(|(s, _, _, _)| s == owner)
                        .and_then(|(_, stake_s, _, _)| parse_op(stake_s))
                })
            else {
                continue;
            };
            if !anc_set.contains(&old_stake_op) {
                continue;
            }
            if let Some((old_stake_bond, _)) = t.forfeits.get(owner) {
                let (rel_tx, _) = old_stake_bond.release_tx(&case_oracle);
                if rpc.tx_height(&rel_tx.compute_txid().to_string()).is_some() {
                    continue;
                }
            }
            let Some(refund_spk) = t.refund.as_ref() else {
                continue;
            };
            let fee = arb::seat_fee(a.template.arb_fee, *tier);
            let max = arb::max_step(t.momentum.get(owner).copied().unwrap_or(0.0));
            let ds = new_bond.forfeit_digests(&new_oracle, fee, &seizure_spk, refund_spk, max);
            let sigs = ds
                .iter()
                .map(|d| sign_policy_digest(&new_bond, new_scoped_sks, d))
                .collect::<Result<Vec<_>, _>>()?;
            moved_forfeits.push(MovedForfeit {
                case_id: c.to_string(),
                tier: *tier,
                sigs,
            });
        }
    }

    let digest = relock_tx_digest(old_desc, old_value_sats, &relock_tx)?;
    let cold_auth_sig = cold_sk.map(|ck| hex::encode(sign_forfeit_leaf_digest(ck, &digest)));
    let msg = Msg::RelockRequest {
        case_id: reg,
        old_op: old_op.to_string(),
        new_op: new_op.to_string(),
        old_desc: Some(old_wire),
        new_desc: new_wire,
        moved_forfeits,
        entry_seizure,
        holders: reg_holders,
        cold_auth_sig,
    };
    Ok((relock_tx, digest, msg))
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitaid_core::outputs::bond_leaf;
    use bitcoin::hashes::Hash;
    use bitcoin::secp256k1::{Keypair, SecretKey};
    use bitcoin::Txid;

    fn kp(seed: u8) -> Keypair {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        Keypair::from_secret_key(&secp, &sk)
    }

    fn hx(k: &Keypair) -> String {
        hex::encode(k.x_only_public_key().0.serialize())
    }

    #[test]
    fn relock_psbt_roundtrip_and_2of2_supported() {
        let p_phone = kp(0x11);
        let p_home = kp(0x22);
        let p_cold = kp(0x33);
        let p_oracle = kp(0x44);
        let op = OutPoint::new(Txid::from_slice(&[9u8; 32]).unwrap(), 0);

        for two_of_two in [false, true] {
            let scoped_keys = if two_of_two {
                vec![hx(&p_phone), hx(&p_home)]
            } else {
                vec![hx(&p_phone)]
            };
            let old_desc = ExternalBondDescriptor {
                scoped_keys: scoped_keys.clone(),
                scoped_threshold: if two_of_two { 2 } else { 1 },
                cold_key: hx(&p_cold),
                oracle_key: hx(&p_oracle),
                fallback_height: 900_000,
                sats: 1_000_000,
                scoped_secret_hex: None,
                cold_origin: Some("[deadbeef/86'/1'/0'/2/0]".into()),
            };
            let new_desc = ExternalBondDescriptor {
                scoped_keys,
                scoped_threshold: old_desc.scoped_threshold,
                cold_key: hx(&p_cold),
                oracle_key: hx(&p_oracle),
                fallback_height: 952_560,
                sats: 1_000_000,
                scoped_secret_hex: None,
                cold_origin: old_desc.cold_origin.clone(),
            };
            let rtx = build_relock_tx(op, 1_000_000, &new_desc).unwrap();
            let mut psbt = build_relock_psbt(&old_desc, op, 1_000_000, rtx.clone(), None).unwrap();

            assert!(!psbt.inputs[0].tap_key_origins.is_empty());
            assert_eq!(psbt.inputs[0].tap_scripts.len(), 1);
            assert!(extract_cold_sig_from_relock_psbt(&psbt, &old_desc)
                .unwrap()
                .is_none());

            let tree = old_desc.build_tree().unwrap();
            let lh = TapLeafHash::from_script(&tree.scripts[bond_leaf::WITHDRAW], LeafVersion::TapScript);
            let cold_x = p_cold.x_only_public_key().0;

            // Signing with a hot scoped key into cold's slot must be rejected by extract_cold_sig_from_relock_psbt.
            let bad_digest =
                relock_tx_digest_with_sighash(&old_desc, 1_000_000, &rtx, TapSighashType::All).unwrap();
            let bad_sig = sign_forfeit_leaf_digest(&p_phone, &bad_digest);
            psbt.inputs[0].tap_script_sigs.insert(
                (cold_x, lh),
                bitcoin::taproot::Signature {
                    signature: schnorr::Signature::from_slice(&bad_sig).unwrap(),
                    sighash_type: TapSighashType::All,
                },
            );
            assert!(extract_cold_sig_from_relock_psbt(&psbt, &old_desc).is_err());

            // Valid cold signature (All sighash) + valid oracle signature (Default sighash) finalize cleanly.
            let cold_sig_bytes = sign_forfeit_leaf_digest(&p_cold, &bad_digest);
            psbt.inputs[0].tap_script_sigs.insert(
                (cold_x, lh),
                bitcoin::taproot::Signature {
                    signature: schnorr::Signature::from_slice(&cold_sig_bytes).unwrap(),
                    sighash_type: TapSighashType::All,
                },
            );
            let extracted = extract_cold_sig_from_relock_psbt(&psbt, &old_desc)
                .unwrap()
                .expect("cold signature present");
            assert_eq!(extracted.sighash_type, TapSighashType::All);

            let oracle_digest = relock_tx_digest(&old_desc, 1_000_000, &rtx).unwrap();
            let oracle_sig = sign_forfeit_leaf_digest(&p_oracle, &oracle_digest);
            attach_oracle_sig_to_relock_psbt(&mut psbt, &old_desc, &oracle_sig).unwrap();

            let finalized = finalize_relock_psbt(&psbt, &old_desc).unwrap();
            assert_eq!(finalized.compute_txid(), rtx.compute_txid());
            assert_eq!(finalized.input[0].witness.len(), 4);
            assert_eq!(
                finalized.input[0].witness[2],
                tree.scripts[bond_leaf::WITHDRAW].to_bytes()
            );

            // Re-finalizing an already-finalized PSBT (`final_script_witness`) also succeeds.
            let mut core_finalized = psbt.clone();
            core_finalized.inputs[0].tap_script_sigs.clear();
            core_finalized.inputs[0].final_script_witness = Some(finalized.input[0].witness.clone());
            assert!(extract_cold_sig_from_relock_psbt(&core_finalized, &old_desc)
                .unwrap()
                .is_some());
            assert_eq!(
                finalize_relock_psbt(&core_finalized, &old_desc)
                    .unwrap()
                    .input[0]
                    .witness,
                finalized.input[0].witness
            );
        }
    }

    #[test]
    fn fallback_status_transitions() {
        let fb = 100_000u32;
        let win = 52_560u32; // cutoff = 73_720, warn_window = 4_320
        let healthy = fallback_status(fb, 60_000, win);
        assert!(healthy.can_take_new_cases);
        assert!(!healthy.relock_recommended);
        assert_eq!(healthy.active_use_cutoff_height, 73_720);

        let warn = fallback_status(fb, 70_000, win);
        assert!(warn.can_take_new_cases);
        assert!(warn.relock_recommended);
        assert_eq!(warn.blocks_until_cutoff, 3_720);

        let expired = fallback_status(fb, 73_721, win);
        assert!(!expired.can_take_new_cases);
        assert!(expired.relock_recommended);
        assert!(expired.blocks_until_cutoff < 0);
    }

    #[test]
    fn group_cases_and_touch_prefilter_exact() {
        let k1 = Keypair::new(&Secp256k1::new(), &mut rand::thread_rng());
        let k2 = Keypair::new(&Secp256k1::new(), &mut rand::thread_rng());
        let owner_hex = hex::encode(k1.x_only_public_key().0.serialize());
        let op1: OutPoint = "1111111111111111111111111111111111111111111111111111111111111111:0"
            .parse()
            .unwrap();
        let op_other: OutPoint = "2222222222222222222222222222222222222222222222222222222222222222:1"
            .parse()
            .unwrap();
        let reg = arb::registry_case();
        let hist = vec![
            wire::verify(&wire::sign(&k2, 10, Msg::Deadlock { case_id: reg.clone() })).unwrap(),
            wire::verify(&wire::sign(&k2, 11, Msg::SeatOffer {
                case_id: "case_bond".into(),
                tier: 1,
                bond: op1.to_string(),
                bond_scoped: "aa".repeat(32),
                bond_cold: "bb".repeat(32),
                bond_fallback: 500,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: 1_000_000,
                payout_spk: "00".into(),
                twofa_sig: None,
            })).unwrap(),
            wire::verify(&wire::sign(&k1, 12, Msg::VerdictReveal {
                case_id: "case_owner".into(),
                tier: 1,
                verdict: wire::Ballot { acts: vec![], outcome_achieved: true, misuse: false, faults: vec![], q4_faults: vec![], package_ballots: vec![], disputed_items: vec![] },
                salt: "cc".repeat(32),
            })).unwrap(),
            wire::verify(&wire::sign(&k2, 13, Msg::SeatOffer {
                case_id: "case_unrelated".into(),
                tier: 1,
                bond: op_other.to_string(),
                bond_scoped: "aa".repeat(32),
                bond_cold: "bb".repeat(32),
                bond_fallback: 500,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: 1_000_000,
                payout_spk: "00".into(),
                twofa_sig: None,
            })).unwrap(),
        ];
        let (order, by_case) = group_cases_by_id(&hist, &reg);
        assert_eq!(order, vec!["case_bond", "case_owner", "case_unrelated"]);
        let anc = HashSet::from([op1]);
        assert!(case_touches_bond_or_owner(&by_case["case_bond"], &anc, Some(&owner_hex)));
        assert!(case_touches_bond_or_owner(&by_case["case_owner"], &anc, Some(&owner_hex)));
        assert!(!case_touches_bond_or_owner(&by_case["case_unrelated"], &anc, Some(&owner_hex)));
    }
}
