//! Protected distribution parent/child construction and release verification (Specification §11.7.1,
//! Appendix B.1).
//!
//! When exact recipients or amounts are unknown at acceptance (or several obligations share one
//! backing input), a zero-fee v3 TRUC parent moves at most `authorized_cap` into a `protected`
//! output (returning any excess to the original script). Before the oracle releases its parent
//! signature, the one-input zero-fee v3 distribution child must be built, signed by the oracle and
//! at least a majority threshold of the committed archivists, replicated, and verified against the
//! frozen parent output. There is no claimant-only leaf and no short timeout: only the source cold
//! key recovery leaf after `cold_delay` blocks (65,535 by default).

use crate::oracle::verify_bip340;
use crate::outputs::{self, protected_leaf, PROTECTED_COLD_DELAY};
use crate::payouts::DUST;
use crate::scripts::{p2a, KeyPolicy};
use crate::tree::ScriptTree;
use crate::txbuild;
use bitcoin::absolute::LockTime;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Txid, Witness};
use std::collections::HashSet;

#[derive(Clone, Debug)]
pub struct ProtectedTemplate {
    pub archivists: KeyPolicy,
    pub oracle: XOnlyPublicKey,
    pub owner_cold: XOnlyPublicKey,
    pub cold_delay: u32,
    pub tree: ScriptTree,
}

impl ProtectedTemplate {
    /// Builds a [`ProtectedTemplate`] with the specification default `PROTECTED_COLD_DELAY` (`65,535`).
    pub fn new(
        archivists: KeyPolicy,
        oracle: XOnlyPublicKey,
        owner_cold: XOnlyPublicKey,
    ) -> Result<Self, String> {
        Self::new_with_delay(archivists, oracle, owner_cold, PROTECTED_COLD_DELAY)
    }

    /// Builds a [`ProtectedTemplate`] with an explicit relative cold recovery delay (`1..=65_535`).
    pub fn new_with_delay(
        archivists: KeyPolicy,
        oracle: XOnlyPublicKey,
        owner_cold: XOnlyPublicKey,
        cold_delay: u32,
    ) -> Result<Self, String> {
        if archivists.devices.is_empty() {
            return Err("protected template requires at least one committed archivist".into());
        }
        let mut seen = HashSet::with_capacity(archivists.devices.len());
        for k in &archivists.devices {
            if !seen.insert(*k) {
                return Err("duplicate archivist key in protected template".into());
            }
        }
        if archivists.threshold == 0 || archivists.threshold > archivists.devices.len() {
            return Err("invalid archivist threshold".into());
        }
        if !(1..=0xffff).contains(&cold_delay) {
            return Err("cold_delay must be within BIP68 block range 1..=65535".into());
        }
        let secp = Secp256k1::verification_only();
        let tree =
            outputs::protected_with_delay(&secp, &archivists, &oracle, &owner_cold, cold_delay);
        Ok(ProtectedTemplate {
            archivists,
            oracle,
            owner_cold,
            cold_delay,
            tree,
        })
    }

    pub fn script_pubkey(&self) -> ScriptBuf {
        self.tree.script_pubkey()
    }
}

/// Builds the zero-fee v3 TRUC parent transaction moving up to `authorized_cap` from `source_op`
/// into `protected_spk` (output 0), returning any leftover balance to `source_spk` (output 1), and
/// appending a zero-value P2A anchor. Rejects a zero draw ("zero draw leaves the input alone") or
/// sub-dust outputs. Returns `(parent_tx, protected_value)`.
pub fn build_parent_tx(
    source_op: OutPoint,
    source_value: u64,
    source_spk: &ScriptBuf,
    authorized_cap: u64,
    protected_spk: &ScriptBuf,
) -> Result<(Transaction, u64), String> {
    let protected_val = source_value.min(authorized_cap);
    if protected_val == 0 {
        return Err("zero draw leaves the backing input alone".into());
    }
    if protected_val < DUST {
        return Err(format!(
            "protected output {protected_val} below dust ({DUST})"
        ));
    }
    let remaining = source_value - protected_val;
    if remaining > 0 && remaining < DUST {
        return Err(format!("source change {remaining} below dust ({DUST})"));
    }
    let mut output = vec![TxOut {
        value: Amount::from_sat(protected_val),
        script_pubkey: protected_spk.clone(),
    }];
    if remaining > 0 {
        output.push(TxOut {
            value: Amount::from_sat(remaining),
            script_pubkey: source_spk.clone(),
        });
    }
    output.push(TxOut {
        value: Amount::ZERO,
        script_pubkey: p2a(),
    });
    let tx = Transaction {
        version: txbuild::VERSION,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: source_op,
            script_sig: ScriptBuf::new(),
            sequence: Sequence(0xffff_fffd),
            witness: Witness::new(),
        }],
        output,
    };
    Ok((tx, protected_val))
}

/// Builds the one-input zero-fee v3 TRUC distribution child spending ONLY `OutPoint { txid: parent_txid, vout: 0 }`,
/// paying exact `outs` (each `>= DUST`, summing to `protected_value`) plus a zero-value P2A anchor.
pub fn build_distribution_child(
    parent_txid: Txid,
    protected_value: u64,
    outs: &[(u64, ScriptBuf)],
) -> Result<Transaction, String> {
    if outs.is_empty() {
        return Err("distribution child requires at least one output".into());
    }
    let mut sum = 0u64;
    for (v, _) in outs {
        if *v < DUST {
            return Err(format!("distribution output {v} below dust ({DUST})"));
        }
        sum = sum
            .checked_add(*v)
            .ok_or_else(|| "distribution output sum overflow".to_string())?;
    }
    if sum != protected_value {
        return Err(format!(
            "distribution outputs sum to {sum}, protected output holds {protected_value}"
        ));
    }
    Ok(txbuild::payout(
        OutPoint {
            txid: parent_txid,
            vout: 0,
        },
        outs,
    ))
}

/// Tapscript sighash (BIP342, SIGHASH_DEFAULT) for the `DISTRIBUTE` leaf of `child`.
pub fn child_sighash(
    tpl: &ProtectedTemplate,
    child: &Transaction,
    protected_value: u64,
) -> [u8; 32] {
    let prev = [txbuild::txout(protected_value, tpl.script_pubkey())];
    txbuild::scriptspend_digest(
        child,
        0,
        &prev,
        &tpl.tree.scripts[protected_leaf::DISTRIBUTE],
    )
}

/// Encodes the witness on `child.input[0]` for the `DISTRIBUTE` leaf (`policy_and(archivists, oracle)`).
/// `archivist_sigs` aligns by index with `tpl.archivists.devices` (`None` encodes an empty stack item
/// when `devices.len() > 1`).
pub fn attach_distribute_witness(
    tpl: &ProtectedTemplate,
    child: &mut Transaction,
    oracle_sig: [u8; 64],
    archivist_sigs: &[Option<[u8; 64]>],
) -> Result<(), String> {
    let n = tpl.archivists.devices.len();
    if archivist_sigs.len() != n {
        return Err(format!(
            "expected {n} archivist signature slots, got {}",
            archivist_sigs.len()
        ));
    }
    if child.input.len() != 1 {
        return Err("distribution child must have exactly one input".into());
    }
    let mut items: Vec<Vec<u8>> = Vec::with_capacity(n + 3);
    items.push(oracle_sig.to_vec());
    if n == 1 {
        let sig = archivist_sigs[0].ok_or("single archivist signature missing")?;
        items.push(sig.to_vec());
    } else {
        // Witness order matches `scripts::policy_and`: [sig_b, sig_dn_or_empty, ..., sig_d1_or_empty, script, control].
        // `policy_and` uses exact OP_NUMEQUALVERIFY on `threshold`, so include at most `threshold` sigs.
        let mut given = 0usize;
        for slot in archivist_sigs.iter().rev() {
            match slot.filter(|_| given < tpl.archivists.threshold) {
                Some(s) => {
                    items.push(s.to_vec());
                    given += 1;
                }
                None => items.push(Vec::new()),
            }
        }
        if given < tpl.archivists.threshold {
            return Err(format!(
                "insufficient archivist signatures to attach: got {given}, need {}",
                tpl.archivists.threshold
            ));
        }
    }
    items.push(
        tpl.tree.scripts[protected_leaf::DISTRIBUTE]
            .as_bytes()
            .to_vec(),
    );
    items.push(tpl.tree.control(protected_leaf::DISTRIBUTE).serialize());
    child.input[0].witness = Witness::from_slice(&items);
    Ok(())
}

/// Enforces the B.1 "sign the child first" oracle release gate before the oracle signs `parent`:
/// checks replication, expected cold recovery delay, single-input v3 TRUC structure, exact output sum
/// + P2A anchor, matching leaf/control block, valid BIP340 oracle signature, and at least
/// `tpl.archivists.threshold` valid distinct archivist BIP340 signatures.
pub fn verify_child_before_parent_release(
    tpl: &ProtectedTemplate,
    parent_txid: Txid,
    protected_value: u64,
    child: &Transaction,
    replicated: bool,
    expected_cold_delay: u32,
) -> Result<(), String> {
    if !replicated {
        return Err("signed distribution child is not replicated".into());
    }
    if tpl.cold_delay != expected_cold_delay {
        return Err(format!(
            "unexpected cold recovery delay {}, expected {expected_cold_delay}",
            tpl.cold_delay
        ));
    }
    if child.version != txbuild::VERSION {
        return Err("distribution child must be v3 TRUC".into());
    }
    if child.input.len() != 1 {
        return Err(
            "distribution child must spend exactly one input (no external fee inputs)".into(),
        );
    }
    let expected_op = OutPoint {
        txid: parent_txid,
        vout: 0,
    };
    if child.input[0].previous_output != expected_op {
        return Err(
            "distribution child input does not spend parent protected output vout 0".into(),
        );
    }
    let Some(last) = child.output.last() else {
        return Err("distribution child has no outputs".into());
    };
    if last.value != Amount::ZERO || last.script_pubkey != p2a() {
        return Err("distribution child must end with a zero-value P2A anchor".into());
    }
    let payouts = &child.output[..child.output.len() - 1];
    if payouts.is_empty() {
        return Err("distribution child has no payout outputs".into());
    }
    let mut sum = 0u64;
    for o in payouts {
        let sat = o.value.to_sat();
        if sat < DUST {
            return Err(format!("distribution output {sat} below dust ({DUST})"));
        }
        sum = sum
            .checked_add(sat)
            .ok_or_else(|| "distribution sum overflow".to_string())?;
    }
    if sum != protected_value {
        return Err(format!(
            "distribution child pays {sum} sats, protected output holds {protected_value}"
        ));
    }

    let n = tpl.archivists.devices.len();
    let w = &child.input[0].witness;
    if w.len() != n + 3 {
        return Err(format!(
            "distribution witness has {} items, expected {}",
            w.len(),
            n + 3
        ));
    }
    let script_item = w.nth(n + 1).ok_or("missing witness script")?;
    if script_item != tpl.tree.scripts[protected_leaf::DISTRIBUTE].as_bytes() {
        return Err("distribution witness script does not match protected distribute leaf".into());
    }
    let ctrl_item = w.nth(n + 2).ok_or("missing witness control block")?;
    if ctrl_item
        != tpl
            .tree
            .control(protected_leaf::DISTRIBUTE)
            .serialize()
            .as_slice()
    {
        return Err("distribution witness control block mismatch".into());
    }

    let digest = child_sighash(tpl, child, protected_value);
    let oracle_sig: [u8; 64] = w
        .nth(0)
        .ok_or("missing oracle signature")?
        .try_into()
        .map_err(|_| "malformed oracle signature length".to_string())?;
    if !verify_bip340(&tpl.oracle.serialize(), &digest, &oracle_sig) {
        return Err("invalid oracle BIP340 signature on distribution child".into());
    }

    let mut valid_archivists = 0usize;
    if n == 1 {
        let sig: [u8; 64] = w
            .nth(1)
            .ok_or("missing archivist signature")?
            .try_into()
            .map_err(|_| "malformed archivist signature length".to_string())?;
        if !verify_bip340(&tpl.archivists.devices[0].serialize(), &digest, &sig) {
            return Err("invalid single archivist BIP340 signature".into());
        }
        valid_archivists = 1;
    } else {
        for (idx, pk) in tpl.archivists.devices.iter().enumerate() {
            // Item 1 corresponds to device n-1; item n corresponds to device 0.
            let wit_idx = n - idx;
            let raw = w.nth(wit_idx).ok_or("missing archivist witness slot")?;
            if raw.is_empty() {
                continue;
            }
            let sig: [u8; 64] = raw
                .try_into()
                .map_err(|_| "malformed archivist signature length".to_string())?;
            if !verify_bip340(&pk.serialize(), &digest, &sig) {
                return Err(format!("invalid archivist signature for seat {idx}"));
            }
            valid_archivists += 1;
        }
    }
    if valid_archivists != tpl.archivists.threshold {
        return Err(format!(
            "archivist signature count must equal threshold {} (OP_NUMEQUALVERIFY), got {valid_archivists}",
            tpl.archivists.threshold
        ));
    }
    Ok(())
}

/// Builds the zero-fee v3 TRUC cold recovery transaction spending `OutPoint { txid: parent_txid, vout: 0 }`
/// after `tpl.cold_delay` blocks (BIP68 relative timelock) to `recovery_spk`, returning `(tx, sighash)`.
pub fn build_cold_recovery_tx(
    tpl: &ProtectedTemplate,
    parent_txid: Txid,
    protected_value: u64,
    recovery_spk: &ScriptBuf,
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
            txbuild::txout(protected_value, recovery_spk.clone()),
            txbuild::txout(0, p2a()),
        ],
    };
    let prev = [txbuild::txout(protected_value, tpl.script_pubkey())];
    let digest =
        txbuild::scriptspend_digest(&tx, 0, &prev, &tpl.tree.scripts[protected_leaf::RECOVERY]);
    (tx, digest)
}

/// Attaches the cold recovery witness `[sig_cold, script, control]` on `tx.input[0]`.
pub fn attach_recovery_witness(tpl: &ProtectedTemplate, tx: &mut Transaction, cold_sig: [u8; 64]) {
    tx.input[0].witness = Witness::from_slice(&[
        cold_sig.to_vec(),
        tpl.tree.scripts[protected_leaf::RECOVERY]
            .as_bytes()
            .to_vec(),
        tpl.tree.control(protected_leaf::RECOVERY).serialize(),
    ]);
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::{random_scalar, sign_bip340};
    use bitcoin::hashes::Hash;
    use musig2::secp::{Scalar, G};

    fn xpk(s: &Scalar) -> XOnlyPublicKey {
        XOnlyPublicKey::from_slice(&(*s * G).serialize_xonly()).unwrap()
    }

    fn spk(b: u8) -> ScriptBuf {
        ScriptBuf::from_bytes([0x51, 0x20].into_iter().chain([b; 32]).collect())
    }

    #[test]
    fn parent_child_release_gate_and_rejections() {
        let a_secs = [random_scalar(), random_scalar(), random_scalar()];
        let arch_pks: Vec<XOnlyPublicKey> = a_secs.iter().map(xpk).collect();
        let o_sec = random_scalar();
        let c_sec = random_scalar();
        let tpl =
            ProtectedTemplate::new(KeyPolicy::of(2, arch_pks), xpk(&o_sec), xpk(&c_sec)).unwrap();

        let src_op = OutPoint {
            txid: Txid::from_slice(&[1u8; 32]).unwrap(),
            vout: 0,
        };
        let (parent, prot_val) = build_parent_tx(
            src_op,
            10_000_000,
            &spk(10),
            4_000_000,
            &tpl.script_pubkey(),
        )
        .unwrap();
        assert_eq!(prot_val, 4_000_000);
        assert_eq!(parent.output.len(), 3);
        assert_eq!(parent.output[1].value.to_sat(), 6_000_000);
        assert_eq!(parent.output[1].script_pubkey, spk(10));
        assert_eq!(parent.output[2].script_pubkey, p2a());

        // Zero draw leaves input alone.
        assert!(build_parent_tx(src_op, 10_000_000, &spk(10), 0, &tpl.script_pubkey()).is_err());

        let parent_txid = parent.compute_txid();
        let mut child = build_distribution_child(
            parent_txid,
            prot_val,
            &[(1_500_000, spk(1)), (2_500_000, spk(2))],
        )
        .unwrap();
        let digest = child_sighash(&tpl, &child, prot_val);
        let osig = sign_bip340(&o_sec, &digest);
        let asig0 = sign_bip340(&a_secs[0], &digest);
        let asig2 = sign_bip340(&a_secs[2], &digest);
        attach_distribute_witness(&tpl, &mut child, osig, &[Some(asig0), None, Some(asig2)])
            .unwrap();

        // Passes when replicated with expected 65,535 delay.
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &child,
            true,
            PROTECTED_COLD_DELAY
        )
        .is_ok());
        // Rejects missing replication.
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &child,
            false,
            PROTECTED_COLD_DELAY
        )
        .is_err());
        // Rejects unexpected cold delay.
        assert!(
            verify_child_before_parent_release(&tpl, parent_txid, prot_val, &child, true, 0)
                .is_err()
        );
        // Rejects external fee input attached to child.
        let mut bad_child = child.clone();
        bad_child.input.push(child.input[0].clone());
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &bad_child,
            true,
            PROTECTED_COLD_DELAY
        )
        .is_err());
        // Rejects insufficient archivist signatures (1 of 2 needed).
        let mut under = build_distribution_child(
            parent_txid,
            prot_val,
            &[(1_500_000, spk(1)), (2_500_000, spk(2))],
        )
        .unwrap();
        assert!(
            attach_distribute_witness(&tpl, &mut under, osig, &[Some(asig0), None, None]).is_err()
        );
        under.input[0].witness = Witness::from_slice(&[
            osig.to_vec(),
            Vec::new(),
            Vec::new(),
            asig0.to_vec(),
            tpl.tree.scripts[protected_leaf::DISTRIBUTE]
                .as_bytes()
                .to_vec(),
            tpl.tree.control(protected_leaf::DISTRIBUTE).serialize(),
        ]);
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &under,
            true,
            PROTECTED_COLD_DELAY
        )
        .is_err());

        // Passing 3-of-3 archivist signatures to `attach_distribute_witness` caps to threshold 2
        // so `OP_NUMEQUALVERIFY` succeeds; a manually over-signed 3-of-2 witness is rejected.
        let asig1 = sign_bip340(&a_secs[1], &digest);
        let mut capped = build_distribution_child(
            parent_txid,
            prot_val,
            &[(1_500_000, spk(1)), (2_500_000, spk(2))],
        )
        .unwrap();
        attach_distribute_witness(
            &tpl,
            &mut capped,
            osig,
            &[Some(asig0), Some(asig1), Some(asig2)],
        )
        .unwrap();
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &capped,
            true,
            PROTECTED_COLD_DELAY
        )
        .is_ok());
        let mut over = build_distribution_child(
            parent_txid,
            prot_val,
            &[(1_500_000, spk(1)), (2_500_000, spk(2))],
        )
        .unwrap();
        over.input[0].witness = Witness::from_slice(&[
            osig.to_vec(),
            asig2.to_vec(),
            asig1.to_vec(),
            asig0.to_vec(),
            tpl.tree.scripts[protected_leaf::DISTRIBUTE]
                .as_bytes()
                .to_vec(),
            tpl.tree.control(protected_leaf::DISTRIBUTE).serialize(),
        ]);
        assert!(verify_child_before_parent_release(
            &tpl,
            parent_txid,
            prot_val,
            &over,
            true,
            PROTECTED_COLD_DELAY
        )
        .is_err());

        // Cold recovery tx verifies BIP68 sequence and cold BIP340 signature.
        let (mut rtx, rdig) = build_cold_recovery_tx(&tpl, parent_txid, prot_val, &spk(99));
        let csig = sign_bip340(&c_sec, &rdig);
        attach_recovery_witness(&tpl, &mut rtx, csig);
        assert_eq!(rtx.input[0].sequence, Sequence::from_height(65_535));
        assert!(verify_bip340(&xpk(&c_sec).serialize(), &rdig, &csig));
    }
}
