//! Persistent external Taproot bond descriptor & watch-only verification (Spec §2.1 / B.4).
//!
//! Eliminates the need for a Bitcoin Core RPC hot wallet in product mode:
//! - Uses `bitaid_core::outputs::bond_with` with `KeyPolicy::threshold(k, [P_phone, P_home])`
//!   via `CHECKSIGADD` (no MuSig2, no interactive nonces).
//! - Persists `bond_<name>.json` so the Taproot contract address (`bc1p...` / `bcrt1p...`) never
//!   changes across restarts while this bond exists.
//! - Exports a public Bitcoin Core miniscript descriptor (`tr(NUMS,{...})`) for unilateral
//!   365-day fallback recovery (`after(h)` + `P_cold`) without Bitaid.

use crate::chain::Rpc;
use bitaid_core::outputs::bond_with;
use bitaid_core::scripts::{nums, KeyPolicy};
use bitaid_core::tree::ScriptTree;
use bitcoin::secp256k1::{Secp256k1, XOnlyPublicKey};
use bitcoin::{Address, Network, OutPoint, ScriptBuf};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct ExternalBondDescriptor {
    /// X-only hex pubkeys for the scoped policy (e.g. `[P_phone]` or `[P_phone, P_home]`).
    pub scoped_keys: Vec<String>,
    /// Required signatures from `scoped_keys` (1 for single device, 2 for 2-of-2 phone + home).
    pub scoped_threshold: usize,
    /// User's own cold-wallet x-only hex pubkey (derived from user's xpub, never node-generated).
    pub cold_key: String,
    /// Pool Oracle co-signing x-only hex pubkey (verified against pool registration).
    pub oracle_key: String,
    /// Fixed fallback block height (e.g. creation height + 52,560 blocks ≈ 365 days).
    pub fallback_height: u32,
    /// Minimum bond value in sats (e.g. `1_000_000` = 0.01 BTC responder floor).
    pub sats: u64,
    /// Persisted scoped secret scalar hex for this responder bond (never exported in public JSON).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub scoped_secret_hex: Option<String>,
    /// Optional BIP-32 key origin prefix (e.g. `"[deadbeef/86'/1'/0'/2/0]"`) prepended to `cold_key`
    /// in `public_fallback_descriptor()` so hardware wallets recognize their own key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub cold_origin: Option<String>,
}

/// BIP-431 Pay-to-Anchor (P2A) witness v1 2-byte program `OP_1 <0x4e73>`.
pub const P2A_SCRIPT_HEX: &str = "51024e73";

/// Verifies a proposed bond re-lock transaction (PR #59 / PR #60 / §2.1 & B.1):
/// - no open case or alert still backed by this bond (`no_open_case == true`),
/// - exactly one input == `old_outpoint` with no BIP-68 relative timelock sequence,
/// - `tx.lock_time == 0`,
/// - `new_fallback_height >= min_new_fallback`,
/// - strictly v3 TRUC transaction with 2 outputs: bond output 0 + 0-sat P2A anchor output 1,
/// - output 0 value must equal `old_value_sats` exactly (neither shaved nor inflated),
/// - output 0 `script_pubkey` must rebuild to `bond_with(new_scoped, SAME cold_key, current_oracle, new_fallback_height)`.
#[allow(clippy::too_many_arguments)]
pub fn verify_relock_tx(
    tx: &bitcoin::Transaction,
    old_outpoint: &bitcoin::OutPoint,
    old_bond: &ExternalBondDescriptor,
    old_value_sats: u64,
    new_scoped_keys: &[String],
    new_scoped_threshold: usize,
    current_oracle: &str,
    new_fallback_height: u32,
    min_new_fallback: u32,
    no_open_case: bool,
) -> Result<(), String> {
    if !no_open_case {
        return Err("bond still backs an open case or alert".into());
    }
    // Exactly one input, the old bond itself. Otherwise a second bond of the same owner, co-signed
    // against this same check, could be spent alongside into one output and its value burnt as fee.
    if tx.input.len() != 1 || tx.input[0].previous_output != *old_outpoint {
        return Err("re-lock tx must spend exactly the old bond outpoint and nothing else".into());
    }
    if tx.lock_time != bitcoin::absolute::LockTime::ZERO {
        return Err("re-lock tx must have lock_time == 0".into());
    }
    if tx.input[0].sequence.is_relative_lock_time() {
        return Err("re-lock tx input sequence must not set a relative timelock".into());
    }
    if new_fallback_height < min_new_fallback {
        return Err(format!(
            "new fallback height {new_fallback_height} below minimum {min_new_fallback}"
        ));
    }
    let valid_v3_p2a = tx.version == bitcoin::transaction::Version(3)
        && tx.output.len() == 2
        && tx.output[1].value.to_sat() == 0
        && tx.output[1].script_pubkey.to_hex_string() == P2A_SCRIPT_HEX;
    if !valid_v3_p2a {
        return Err("re-lock tx must be v3 with bond output and 0-sat P2A anchor".into());
    }
    let out_sats = tx.output[0].value.to_sat();
    if out_sats != old_value_sats {
        return Err(format!(
            "re-lock output {out_sats} sats must equal old bond value {old_value_sats} sats"
        ));
    }
    let new_desc = ExternalBondDescriptor {
        scoped_keys: new_scoped_keys.to_vec(),
        scoped_threshold: new_scoped_threshold,
        cold_key: old_bond.cold_key.clone(),
        oracle_key: current_oracle.to_string(),
        fallback_height: new_fallback_height,
        sats: old_bond.sats,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let expected_spk = new_desc.script_pubkey()?;
    if tx.output[0].script_pubkey != expected_spk {
        return Err(
            "re-lock output script does not preserve cold key, current oracle, and new fallback"
                .into(),
        );
    }
    Ok(())
}

/// Builds a canonical zero-fee v3 TRUC + 0-sat P2A re-lock transaction spending `old_outpoint`
/// into `new_desc`'s Taproot bond script at `old_value_sats`.
pub fn build_relock_tx(
    old_outpoint: OutPoint,
    old_value_sats: u64,
    new_desc: &ExternalBondDescriptor,
) -> Result<bitcoin::Transaction, String> {
    let spk = new_desc.script_pubkey()?;
    Ok(bitcoin::Transaction {
        version: bitcoin::transaction::Version(3),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn {
            previous_output: old_outpoint,
            sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
            ..Default::default()
        }],
        output: vec![
            bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(old_value_sats),
                script_pubkey: spk,
            },
            bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitaid_core::scripts::p2a(),
            },
        ],
    })
}

fn parse_xonly(hex_str: &str, label: &str) -> Result<XOnlyPublicKey, String> {
    let bytes = hex::decode(hex_str.trim()).map_err(|e| format!("invalid {label} hex: {e}"))?;
    XOnlyPublicKey::from_slice(&bytes).map_err(|e| format!("invalid {label} x-only pubkey: {e}"))
}

impl ExternalBondDescriptor {
    pub fn build_tree(&self) -> Result<ScriptTree, String> {
        if self.scoped_keys.is_empty() {
            return Err("scoped_keys must not be empty".into());
        }
        if self.scoped_threshold == 0 || self.scoped_threshold > self.scoped_keys.len() {
            return Err(format!(
                "invalid scoped_threshold {} for {} key(s)",
                self.scoped_threshold,
                self.scoped_keys.len()
            ));
        }
        let mut devices = Vec::with_capacity(self.scoped_keys.len());
        for (i, k) in self.scoped_keys.iter().enumerate() {
            devices.push(parse_xonly(k, &format!("scoped_key[{i}]"))?);
        }
        let scoped = KeyPolicy::of(self.scoped_threshold, devices);
        let cold = parse_xonly(&self.cold_key, "cold_key")?;
        let oracle = parse_xonly(&self.oracle_key, "oracle_key")?;
        let secp = Secp256k1::verification_only();
        Ok(bond_with(
            &secp,
            &scoped,
            &cold,
            &oracle,
            self.fallback_height,
        ))
    }

    pub fn script_pubkey(&self) -> Result<ScriptBuf, String> {
        Ok(self.build_tree()?.script_pubkey())
    }

    pub fn address(&self, network: Network) -> Result<Address, String> {
        let spk = self.script_pubkey()?;
        Address::from_script(&spk, network)
            .map_err(|e| format!("cannot derive Taproot address: {e}"))
    }

    /// Public Bitcoin Core miniscript descriptor (public keys only — zero secrets) for unilateral
    /// fallback recovery after `fallback_height` using the user's own cold key without Bitaid.
    pub fn public_fallback_descriptor(&self) -> String {
        let nums_hex = nums().to_string();
        let scoped_expr = if self.scoped_keys.len() == 1 {
            format!("pk({})", self.scoped_keys[0].trim())
        } else {
            format!(
                "multi_a({},{})",
                self.scoped_threshold,
                self.scoped_keys
                    .iter()
                    .map(|k| k.trim())
                    .collect::<Vec<_>>()
                    .join(",")
            )
        };
        let cold_expr = match &self.cold_origin {
            Some(orig) if !orig.trim().is_empty() => {
                format!("{}{}", orig.trim(), self.cold_key.trim())
            }
            _ => self.cold_key.trim().to_string(),
        };
        let leaf_scoped_oracle = format!("and_v(v:{scoped_expr},pk({}))", self.oracle_key.trim());
        let leaf_cold_oracle = format!("and_v(v:pk({}),pk({}))", cold_expr, self.oracle_key.trim());
        let leaf_fallback = format!("and_v(v:pk({}),after({}))", cold_expr, self.fallback_height);
        format!("tr({nums_hex},{{{{{leaf_scoped_oracle},{leaf_cold_oracle}}},{leaf_fallback}}})")
    }

    /// Verifies an externally funded outpoint via watch-only `rpc.utxo_state`:
    /// must be confirmed (`conf >= 1`), unspent, match `bond_with(...)`, and carry `>= self.sats`.
    pub fn verify_outpoint(&self, rpc: &Rpc, op: &OutPoint) -> Result<u64, String> {
        let expected_spk = self.script_pubkey()?;
        let (out, conf) = match rpc.utxo_state(op) {
            Err(e) => return Err(format!("chain lookup failed: {e}")),
            Ok(None) => return Err("outpoint is spent or does not exist".into()),
            Ok(Some(x)) => x,
        };
        if conf == 0 {
            return Err("bond transaction is unconfirmed (0/1)".into());
        }
        if out.script_pubkey != expected_spk {
            return Err("outpoint script_pubkey does not match Taproot bond contract".into());
        }
        let val = out.value.to_sat();
        if val < self.sats {
            return Err(format!(
                "bond value {val} sats is below required {} sats",
                self.sats
            ));
        }
        Ok(val)
    }

    /// Verifies an externally funded outpoint via the light client (`ChainSource::verified_utxo`):
    /// confirmed, unspent, PoW + Merkle-proven, matching `bond_with(...)`, and `>= self.sats`.
    pub fn verify_outpoint_light(
        &self,
        light: &dyn crate::light_client::ChainSource,
        op: &OutPoint,
    ) -> Result<u64, String> {
        let expected_spk = self.script_pubkey()?;
        let out = light.verified_utxo(op)?;
        if out.script_pubkey != expected_spk {
            return Err("outpoint script_pubkey does not match Taproot bond contract".into());
        }
        let val = out.value.to_sat();
        if val < self.sats {
            return Err(format!(
                "bond value {val} sats is below required {} sats",
                self.sats
            ));
        }
        Ok(val)
    }

    pub fn load(secret_name: &str, fallback_path: &str) -> Result<Option<Self>, String> {
        let Some(raw) =
            crate::secrets::read(secret_name, fallback_path).map_err(|e| e.to_string())?
        else {
            return Ok(None);
        };
        serde_json::from_str::<Self>(&raw)
            .map(Some)
            .map_err(|e| format!("corrupt bond descriptor {secret_name}: {e}"))
    }

    pub fn save(&self, secret_name: &str, fallback_path: &str) -> Result<(), String> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| format!("serialize bond descriptor: {e}"))?;
        crate::secrets::write(secret_name, fallback_path, &json).map_err(|e| e.to_string())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::secp256k1::{Keypair, SecretKey};

    fn test_xonly(seed: u8) -> String {
        let secp = Secp256k1::new();
        let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
        Keypair::from_secret_key(&secp, &sk)
            .x_only_public_key()
            .0
            .to_string()
    }

    #[test]
    fn external_2of2_taproot_bond_is_deterministic_and_exports_fallback_descriptor() {
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![test_xonly(0x11), test_xonly(0x22)],
            scoped_threshold: 2,
            cold_key: test_xonly(0x33),
            oracle_key: test_xonly(0x44),
            fallback_height: 950_000,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let a1 = desc
            .address(Network::Regtest)
            .expect("regtest p2tr address");
        let a2 = desc
            .address(Network::Regtest)
            .expect("deterministic recompute");
        assert_eq!(a1, a2);
        assert!(a1.to_string().starts_with("bcrt1p"));
        assert!(desc.script_pubkey().unwrap().is_p2tr());

        let pub_desc = desc.public_fallback_descriptor();
        assert!(pub_desc.starts_with("tr("));
        assert!(pub_desc.contains("multi_a(2,"));
        assert!(pub_desc.contains("after(950000)"));
    }

    #[test]
    fn invalid_threshold_rejected() {
        let bad = ExternalBondDescriptor {
            scoped_keys: vec![test_xonly(0x11)],
            scoped_threshold: 2,
            cold_key: test_xonly(0x33),
            oracle_key: test_xonly(0x44),
            fallback_height: 100,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        assert!(bad.build_tree().is_err());
    }

    #[test]
    fn public_fallback_descriptor_includes_cold_origin_when_present() {
        let origin = "[deadbeef/86'/1'/0'/2/0]";
        let cold = test_xonly(0x33);
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![test_xonly(0x11), test_xonly(0x22)],
            scoped_threshold: 2,
            cold_key: cold.clone(),
            oracle_key: test_xonly(0x44),
            fallback_height: 950_000,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: Some(origin.into()),
        };
        let pub_desc = desc.public_fallback_descriptor();
        let expected_key = format!("pk({origin}{cold})");
        assert_eq!(
            pub_desc.matches(&expected_key).count(),
            2,
            "origin must appear in cold+oracle and fallback leaves"
        );
    }

    fn old_op() -> bitcoin::OutPoint {
        bitcoin::OutPoint {
            txid: bitcoin::Txid::from_raw_hash(bitcoin::hashes::Hash::from_byte_array([7u8; 32])),
            vout: 0,
        }
    }

    fn dummy_relock_tx(version: i32, outs: Vec<(u64, ScriptBuf)>) -> bitcoin::Transaction {
        dummy_relock_tx_in(version, vec![old_op()], outs)
    }

    fn dummy_relock_tx_in(
        version: i32,
        ins: Vec<bitcoin::OutPoint>,
        outs: Vec<(u64, ScriptBuf)>,
    ) -> bitcoin::Transaction {
        bitcoin::Transaction {
            version: bitcoin::transaction::Version(version),
            lock_time: bitcoin::absolute::LockTime::ZERO,
            input: ins
                .into_iter()
                .map(|previous_output| bitcoin::TxIn {
                    previous_output,
                    sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME,
                    ..Default::default()
                })
                .collect(),
            output: outs
                .into_iter()
                .map(|(s, spk)| bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(s),
                    script_pubkey: spk,
                })
                .collect(),
        }
    }

    #[test]
    fn relock_same_cold_key_p2a_v3_accepted_and_v2_refused() {
        let old = ExternalBondDescriptor {
            scoped_keys: vec![test_xonly(0x11), test_xonly(0x22)],
            scoped_threshold: 2,
            cold_key: test_xonly(0x33),
            oracle_key: test_xonly(0x44),
            fallback_height: 950_000,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let new_scoped = vec![test_xonly(0x55), test_xonly(0x66)];
        let new_oracle = test_xonly(0x44);
        let new_desc = ExternalBondDescriptor {
            scoped_keys: new_scoped.clone(),
            scoped_threshold: 2,
            cold_key: old.cold_key.clone(),
            oracle_key: new_oracle.clone(),
            fallback_height: 1_002_560,
            sats: old.sats,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let spk = new_desc.script_pubkey().unwrap();

        // 1-output v2 is dropped in PR #60: strictly refused.
        let tx_v2 = dummy_relock_tx(2, vec![(1_000_000, spk.clone())]);
        assert!(verify_relock_tx(
            &tx_v2,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &new_oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        // Canonical v3 + 0-sat P2A accepted (both manually built and via build_relock_tx).
        let p2a = ScriptBuf::from_hex(P2A_SCRIPT_HEX).unwrap();
        let tx_v3 = dummy_relock_tx(3, vec![(1_000_000, spk), (0, p2a)]);
        assert!(verify_relock_tx(
            &tx_v3,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &new_oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_ok());

        let built = build_relock_tx(old_op(), 1_000_000, &new_desc).unwrap();
        assert_eq!(built.compute_txid(), tx_v3.compute_txid());
        assert!(verify_relock_tx(
            &built,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &new_oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_ok());
    }

    #[test]
    fn relock_tampered_inputs_timelocks_value_and_open_case_refused() {
        let old = ExternalBondDescriptor {
            scoped_keys: vec![test_xonly(0x11), test_xonly(0x22)],
            scoped_threshold: 2,
            cold_key: test_xonly(0x33),
            oracle_key: test_xonly(0x44),
            fallback_height: 950_000,
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let new_scoped = vec![test_xonly(0x55), test_xonly(0x66)];
        let oracle = test_xonly(0x44);
        let p2a = ScriptBuf::from_hex(P2A_SCRIPT_HEX).unwrap();

        // Swapped cold key even with both device keys valid
        let swapped = ExternalBondDescriptor {
            scoped_keys: new_scoped.clone(),
            scoped_threshold: 2,
            cold_key: test_xonly(0x99),
            oracle_key: oracle.clone(),
            fallback_height: 1_002_560,
            sats: old.sats,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let tx_swap = dummy_relock_tx(
            3,
            vec![
                (1_000_000, swapped.script_pubkey().unwrap()),
                (0, p2a.clone()),
            ],
        );
        assert!(verify_relock_tx(
            &tx_swap,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        let valid = ExternalBondDescriptor {
            cold_key: old.cold_key.clone(),
            ..swapped
        };
        let valid_spk = valid.script_pubkey().unwrap();

        // Shaved value (< old_value_sats) refused
        let tx_shave = dummy_relock_tx(3, vec![(999_000, valid_spk.clone()), (0, p2a.clone())]);
        assert!(verify_relock_tx(
            &tx_shave,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        // Inflated value (> old_value_sats) refused
        let tx_inflate = dummy_relock_tx(3, vec![(1_001_000, valid_spk.clone()), (0, p2a.clone())]);
        assert!(verify_relock_tx(
            &tx_inflate,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        // Open case/alert refused even with valid v3+P2A, full value, and same cold key
        let tx_open = build_relock_tx(old_op(), 1_000_000, &valid).unwrap();
        assert!(verify_relock_tx(
            &tx_open,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            false
        )
        .is_err());

        // Non-zero lock_time refused
        let mut tx_lt = tx_open.clone();
        tx_lt.lock_time = bitcoin::absolute::LockTime::from_height(960_000).unwrap();
        assert!(verify_relock_tx(
            &tx_lt,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        // BIP-68 relative-timelock CSV sequence refused
        let mut tx_csv = tx_open.clone();
        tx_csv.input[0].sequence = bitcoin::Sequence::from_height(10);
        assert!(verify_relock_tx(
            &tx_csv,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());

        // Extra input or foreign input refused
        let other = bitcoin::OutPoint {
            vout: 1,
            ..old_op()
        };
        let tx_two = dummy_relock_tx_in(
            3,
            vec![old_op(), other],
            vec![(1_000_000, valid_spk.clone()), (0, p2a.clone())],
        );
        assert!(verify_relock_tx(
            &tx_two,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());
        let tx_wrong = dummy_relock_tx_in(3, vec![other], vec![(1_000_000, valid_spk), (0, p2a)]);
        assert!(verify_relock_tx(
            &tx_wrong,
            &old_op(),
            &old,
            1_000_000,
            &new_scoped,
            2,
            &oracle,
            1_002_560,
            1_000_000,
            true
        )
        .is_err());
    }
}
