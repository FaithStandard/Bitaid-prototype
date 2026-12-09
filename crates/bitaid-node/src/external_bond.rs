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
        Ok(bond_with(&secp, &scoped, &cold, &oracle, self.fallback_height))
    }

    pub fn script_pubkey(&self) -> Result<ScriptBuf, String> {
        Ok(self.build_tree()?.script_pubkey())
    }

    pub fn address(&self, network: Network) -> Result<Address, String> {
        let spk = self.script_pubkey()?;
        Address::from_script(&spk, network).map_err(|e| format!("cannot derive Taproot address: {e}"))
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
        let leaf_scoped_oracle = format!("and_v(v:{scoped_expr},pk({}))", self.oracle_key.trim());
        let leaf_cold_oracle = format!(
            "and_v(v:pk({}),pk({}))",
            self.cold_key.trim(),
            self.oracle_key.trim()
        );
        let leaf_fallback = format!(
            "and_v(v:pk({}),after({}))",
            self.cold_key.trim(),
            self.fallback_height
        );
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
            return Err(format!("bond value {val} sats is below required {} sats", self.sats));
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
            return Err(format!("bond value {val} sats is below required {} sats", self.sats));
        }
        Ok(val)
    }

    pub fn load(secret_name: &str, fallback_path: &str) -> Result<Option<Self>, String> {
        let Some(raw) = crate::secrets::read(secret_name, fallback_path).map_err(|e| e.to_string())? else {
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
        Keypair::from_secret_key(&secp, &sk).x_only_public_key().0.to_string()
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
        };
        let a1 = desc.address(Network::Regtest).expect("regtest p2tr address");
        let a2 = desc.address(Network::Regtest).expect("deterministic recompute");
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
        };
        assert!(bad.build_tree().is_err());
    }
}
