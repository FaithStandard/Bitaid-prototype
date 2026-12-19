//! Amounts and destinations of each ending.
//!
//! Rules (deterministic, so every signer builds byte-identical transactions):
//! * shares are `value × buckets / units`, rounded down;
//! * the rounding remainder goes to the recipient with the largest share (the first, on a tie);
//! * a share below the dust limit of a taproot output (330 sat) is merged into the largest;
//! * the good-faith share is `good_faith_pct` of the pot, split by the vector; the rest returns to the caller.
use crate::endings::{Ending, EndingKind};
use bitcoin::ScriptBuf;

pub const DUST: u64 = 330;

#[derive(Clone, Debug)]
pub struct Parties {
    pub caller: ScriptBuf,
    pub responders: Vec<ScriptBuf>,
    /// Merit weights fixed at acceptance, one per signing responder.
    pub merit: Vec<u32>,
    pub good_faith_pct: u64,
    /// Protected distribution script for split/partial claims settled after ruling (Appendix B.1).
    pub protected: ScriptBuf,
}

fn by_weights(value: u64, weights: &[u32], to: &[ScriptBuf]) -> Vec<(u64, ScriptBuf)> {
    let total: u64 = weights.iter().map(|&w| w as u64).sum();
    if total == 0 {
        // no weight to pay by (a merit vector of zeros): equal shares, never a panic
        return by_weights(value, &vec![1; to.len().max(1)], to);
    }
    let mut shares: Vec<(u64, usize)> = weights
        .iter()
        .enumerate()
        .filter(|(_, &w)| w > 0)
        .map(|(i, &w)| (value * w as u64 / total, i))
        .collect();
    let paid: u64 = shares.iter().map(|s| s.0).sum();
    // largest share, first on a tie, takes the rounding remainder
    let big = (0..shares.len())
        .max_by(|&a, &b| shares[a].0.cmp(&shares[b].0).then(b.cmp(&a)))
        .unwrap();
    shares[big].0 += value - paid;
    let big_id = shares[big].1;
    // shares below dust are merged into the largest
    let dust: u64 = shares
        .iter()
        .filter(|s| s.1 != big_id && s.0 < DUST)
        .map(|s| s.0)
        .sum();
    shares.retain(|s| s.1 == big_id || s.0 >= DUST);
    if let Some(b) = shares.iter_mut().find(|s| s.1 == big_id) {
        b.0 += dust;
    }
    shares
        .into_iter()
        .map(|(v, i)| (v, to[i].clone()))
        .collect()
}

/// Exact integer-satoshi split for `value` using integer numerators `nums` (PR #63: cooperative close
/// pays exact shares without rounding to 10%/20% payout buckets).
///
/// Uses `u128` intermediates to avoid overflow, awards largest-remainder leftover sats in canonical
/// seat order, merges sub-`DUST` shares into the largest recipient, and preserves `sum == value`.
pub fn exact_outputs(
    value: u64,
    nums: &[u64],
    _den: u64,
    to: &[ScriptBuf],
) -> Vec<(u64, ScriptBuf)> {
    if value == 0 || to.is_empty() {
        return vec![];
    }
    let eff: Vec<u64> = if nums.len() == to.len() && nums.iter().any(|&w| w > 0) {
        nums.to_vec()
    } else {
        vec![1; to.len()]
    };
    let total: u128 = eff.iter().map(|&w| w as u128).sum();
    let val = value as u128;
    let mut shares: Vec<(u64, u128, usize)> = eff
        .iter()
        .enumerate()
        .filter(|(_, &w)| w > 0)
        .map(|(i, &w)| {
            let prod = val * w as u128;
            ((prod / total) as u64, prod % total, i)
        })
        .collect();
    let paid: u64 = shares.iter().map(|s| s.0).sum();
    let mut rem = value - paid;
    let mut rem_order: Vec<usize> = (0..shares.len()).collect();
    rem_order.sort_by(|&a, &b| {
        shares[b]
            .1
            .cmp(&shares[a].1)
            .then(shares[a].2.cmp(&shares[b].2))
    });
    for idx in rem_order {
        if rem == 0 {
            break;
        }
        shares[idx].0 += 1;
        rem -= 1;
    }
    let big = (0..shares.len())
        .max_by(|&a, &b| {
            shares[a]
                .0
                .cmp(&shares[b].0)
                .then(shares[b].2.cmp(&shares[a].2))
        })
        .unwrap();
    let big_id = shares[big].2;
    let dust: u64 = shares
        .iter()
        .filter(|s| s.2 != big_id && s.0 < DUST)
        .map(|s| s.0)
        .sum();
    shares.retain(|s| s.2 == big_id || s.0 >= DUST);
    if let Some(b) = shares.iter_mut().find(|s| s.2 == big_id) {
        b.0 += dust;
    }
    shares
        .into_iter()
        .map(|(v, _, i)| (v, to[i].clone()))
        .collect()
}

/// Combines multiple pot outputs destined for the same `ScriptBuf` into one cooperative-close
/// output list, preserving first-seen script order and merging sub-`DUST` outputs into the largest.
pub fn merge_outputs(outs: Vec<(u64, ScriptBuf)>) -> Vec<(u64, ScriptBuf)> {
    let mut merged: Vec<(u64, ScriptBuf)> = Vec::new();
    for (v, s) in outs {
        if v == 0 {
            continue;
        }
        if let Some(existing) = merged.iter_mut().find(|(_, es)| es == &s) {
            existing.0 += v;
        } else {
            merged.push((v, s));
        }
    }
    if merged.len() <= 1 {
        return merged;
    }
    let big = (0..merged.len())
        .max_by(|&a, &b| merged[a].0.cmp(&merged[b].0).then(b.cmp(&a)))
        .unwrap();
    let big_spk = merged[big].1.clone();
    let dust: u64 = merged
        .iter()
        .filter(|(v, s)| s != &big_spk && *v < DUST)
        .map(|(v, _)| *v)
        .sum();
    if dust > 0 {
        merged.retain(|(v, s)| s == &big_spk || *v >= DUST);
        if let Some(b) = merged.iter_mut().find(|(_, s)| s == &big_spk) {
            b.0 += dust;
        }
    }
    merged
}

/// Outputs of `ending` for a pot holding `value` sats (excluding the anchor).
pub fn outputs(ending: &Ending, value: u64, p: &Parties) -> Vec<(u64, ScriptBuf)> {
    match &ending.kind {
        EndingKind::ToCaller => vec![(value, p.caller.clone())],
        EndingKind::SeizedByMerit => by_weights(value, &p.merit, &p.responders),
        EndingKind::SeizedToHarmed(i) => vec![(value, p.responders[*i].clone())],
        EndingKind::Split(v) => by_weights(value, v, &p.responders),
        EndingKind::GoodFaith(v) => {
            let mut paid = value * p.good_faith_pct / 100;
            // the caller's remainder, or the responders' part, too small to relay is folded into the other
            if value - paid < DUST {
                paid = value;
            } else if paid < DUST {
                paid = 0;
            }
            let mut o = if paid > 0 {
                by_weights(paid, v, &p.responders)
            } else {
                vec![]
            };
            if value - paid > 0 {
                o.push((value - paid, p.caller.clone()));
            }
            o
        }
        EndingKind::Protected => vec![(value, p.protected.clone())],
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::endings::endings;
    #[test]
    fn every_ending_pays_the_whole_pot() {
        let spk =
            |b: u8| ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect());
        let p = Parties {
            caller: spk(0),
            responders: (1..=5).map(spk).collect(),
            merit: vec![3, 1, 2, 0, 1],
            good_faith_pct: 50,
            protected: spk(99),
        };
        for v in [1_000u64, 100_001, 600_000, 9_999_999] {
            for e in endings(5) {
                let o = outputs(&e, v, &p);
                assert_eq!(o.iter().map(|x| x.0).sum::<u64>(), v, "{} {}", e.label, v);
                if v >= 100_000 {
                    assert!(o.iter().all(|x| x.0 >= DUST), "{} {}", e.label, v);
                }
            }
        }
    }

    #[test]
    fn exact_outputs_conserves_value_without_bucket_rounding() {
        let spk =
            |b: u8| ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect());
        let to = (1..=3).map(spk).collect::<Vec<_>>();
        // 3 equal seats -> 33.33% each (cannot be expressed in 10% buckets).
        let outs = exact_outputs(100_000, &[1, 1, 1], 3, &to);
        assert_eq!(outs[0].0, 33_334);
        assert_eq!(outs[1].0, 33_333);
        assert_eq!(outs[2].0, 33_333);
        assert_eq!(outs.iter().map(|x| x.0).sum::<u64>(), 100_000);
        // Combining two pots merges identical destinations without losing a sat.
        let m = merge_outputs(vec![
            (33_334, to[0].clone()),
            (50_000, to[0].clone()),
            (200, to[1].clone()),
        ]);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0], (83_534, to[0].clone()));
    }
}

/// The caller's refund address for one case (Specification B.4): the template commits an extended
/// public key, and each case pays the BIP86 taproot address at the unhardened child index taken from
/// the case id, so no refund address is ever reused and none can be redirected by a hot key.
pub fn caller_refund_spk(xpub: &bitcoin::bip32::Xpub, case_id: &[u8; 32]) -> ScriptBuf {
    let secp = bitcoin::secp256k1::Secp256k1::verification_only();
    let idx = u32::from_le_bytes([case_id[0], case_id[1], case_id[2], case_id[3]]) & 0x7fff_ffff;
    let child = xpub
        .derive_pub(
            &secp,
            &[bitcoin::bip32::ChildNumber::from_normal_idx(idx).unwrap()],
        )
        .expect("unhardened derivation");
    ScriptBuf::new_p2tr(&secp, child.to_x_only_pub(), None)
}

#[cfg(test)]
mod refund_tests {
    use super::*;
    #[test]
    fn refund_address_is_fresh_per_case_and_deterministic() {
        let secp = bitcoin::secp256k1::Secp256k1::new();
        let xpriv =
            bitcoin::bip32::Xpriv::new_master(bitcoin::Network::Regtest, &[9u8; 32]).unwrap();
        let xpub = bitcoin::bip32::Xpub::from_priv(&secp, &xpriv);
        let a = caller_refund_spk(&xpub, &crate::hashes::case_id("case A"));
        let b = caller_refund_spk(&xpub, &crate::hashes::case_id("case B"));
        assert_ne!(a, b);
        assert_eq!(
            a,
            caller_refund_spk(&xpub, &crate::hashes::case_id("case A"))
        );
    }
}
