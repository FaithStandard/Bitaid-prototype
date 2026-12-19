//! Sliced incident pots for larger offers (Specification §11.11, PR #63 / #67).
//!
//! When one slice of the bounty clears the dispute-path cost multiplier (20× for T=20 on Bitcoin,
//! 10× otherwise), `Reward` and `Bounty` each pre-sign a `fanout` transaction into `T` equal slices
//! under the same aggregate key, plus one payout per `(slice, outcome)` pair. `Deposit` retains its
//! `N + 3` routes; `cooperative_close` still settles all three pots in a single exact transaction.

use crate::endings::Pot;
use crate::hashes;
use crate::musig::{self, Signed};
use crate::oracle::{attestation_point, challenge, even};
use crate::payouts::{exact_outputs, DUST};
use crate::txbuild::{self, keyspend_digest};
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid, Witness};
use musig2::adaptor::AdaptorSignature;
use musig2::secp::{MaybeScalar, Point, Scalar, G};
use musig2::KeyAggContext;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PotLayout {
    Vector,
    Sliced(usize),
}

/// Estimated per-slice dispute-path transaction cost in sats for `T = slices` at `feerate_sat_vb`
/// (amortized fan-out + CPFP anchor spend + slice payout + CPFP anchor spend).
pub fn per_slice_dispute_cost_sats(slices: usize, feerate_sat_vb: u64) -> u64 {
    let t = slices.max(1) as u64;
    // Fan-out tx: 1 taproot keyspend input (~58 vB) + header (11 vB) + T outputs (~43*T) + P2A (13 vB)
    let fanout_vb = 82 + 43 * t;
    // Slice payout tx: 1 input (58) + header (11) + 1..2 outputs (~65 avg) + P2A (13) ≈ 147 vB
    let payout_vb = 147u64;
    let total_vb = fanout_vb + t * payout_vb;
    (total_vb * feerate_sat_vb.max(1)).div_ceil(t)
}

/// Chooses the default pot layout at registration from `bounty_sats` and `feerate_sat_vb` (§11.11):
/// tests 20 slices first (requiring 20× per-slice cost on Bitcoin or 10× on Liquid), then 10 slices
/// (10× per-slice cost), falling back to the 20% vector layout otherwise.
pub fn choose_layout(bounty_sats: u64, feerate_sat_vb: u64, on_bitcoin: bool) -> PotLayout {
    let mult_20 = if on_bitcoin { 20 } else { 10 };
    if bounty_sats / 20 >= mult_20 * per_slice_dispute_cost_sats(20, feerate_sat_vb) {
        PotLayout::Sliced(20)
    } else if bounty_sats / 10 >= 10 * per_slice_dispute_cost_sats(10, feerate_sat_vb) {
        PotLayout::Sliced(10)
    } else {
        PotLayout::Vector
    }
}

/// Pre-signed payout & fan-out route counts `(deposit, bounty, reward, refunds)` for `n_seats`
/// and `t_slices` (§11.11 / PR #67 `test_sliced_counts`), returning e.g. sum 185 at (5, 10)
/// and 355 at (5, 20).
pub fn sliced_counts(n_seats: usize, t_slices: usize) -> (usize, usize, usize, usize) {
    let deposit = n_seats + 3;
    let bounty = 1 + t_slices * (n_seats + 1);
    let reward = 1 + t_slices * (2 * n_seats + 1);
    let refunds = 5;
    (deposit, bounty, reward, refunds)
}

pub fn sliced_total_routes(n_seats: usize, t_slices: usize) -> usize {
    let (d, b, r, f) = sliced_counts(n_seats, t_slices);
    d + b + r + f
}

/// One slice's pre-signed payout outcome.
#[derive(Clone, Debug)]
pub struct SlicePayout {
    pub pot: Pot,
    pub slice: usize,
    /// `Some((seat_idx, good_faith))` for a responder payout; `None` for caller return/withhold.
    pub recipient: Option<(usize, bool)>,
    pub tx: Transaction,
    pub digest: [u8; 32],
    pub point: Point,
    pub presig: Option<AdaptorSignature>,
}

/// Pre-signed fan-out and slice payouts for one sliced pot (`Pot::Reward` or `Pot::Bounty`).
pub struct SlicedPotSet {
    pub pot: Pot,
    pub bound: [u8; 32],
    pub ctx: KeyAggContext,
    pub pot_spk: ScriptBuf,
    pub fanout_tx: Transaction,
    pub fanout_txid: Txid,
    pub payouts: Vec<SlicePayout>,
}

/// Deterministic outcome message attested by the oracle for slice `slice` of `pot`.
pub fn slice_outcome_msg(
    bound: &[u8; 32],
    set_version: u32,
    pot: Pot,
    slice: usize,
    recipient: Option<(usize, bool)>,
) -> [u8; 32] {
    let (class, extra) = match recipient {
        None => (0u8, vec![slice as u8]),
        Some((seat, false)) => (1u8, vec![slice as u8, seat as u8]),
        Some((seat, true)) => (2u8, vec![slice as u8, seat as u8]),
    };
    hashes::outcome_msg(bound, set_version, pot.index() as u8, class, &extra)
}

impl SlicedPotSet {
    /// Builds fan-out + all `T*(N+1)` (`Bounty`) or `T*(2N+1)` (`Reward`) pre-signed slice payouts,
    /// using one distinct oracle nonce point `slice_oracle_nonces[slice]` per slice (so multiple
    /// slices of the same pot can be attested safely without BIP340 nonce reuse).
    #[allow(clippy::too_many_arguments)]
    pub fn build(
        bound: [u8; 32],
        set_version: u32,
        pot: Pot,
        pot_op: OutPoint,
        pot_value: u64,
        slices: usize,
        ctx: KeyAggContext,
        caller: &ScriptBuf,
        responders: &[ScriptBuf],
        good_faith_pct: u64,
        oracle: Point,
        slice_oracle_nonces: &[Point],
    ) -> Self {
        let count = slices.max(1);
        assert_eq!(
            slice_oracle_nonces.len(),
            count,
            "one distinct oracle nonce point required per slice"
        );
        let pot_spk = musig::pot_script_pubkey(&ctx);
        let fanout_tx = txbuild::fanout(pot_op, pot_value, count, &pot_spk);
        let fanout_txid = fanout_tx.compute_txid();
        let n = count as u64;
        let each = pot_value / n;
        let rem = pot_value % n;
        let mut payouts = Vec::new();

        for slice in 0..count {
            let slice_nonce = slice_oracle_nonces[slice];
            let slice_val = if slice == 0 { each + rem } else { each };
            let slice_op = OutPoint {
                txid: fanout_txid,
                vout: slice as u32,
            };
            let slice_prev = [txbuild::txout(slice_val, pot_spk.clone())];

            // Option A: return whole slice to caller (bounty returned / reward withheld).
            {
                let tx = txbuild::payout(slice_op, &[(slice_val, caller.clone())]);
                let digest = keyspend_digest(&tx, 0, &slice_prev);
                let msg = slice_outcome_msg(&bound, set_version, pot, slice, None);
                let point = attestation_point(&slice_nonce, &oracle, &msg);
                payouts.push(SlicePayout {
                    pot,
                    slice,
                    recipient: None,
                    tx,
                    digest,
                    point,
                    presig: None,
                });
            }

            // Option B: pay slice to seat `i` in full.
            for (i, r_spk) in responders.iter().enumerate() {
                let tx = txbuild::payout(slice_op, &[(slice_val, r_spk.clone())]);
                let digest = keyspend_digest(&tx, 0, &slice_prev);
                let msg = slice_outcome_msg(&bound, set_version, pot, slice, Some((i, false)));
                let point = attestation_point(&slice_nonce, &oracle, &msg);
                payouts.push(SlicePayout {
                    pot,
                    slice,
                    recipient: Some((i, false)),
                    tx,
                    digest,
                    point,
                    presig: None,
                });
            }

            // Option C (Reward only): pay good-faith share of the slice to seat `i`, rest to caller.
            if pot == Pot::Reward {
                for (i, r_spk) in responders.iter().enumerate() {
                    let outs = exact_outputs(
                        slice_val,
                        &[good_faith_pct, 100u64.saturating_sub(good_faith_pct)],
                        100,
                        &[r_spk.clone(), caller.clone()],
                    );
                    let outs = if outs.iter().all(|(v, _)| *v >= DUST) {
                        outs
                    } else {
                        vec![(slice_val, caller.clone())]
                    };
                    let tx = txbuild::payout(slice_op, &outs);
                    let digest = keyspend_digest(&tx, 0, &slice_prev);
                    let msg = slice_outcome_msg(&bound, set_version, pot, slice, Some((i, true)));
                    let point = attestation_point(&slice_nonce, &oracle, &msg);
                    payouts.push(SlicePayout {
                        pot,
                        slice,
                        recipient: Some((i, true)),
                        tx,
                        digest,
                        point,
                        presig: None,
                    });
                }
            }
        }

        SlicedPotSet {
            pot,
            bound,
            ctx,
            pot_spk,
            fanout_tx,
            fanout_txid,
            payouts,
        }
    }

    pub fn sign_locally(&mut self, secrets: &[Scalar], pot_value: u64) {
        let fanout_d = keyspend_digest(
            &self.fanout_tx,
            0,
            &[txbuild::txout(pot_value, self.pot_spk.clone())],
        );
        if let Signed::Complete(sig) = musig::sign_locally(&self.ctx, secrets, None, &fanout_d) {
            self.fanout_tx.input[0].witness = Witness::from_slice(&[sig.to_vec()]);
        }
        for p in &mut self.payouts {
            if let Signed::Adaptor(a) =
                musig::sign_locally(&self.ctx, secrets, Some(p.point), &p.digest)
            {
                p.presig = Some(a);
            }
        }
    }

    pub fn finalize_slice(
        &self,
        slice: usize,
        recipient: Option<(usize, bool)>,
        oracle_att: Scalar,
    ) -> Option<Transaction> {
        let p = self
            .payouts
            .iter()
            .find(|p| p.slice == slice && p.recipient == recipient)?;
        let presig = p.presig?;
        let sig = musig::complete(&presig, oracle_att)?;
        let mut tx = p.tx.clone();
        tx.input[0].witness = Witness::from_slice(&[sig.to_vec()]);
        Some(tx)
    }

    pub fn attest_slice(
        &self,
        oracle_secret: Scalar,
        slice_nonce_secret: Scalar,
        set_version: u32,
        slice: usize,
        recipient: Option<(usize, bool)>,
    ) -> Result<Scalar, &'static str> {
        let msg = slice_outcome_msg(&self.bound, set_version, self.pot, slice, recipient);
        let k = even(slice_nonce_secret);
        let r = k * G;
        let x = oracle_secret * G;
        let s = MaybeScalar::from(k) + challenge(&r, &x, &msg) * oracle_secret;
        s.not_zero().map_err(|_| "zero attestation")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::oracle::random_scalar;
    use musig2::secp::G;

    #[test]
    fn route_counts_match_published_spec() {
        assert_eq!(sliced_total_routes(5, 10), 185);
        assert_eq!(sliced_total_routes(8, 10), 278);
        assert_eq!(sliced_total_routes(10, 10), 340);
        assert_eq!(sliced_total_routes(5, 20), 355);
        // Payout routes excluding the 5 refunds match "about 180 (10 slices) and about 350 (20)"
        assert_eq!(sliced_total_routes(5, 10) - 5, 180);
        assert_eq!(sliced_total_routes(5, 20) - 5, 350);
    }

    #[test]
    fn layout_selection_respects_bitcoin_and_liquid_thresholds() {
        assert_eq!(choose_layout(100_000, 10, true), PotLayout::Vector);
        assert_eq!(choose_layout(400_000, 10, true), PotLayout::Sliced(10));
        assert_eq!(choose_layout(400_000, 10, false), PotLayout::Sliced(20));
        assert_eq!(choose_layout(800_000, 10, true), PotLayout::Sliced(20));
    }

    #[test]
    fn sliced_pot_fanout_and_adaptor_payout_verify() {
        let spk =
            |b: u8| ScriptBuf::from_bytes(vec![0x51, 0x20].into_iter().chain([b; 32]).collect());
        let secrets = [random_scalar(), random_scalar(), random_scalar()];
        let signers: Vec<Point> = secrets.iter().map(|s| *s * G).collect();
        let ctx = musig::taproot_ctx(&signers);
        let mut oracle = crate::oracle::Oracle::new();
        let oracle_pk = oracle.pubkey();
        let nonces: Vec<Point> = (0..10).map(|i| oracle.announce(&format!("s{i}"))).collect();
        let op = OutPoint {
            txid: bitcoin::Txid::from_slice(&[7u8; 32]).unwrap(),
            vout: 0,
        };
        use bitcoin::hashes::Hash;
        let mut set = SlicedPotSet::build(
            [9u8; 32],
            0,
            Pot::Reward,
            op,
            1_000_000,
            10,
            ctx,
            &spk(0),
            &[spk(1), spk(2)],
            50,
            oracle_pk,
            &nonces,
        );
        // 10 * (2*2 + 1) = 50 pre-signed slice payouts
        assert_eq!(set.payouts.len(), 50);
        set.sign_locally(&secrets, 1_000_000);

        let att0 = oracle
            .attest(
                "s0",
                &slice_outcome_msg(&set.bound, 0, Pot::Reward, 0, Some((0, false))),
            )
            .unwrap();
        let tx0 = set.finalize_slice(0, Some((0, false)), att0).unwrap();
        assert_eq!(tx0.input[0].previous_output.vout, 0);
        assert_eq!(tx0.output[0].value.to_sat(), 100_000);

        let att1 = oracle
            .attest(
                "s1",
                &slice_outcome_msg(&set.bound, 0, Pot::Reward, 1, Some((1, true))),
            )
            .unwrap();
        let tx1 = set.finalize_slice(1, Some((1, true)), att1).unwrap();
        assert_eq!(tx1.input[0].previous_output.vout, 1);
        assert_eq!(tx1.output[0].value.to_sat(), 50_000);
        assert_eq!(tx1.output[1].value.to_sat(), 50_000);
    }
}
