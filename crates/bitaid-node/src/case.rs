//! The incident as every party reconstructs it from the alert and the roster, so that each builds
//! byte-identical transactions without trusting anyone else's copy.
use crate::node::{point_from, point_hex};
use crate::wire::{self, h32, Msg, Template};
use bitaid_core::hashes::tagged;
use bitaid_core::oracle::verify_bip340;
use bitaid_core::outputs;
use bitaid_core::payouts::{caller_refund_spk, Parties};
use bitaid_core::presign::{IncidentSet, IncidentTerms};
use bitaid_core::txbuild;
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{OutPoint, ScriptBuf, Transaction, Txid};
use musig2::secp::Point;
use std::str::FromStr;

/// What the wallet key signs at registration: the scoped key, the template and the funding outpoint.
pub fn registration_digest(scoped: &str, t: &Template, funding: &str) -> [u8; 32] {
    let mut b = hex::decode(scoped).unwrap_or_default();
    b.extend_from_slice(&t.hash());
    b.extend_from_slice(funding.as_bytes());
    tagged("Bitaid/registration", &b)
}

#[derive(Clone, Debug)]
pub struct Alerted {
    pub case_hex: String,
    pub case_id: [u8; 32],
    pub caller: String,
    pub cell: String,
    /// the alert's commitment to its exact location (empty if it made none)
    pub place: String,
    pub template: Template,
    pub funding: OutPoint,
    pub funding_value: u64,
    pub wallet_key: String,
    pub scoped_key: String,
    pub oracle_key: String,
    pub attest_key: String,
    pub fallback_height: u32,
}

/// The bond a responder needs to accept this case: twice the most it could capture (the reward and
/// the bounty, all to one seat), and never below `floor` (§2.3, review finding D-12).
pub fn exposure_bond(a: &Alerted, floor: u64) -> u64 {
    floor.max(2 * (a.template.pots[1] + a.template.pots[2]))
}

/// How a registration names its pool: the co-signing key, then the attestation key.
pub fn pool_id(cosign: &str, attest: &str) -> String {
    format!("{cosign}{attest}")
}

/// The commitment an alert makes to its exact location: coordinates to six decimals (about 0.1 m)
/// with a random salt, so the cell's few million possible points cannot be tried against it.
pub fn place_commitment(case: &str, lat: f64, lon: f64, salt: &str) -> String {
    hex::encode(tagged("Bitaid/place", format!("{case}|{lat:.6}|{lon:.6}|{salt}").as_bytes()))
}

impl Alerted {
    /// Checks an alert and the registration inside it. `chain_spk` is the funding output as the
    /// chain shows it (None if missing or spent).
    pub fn check(
        sender: &str,
        msg: &Msg,
        chain: impl Fn(&OutPoint) -> Option<(u64, ScriptBuf)>,
        oracle_expected: &str,
    ) -> Result<Alerted, String> {
        let Msg::Alert {
            case_id,
            cell,
            registration,
            template,
            place,
            ..
        } = msg
        else {
            return Err("not an alert".into());
        };
        let reg = wire::verify(&wire::unb64(registration).ok_or("registration encoding")?)?;
        if reg.sender != sender {
            return Err("registration is not the alerting caller's".into());
        }
        let Msg::Registration {
            funding,
            funding_value,
            wallet_key,
            scoped_key,
            oracle_key,
            attest_key,
            fallback_height,
            template: rt,
            wallet_sig,
        } = reg.msg
        else {
            return Err("not a registration".into());
        };
        if &rt != template {
            return Err("alert economics differ from the registered template".into());
        }
        rt.check()?;
        // `oracle_expected` is the pool's id: both its keys, which must be distinct (review N7: no
        // co-signing-key-only allowance; every caller passes the full id)
        if pool_id(&oracle_key, &attest_key) != oracle_expected || oracle_key == attest_key {
            return Err("registration names another oracle".into());
        }
        let d = registration_digest(&scoped_key, &rt, &funding);
        let sig: [u8; 64] = hex::decode(&wallet_sig)
            .ok()
            .and_then(|v| v.try_into().ok())
            .ok_or("sig")?;
        if !verify_bip340(&h32(&wallet_key).ok_or("wallet key")?, &d, &sig) {
            return Err("wallet signature over the registration is invalid".into());
        }
        let op = OutPoint::from_str(&funding).map_err(|e| e.to_string())?;
        let secp = Secp256k1::verification_only();
        let x = |h: &str| wire::xonly(h).ok_or("bad key");
        let tree = outputs::funding(
            &secp,
            &x(&wallet_key)?,
            &x(&scoped_key)?,
            &x(&oracle_key)?,
            fallback_height,
        );
        let (v, spk) = chain(&op).ok_or("funding output missing or spent")?;
        if spk != tree.script_pubkey() {
            return Err("funding output's script is not the registered one".into());
        }
        if bitcoin::bip32::Xpub::from_str(&rt.refund_xpub).is_err() {
            return Err("template's refund xpub does not parse".into());
        }
        let total: u64 = rt.pots.iter().sum();
        if v != total || v != funding_value {
            return Err(format!(
                "funding holds {v} sats, the template's pots sum to {total}"
            ));
        }
        Ok(Alerted {
            case_hex: case_id.clone(),
            case_id: h32(case_id).ok_or("case id")?,
            caller: sender.into(),
            cell: cell.clone(),
            place: place.clone(),
            template: rt,
            funding: op,
            funding_value: v,
            wallet_key,
            scoped_key,
            oracle_key,
            attest_key,
            fallback_height,
        })
    }

    pub fn funding_tree(&self) -> bitaid_core::tree::ScriptTree {
        let secp = Secp256k1::verification_only();
        outputs::funding(
            &secp,
            &wire::xonly(&self.wallet_key).unwrap(),
            &wire::xonly(&self.scoped_key).unwrap(),
            &wire::xonly(&self.oracle_key).unwrap(),
            self.fallback_height,
        )
    }

    /// The caller's MuSig key: its scoped key, lifted with even y (callers pick an even key).
    pub fn caller_point(&self) -> Point {
        point_from(&format!("02{}", self.scoped_key)).unwrap()
    }
}

#[derive(Clone, Debug)]
pub struct Rostered {
    pub set_version: u32,
    pub seats: Vec<String>,
    pub musig_keys: Vec<Point>,
    pub payout_spks: Vec<ScriptBuf>,
    pub oracle_nonces: [Point; 3],
    pub refund_height: u32,
    pub incident_txid: Txid,
    pub sealed_keys: Vec<String>,
    pub archivists: Vec<String>,
    /// the caller's fresh pot key for this case (None: an older roster, the scoped key)
    pub caller_musig: Option<Point>,
    /// optional per-pot slice count (`10` or `20`) with distinct oracle nonce per slice
    pub pot_slices: Option<u8>,
    pub slice_nonces_reward: Vec<Point>,
    pub slice_nonces_bounty: Vec<Point>,
}

impl Rostered {
    pub fn from_msg(m: &Msg) -> Option<Rostered> {
        let Msg::Roster {
            set_version,
            seats,
            musig_keys,
            payout_spks,
            oracle_nonces,
            refund_height,
            incident_txid,
            sealed_keys,
            archivists,
            caller_musig,
            pot_slices,
            slice_nonces_reward,
            slice_nonces_bounty,
            ..
        } = m
        else {
            return None;
        };
        let n: Vec<Point> = oracle_nonces.iter().filter_map(|s| point_from(s)).collect();
        let slice_reward = slice_nonces_reward
            .iter()
            .map(|s| point_from(s))
            .collect::<Option<Vec<Point>>>()?;
        let slice_bounty = slice_nonces_bounty
            .iter()
            .map(|s| point_from(s))
            .collect::<Option<Vec<Point>>>()?;
        Some(Rostered {
            set_version: *set_version,
            seats: seats.clone(),
            musig_keys: musig_keys.iter().filter_map(|s| point_from(s)).collect(),
            payout_spks: payout_spks
                .iter()
                .filter_map(|s| ScriptBuf::from_hex(s).ok())
                .collect(),
            oracle_nonces: [*n.first()?, *n.get(1)?, *n.get(2)?],
            refund_height: *refund_height,
            incident_txid: Txid::from_str(incident_txid).ok()?,
            sealed_keys: sealed_keys.clone(),
            archivists: archivists.clone(),
            caller_musig: point_from(caller_musig),
            pot_slices: *pot_slices,
            slice_nonces_reward: slice_reward,
            slice_nonces_bounty: slice_bounty,
        })
    }
}

/// What a responder's signed Accept committed to, as the pool reads it from the log.
#[derive(Clone, Debug)]
pub struct AcceptInfo {
    pub musig_key: String,
    pub payout_spk: String,
    pub bond: String,
    pub bond_scoped: String,
    pub bond_cold: String,
    pub bond_fallback: u32,
    pub bond_scoped_keys: Vec<String>,
    pub bond_scoped_threshold: Option<u8>,
    pub offered_packages: Vec<bitaid_core::packages::PackageCode>,
    pub twofa_sig: Option<String>,
    pub twofa_digest: Option<[u8; 32]>,
}

impl AcceptInfo {
    pub fn from_msg(m: &Msg) -> Option<Self> {
        let Msg::Accept {
            musig_key,
            payout_spk,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            offered_packages,
            twofa_sig,
            ..
        } = m
        else {
            return None;
        };
        Some(Self {
            musig_key: musig_key.clone(),
            payout_spk: payout_spk.clone(),
            bond: bond.clone(),
            bond_scoped: bond_scoped.clone(),
            bond_cold: bond_cold.clone(),
            bond_fallback: *bond_fallback,
            bond_scoped_keys: bond_scoped_keys.clone(),
            bond_scoped_threshold: *bond_scoped_threshold,
            offered_packages: offered_packages.clone(),
            twofa_sig: twofa_sig.clone(),
            twofa_digest: crate::twofa::action_digest(m),
        })
    }
}

/// A pool member's check of a roster before it confirms it, co-signs its incident or attests under it
/// (Specification §3.2): every seat accepted this case with exactly these keys and payout scripts, each
/// seat's bond is on chain with the bond script, at least `min_bond` and at least `fallback_margin`
/// blocks of its fallback left, the refund height is a full refund delay away, and the incident
/// transaction is the template's. `utxo` reads an unspent output.
#[allow(clippy::too_many_arguments)]
pub fn check_roster(
    a: &Alerted,
    r: &Rostered,
    accepts: &std::collections::HashMap<String, AcceptInfo>,
    utxo: impl Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    tip: u32,
    min_bond: u64,
    fallback_margin: u32,
    twofa_keys: &std::collections::HashMap<String, crate::twofa::TwoFaKey>,
) -> Result<(), String> {
    use std::collections::HashSet;
    let max_seats = a
        .template
        .service_offer
        .as_ref()
        .map(|o| o.max_seats.min(a.template.max_signers as usize))
        .unwrap_or(a.template.max_signers as usize);
    if r.seats.is_empty() || r.seats.len() > max_seats {
        return Err(format!("{} seats (max {max_seats})", r.seats.len()));
    }
    if r.seats.iter().collect::<HashSet<_>>().len() != r.seats.len() {
        return Err("a seat listed twice".into());
    }
    if r.musig_keys.len() != r.seats.len() || r.payout_spks.len() != r.seats.len() {
        return Err("keys or payout scripts do not match the seats".into());
    }
    // a little slack: the caller set it a few blocks ago
    if r.refund_height + 12 < tip + a.template.refund_delay {
        return Err(format!(
            "refund height {} is less than the refund delay ({}) away from block {tip}",
            r.refund_height, a.template.refund_delay
        ));
    }
    // and not much further: a refund set far out lets a caller sit on a released case (review N1)
    if r.refund_height > tip + a.template.refund_delay + 144 {
        return Err(format!(
            "refund height {} is more than a day beyond the refund delay from block {tip}",
            r.refund_height
        ));
    }
    let funded_sp1_pkgs: Option<Vec<bitaid_core::packages::PackageCode>> = a
        .template
        .service_offer
        .as_ref()
        .map(|o| o.packages.iter().filter(|p| p.split_bps > 0).map(|p| p.code).collect());
    let secp = Secp256k1::verification_only();
    let oracle = wire::xonly(&a.oracle_key).ok_or("oracle key")?;
    let mut seen_bonds: HashSet<OutPoint> = HashSet::new();
    for (i, who) in r.seats.iter().enumerate() {
        let acc = accepts
            .get(who)
            .ok_or_else(|| format!("seat {} never accepted this case", &who[..8.min(who.len())]))?;
        if let Some(ref funded) = funded_sp1_pkgs {
            if !acc.offered_packages.iter().any(|c| funded.contains(c)) {
                return Err(format!("seat {i}: offered_packages has no overlap with funded SP1 packages"));
            }
        }
        if point_hex(&r.musig_keys[i]) != acc.musig_key {
            return Err(format!("seat {i}: not the signing key it accepted with"));
        }
        if r.payout_spks[i].to_hex_string() != acc.payout_spk {
            return Err(format!("seat {i}: not the payout script it accepted with"));
        }
        if acc.bond_fallback < tip + fallback_margin {
            return Err(format!("seat {i}: its bond's fallback (block {}) is too near", acc.bond_fallback));
        }
        let op: OutPoint = acc.bond.parse().map_err(|_| format!("seat {i}: bond outpoint"))?;
        if !seen_bonds.insert(op) {
            return Err(format!("seat {i}: duplicate bond outpoint across roster seats"));
        }
        let out = utxo(&op).ok_or_else(|| format!("seat {i}: its bond is not an unspent output"))?;
        let pol = wire::bond_policy_from_fields(
            &acc.bond_scoped,
            &acc.bond_scoped_keys,
            acc.bond_scoped_threshold,
        )
        .ok_or("bond key policy")?;
        let t = bitaid_core::outputs::bond_with(
            &secp,
            &pol,
            &wire::xonly(&acc.bond_cold).ok_or("bond key")?,
            &oracle,
            acc.bond_fallback,
        );
        if out.script_pubkey != t.script_pubkey() || out.value.to_sat() < min_bond {
            return Err(format!("seat {i}: not a bond of at least {min_bond} sats"));
        }
        if let Some(twofa_key) = twofa_keys.get(who) {
            let valid = acc
                .twofa_sig
                .as_deref()
                .zip(acc.twofa_digest)
                .is_some_and(|(sig, d)| crate::twofa::verify_accept_sig(twofa_key, &a.case_hex, &d, sig));
            if !valid {
                return Err(format!("seat {i}: missing or invalid 2FA signature"));
            }
        }
    }
    if r.pot_slices.is_some()
        || !r.slice_nonces_reward.is_empty()
        || !r.slice_nonces_bounty.is_empty()
    {
        let slices = r.pot_slices.ok_or("slice nonces provided without pot_slices")?;
        if slices != 10 && slices != 20 {
            return Err(format!("invalid pot_slices {slices}; must be 10 or 20"));
        }
        let want_reward = if a.template.pots[bitaid_core::endings::Pot::Reward.index()] > 0 {
            slices as usize
        } else {
            0
        };
        let want_bounty = if a.template.pots[bitaid_core::endings::Pot::Bounty.index()] > 0 {
            slices as usize
        } else {
            0
        };
        if r.slice_nonces_reward.len() != want_reward {
            return Err(format!(
                "reward slice nonces count {} != expected {want_reward}",
                r.slice_nonces_reward.len()
            ));
        }
        if r.slice_nonces_bounty.len() != want_bounty {
            return Err(format!(
                "bounty slice nonces count {} != expected {want_bounty}",
                r.slice_nonces_bounty.len()
            ));
        }
        let mut seen: HashSet<[u8; 33]> = HashSet::new();
        for p in r
            .oracle_nonces
            .iter()
            .chain(&r.slice_nonces_reward)
            .chain(&r.slice_nonces_bounty)
        {
            if !seen.insert(p.serialize()) {
                return Err("duplicate oracle nonce across pot or slice outcomes".into());
            }
        }
    }
    if incident_tx(a, r).compute_txid() != r.incident_txid {
        return Err("not the template's incident transaction".into());
    }
    Ok(())
}

/// The set-bound case id of this roster's outcome messages (Specification B.2).
pub fn bound_id(a: &Alerted, r: &Rostered) -> [u8; 32] {
    bitaid_core::presign::set_bound_id(&terms(a, r), &r.incident_txid)
}

/// The signers in order: the caller's scoped key, then the seats.
pub fn signers(a: &Alerted, r: &Rostered) -> Vec<Point> {
    let mut v = vec![r.caller_musig.unwrap_or_else(|| a.caller_point())];
    v.extend(r.musig_keys.iter().copied());
    v
}

/// The parties' aggregate key (the caller's pot key and every seat's, MuSig2, untweaked): the
/// seizure output's fallback after a year pays them together, not an archivist (review finding 12).
pub fn parties_key(a: &Alerted, r: &Rostered) -> bitcoin::XOnlyPublicKey {
    let ctx = musig2::KeyAggContext::new(signers(a, r)).expect("valid key set");
    let p: Point = ctx.aggregated_pubkey();
    bitcoin::XOnlyPublicKey::from_slice(&p.serialize_xonly()).expect("x-only")
}

/// The parties' keys one by one (x-only), for the seizure output's pool leaf: the pool with a
/// majority of them (§12, B.1).
pub fn party_keys(a: &Alerted, r: &Rostered) -> Vec<bitcoin::XOnlyPublicKey> {
    signers(a, r)
        .iter()
        .filter_map(|p| bitcoin::XOnlyPublicKey::from_slice(&p.serialize_xonly()).ok())
        .collect()
}

pub fn pot_spk(a: &Alerted, r: &Rostered) -> ScriptBuf {
    bitaid_core::musig::pot_script_pubkey(&bitaid_core::musig::taproot_ctx(&signers(a, r)))
}

/// The incident transaction the funding output's accept leaf will spend into.
/// Its last output records the case (ledger `INCIDENT`): the pool's signature on this transaction is
/// what shows every node, from the chain alone, that the case exists.
pub fn incident_tx(a: &Alerted, r: &Rostered) -> Transaction {
    let mut t = txbuild::incident(a.funding, &a.template.pots, &pot_spk(a, r));
    let rec = bitcoin::script::PushBytesBuf::try_from(crate::ledger::incident_record(&a.case_id)).expect("37 bytes");
    t.output.push(bitcoin::TxOut { value: bitcoin::Amount::ZERO, script_pubkey: ScriptBuf::new_op_return(&rec) });
    t
}

/// Protected distribution template for this case (Appendix B.1 / §11.7.1): oracle threshold + majority
/// of committed archivists, or caller's cold key (`wallet_key`) after `PROTECTED_COLD_DELAY` blocks.
pub fn protected_template(
    a: &Alerted,
    r: &Rostered,
) -> Option<bitaid_core::protected::ProtectedTemplate> {
    let mut ks: Vec<bitcoin::XOnlyPublicKey> = r
        .archivists
        .iter()
        .filter_map(|x| wire::xonly(x))
        .collect();
    ks.sort();
    ks.dedup();
    if ks.is_empty() {
        return None;
    }
    let pol = bitaid_core::scripts::KeyPolicy::of(ks.len() / 2 + 1, ks);
    let oracle = wire::xonly(&a.oracle_key)?;
    let wallet = wire::xonly(&a.wallet_key)?;
    bitaid_core::protected::ProtectedTemplate::new(pol, oracle, wallet).ok()
}

/// Protected distribution output for this case (Appendix B.1 / §11.7.1): oracle threshold + majority
/// of committed archivists, or caller's cold key (`wallet_key`) after `PROTECTED_COLD_DELAY` blocks.
pub fn protected_tree(
    a: &Alerted,
    r: &Rostered,
) -> Option<(bitaid_core::tree::ScriptTree, bitaid_core::scripts::KeyPolicy)> {
    protected_template(a, r).map(|t| (t.tree, t.archivists))
}

#[derive(Clone, Debug)]
pub struct ProtectedChildPlan {
    pub pot: bitaid_core::endings::Pot,
    pub pot_val: u64,
    pub parent_txid: bitcoin::Txid,
    pub tpl: bitaid_core::protected::ProtectedTemplate,
    pub outs: Vec<(u64, ScriptBuf)>,
    pub child: Transaction,
    pub child_txid: bitcoin::Txid,
    pub digest: [u8; 32],
}

/// Builds deterministic protected distribution child plans for every `EndingKind::Protected` pot
/// in `ends` using exact integer-satoshi shares from `exact`.
pub fn protected_child_plans(
    a: &Alerted,
    r: &Rostered,
    ends: &[bitaid_core::endings::Ending],
    exact: &crate::settle::ExactSettlement,
) -> Result<Vec<ProtectedChildPlan>, String> {
    use bitaid_core::endings::{EndingKind, Pot};
    if !ends.iter().any(|e| e.kind == EndingKind::Protected) {
        return Ok(vec![]);
    }
    let tpl = protected_template(a, r).ok_or("case has no valid protected template")?;
    let set = build_set(a, r);
    let mut plans = Vec::new();
    for e in ends {
        if e.kind != EndingKind::Protected {
            continue;
        }
        let pot = e.pot;
        let pot_val = a.template.pots[pot.index()];
        let parent_tx = &set
            .find(pot, &e.label)
            .ok_or("missing protected parent in set")?
            .tx;
        if !parent_tx
            .output
            .first()
            .is_some_and(|o| o.value.to_sat() == pot_val && o.script_pubkey == tpl.script_pubkey())
        {
            return Err(format!(
                "protected parent output mismatch for {}",
                pot.name()
            ));
        }
        let parent_txid = parent_tx.compute_txid();
        let outs = match pot {
            Pot::Reward => exact.reward.clone(),
            Pot::Bounty => exact.bounty.clone(),
            Pot::Deposit => exact.deposit.clone(),
        };
        let child = bitaid_core::protected::build_distribution_child(parent_txid, pot_val, &outs)?;
        let child_txid = child.compute_txid();
        let digest = bitaid_core::protected::child_sighash(&tpl, &child, pot_val);
        plans.push(ProtectedChildPlan {
            pot,
            pot_val,
            parent_txid,
            tpl: tpl.clone(),
            outs,
            child,
            child_txid,
            digest,
        });
    }
    Ok(plans)
}

pub fn terms(a: &Alerted, r: &Rostered) -> IncidentTerms {
    let xpub = bitcoin::bip32::Xpub::from_str(&a.template.refund_xpub).expect("refund xpub");
    let protected = protected_tree(a, r)
        .map(|(t, _)| t.script_pubkey())
        .unwrap_or_else(|| {
            let secp = Secp256k1::verification_only();
            ScriptBuf::new_p2tr(&secp, bitaid_core::scripts::nums(), None)
        });
    IncidentTerms {
        case_id: a.case_id,
        set_version: r.set_version,
        pots: a.template.pots,
        parties: Parties {
            caller: caller_refund_spk(&xpub, &a.case_id),
            responders: r.payout_spks.clone(),
            merit: vec![1; r.seats.len()],
            good_faith_pct: a.template.good_faith_pct as u64,
            protected,
        },
        signers: signers(a, r),
        oracle: point_from(&format!("02{}", a.attest_key)).unwrap(),
        oracle_nonces: r.oracle_nonces,
        refund_height: r.refund_height,
    }
}

pub fn build_set(a: &Alerted, r: &Rostered) -> IncidentSet {
    IncidentSet::build(terms(a, r), r.incident_txid)
}

/// Builds per-pot sliced pre-signature sets for Reward and Bounty when `r.pot_slices` (`10` or `20`)
/// and valid distinct per-slice oracle nonces are present on the roster.
pub fn build_sliced_sets(
    a: &Alerted,
    r: &Rostered,
) -> Option<(
    Option<bitaid_core::sliced::SlicedPotSet>,
    Option<bitaid_core::sliced::SlicedPotSet>,
)> {
    use bitaid_core::endings::Pot;
    let slices = r.pot_slices.filter(|&n| n == 10 || n == 20)? as usize;
    let bound = bound_id(a, r);
    let ctx = bitaid_core::musig::taproot_ctx(&signers(a, r));
    let xpub = bitcoin::bip32::Xpub::from_str(&a.template.refund_xpub).ok()?;
    let caller = caller_refund_spk(&xpub, &a.case_id);
    let oracle = point_from(&format!("02{}", a.attest_key))?;
    let reward_val = a.template.pots[Pot::Reward.index()];
    let reward = if reward_val > 0 && r.slice_nonces_reward.len() == slices {
        Some(bitaid_core::sliced::SlicedPotSet::build(
            bound,
            r.set_version,
            Pot::Reward,
            OutPoint {
                txid: r.incident_txid,
                vout: Pot::Reward.index() as u32,
            },
            reward_val,
            slices,
            ctx.clone(),
            &caller,
            &r.payout_spks,
            a.template.good_faith_pct as u64,
            oracle,
            &r.slice_nonces_reward,
        ))
    } else {
        None
    };
    let bounty_val = a.template.pots[Pot::Bounty.index()];
    let bounty = if bounty_val > 0 && r.slice_nonces_bounty.len() == slices {
        Some(bitaid_core::sliced::SlicedPotSet::build(
            bound,
            r.set_version,
            Pot::Bounty,
            OutPoint {
                txid: r.incident_txid,
                vout: Pot::Bounty.index() as u32,
            },
            bounty_val,
            slices,
            ctx,
            &caller,
            &r.payout_spks,
            a.template.good_faith_pct as u64,
            oracle,
            &r.slice_nonces_bounty,
        ))
    } else {
        None
    };
    Some((reward, bounty))
}

/// Canonical SHA-256 hex digest binding exact cooperative-close `(amount, script_pubkey)` outputs.
pub fn coop_outs_hash(outs: &[(u64, ScriptBuf)]) -> String {
    use bitcoin::hashes::{sha256, Hash as _};
    let mut pre = Vec::new();
    pre.extend_from_slice(&(outs.len() as u32).to_le_bytes());
    for (amt, spk) in outs {
        pre.extend_from_slice(&amt.to_le_bytes());
        let bytes = spk.as_bytes();
        pre.extend_from_slice(&(bytes.len() as u32).to_le_bytes());
        pre.extend_from_slice(bytes);
    }
    hex::encode(sha256::Hash::hash(&pre).to_byte_array())
}

/// Interactive multi-party MuSig2 session for spending all incident pots in one exact cooperative
/// close transaction (`IncidentSet::cooperative_close_tx`).
pub struct CoopCloseSession {
    pub set: IncidentSet,
    pub outs: Vec<(u64, ScriptBuf)>,
    pub outs_hash: String,
    pub tx: Transaction,
    pub digests: Vec<[u8; 32]>,
    pub ctx: musig2::KeyAggContext,
}

impl CoopCloseSession {
    pub fn new(a: &Alerted, r: &Rostered, outs: Vec<(u64, ScriptBuf)>) -> Self {
        let set = build_set(a, r);
        let outs_hash = coop_outs_hash(&outs);
        let (tx, digests) = set.cooperative_close_tx(&outs);
        let ctx = bitaid_core::musig::taproot_ctx(&set.terms.signers);
        Self {
            set,
            outs,
            outs_hash,
            tx,
            digests,
            ctx,
        }
    }

    pub fn round1(
        &self,
        sk: &musig2::secp::Scalar,
    ) -> (Vec<musig2::SecNonce>, Vec<musig2::PubNonce>) {
        let secs: Vec<musig2::SecNonce> = self
            .digests
            .iter()
            .map(|d| bitaid_core::musig::nonce(sk, d))
            .collect();
        let pubs = secs.iter().map(|s| s.public_nonce()).collect();
        (secs, pubs)
    }

    pub fn round2(
        &self,
        sk: &musig2::secp::Scalar,
        secnonces: Vec<musig2::SecNonce>,
        all_nonces: &[Vec<musig2::PubNonce>],
    ) -> Result<Vec<musig2::PartialSignature>, String> {
        let nsig = self.set.terms.signers.len();
        let nin = self.digests.len();
        if all_nonces.len() != nsig || all_nonces.iter().any(|v| v.len() != nin) {
            return Err("incomplete nonce set for cooperative close".into());
        }
        if secnonces.len() != nin {
            return Err("secret nonce count mismatch".into());
        }
        let mut parts = Vec::with_capacity(nin);
        for (i, sn) in secnonces.into_iter().enumerate() {
            let input_pubs: Vec<musig2::PubNonce> =
                all_nonces.iter().map(|v| v[i].clone()).collect();
            let agg = bitaid_core::musig::agg_nonce(&input_pubs);
            parts.push(bitaid_core::musig::partial(
                &self.ctx,
                sk,
                sn,
                &agg,
                None,
                &self.digests[i],
            ));
        }
        Ok(parts)
    }

    pub fn finalize(
        &self,
        all_nonces: &[Vec<musig2::PubNonce>],
        all_partials: &[Vec<musig2::PartialSignature>],
    ) -> Result<Transaction, String> {
        let nsig = self.set.terms.signers.len();
        let nin = self.digests.len();
        if all_nonces.len() != nsig
            || all_partials.len() != nsig
            || all_nonces.iter().any(|v| v.len() != nin)
            || all_partials.iter().any(|v| v.len() != nin)
        {
            return Err("incomplete nonces or partials for cooperative close".into());
        }
        let mut tx = self.tx.clone();
        for i in 0..nin {
            let input_pubs: Vec<musig2::PubNonce> =
                all_nonces.iter().map(|v| v[i].clone()).collect();
            let agg = bitaid_core::musig::agg_nonce(&input_pubs);
            let mut input_parts = Vec::with_capacity(nsig);
            for s in 0..nsig {
                let ps = all_partials[s][i];
                if !bitaid_core::musig::verify(
                    &self.ctx,
                    ps,
                    &agg,
                    None,
                    self.set.terms.signers[s],
                    &all_nonces[s][i],
                    &self.digests[i],
                ) {
                    return Err(format!("signer {s}: partial signature invalid"));
                }
                input_parts.push(ps);
            }
            let sig: [u8; 64] = musig2::aggregate_partial_signatures(
                &self.ctx,
                &agg,
                input_parts,
                &self.digests[i],
            )
            .map_err(|e| format!("aggregate partial signatures failed: {e:?}"))?;
            tx.input[i].witness = bitcoin::Witness::from_slice(&[sig.to_vec()]);
        }
        Ok(tx)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitaid_core::packages::{PackageCode, PackageSpec, ServiceOffer, SP1_CATALOGUE_VERSION};
    use bitcoin::secp256k1::{Keypair, SecretKey};
    use bitcoin::TxOut;
    use std::collections::HashMap;

    fn kp(seed: u8) -> Keypair {
        let secp = Secp256k1::new();
        Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
    }

    fn xo_hex(k: &Keypair) -> String {
        hex::encode(k.x_only_public_key().0.serialize())
    }

    #[test]
    fn sp1_check_roster_enforces_package_eligibility_max_seats_and_unique_bonds() {
        let secp = Secp256k1::new();
        let (caller, caller_w, oracle_kp, attest_kp) = (kp(11), kp(12), kp(13), kp(14));
        let (r0_id, r1_id, r2_id) = (kp(21), kp(22), kp(23));
        let (r0_mk, r1_mk, r2_mk) = (kp(31), kp(32), kp(33));
        let (r0_sc, r1_sc, r2_sc) = (kp(41), kp(42), kp(43));
        let (r0_c, r1_c, r2_c) = (kp(51), kp(52), kp(53));

        let tip = 500u32;
        let bf = tip + 2_000;
        let oracle_xo = oracle_kp.x_only_public_key().0;

        let mk_bond = |idx: u8, sc: &Keypair, c: &Keypair| {
            let op = OutPoint {
                txid: Txid::from_str(&format!("{:064x}", idx as u32 + 1)).unwrap(),
                vout: 0,
            };
            let pol = bitaid_core::scripts::KeyPolicy::single(sc.x_only_public_key().0);
            let t = bitaid_core::outputs::bond_with(&secp, &pol, &c.x_only_public_key().0, &oracle_xo, bf);
            (
                op,
                TxOut {
                    value: bitcoin::Amount::from_sat(1_500_000),
                    script_pubkey: t.script_pubkey(),
                },
            )
        };
        let (b0_op, b0_out) = mk_bond(0, &r0_sc, &r0_c);
        let (b1_op, b1_out) = mk_bond(1, &r1_sc, &r1_c);
        let (b2_op, b2_out) = mk_bond(2, &r2_sc, &r2_c);
        let utxos: HashMap<OutPoint, TxOut> = [(b0_op, b0_out), (b1_op, b1_out), (b2_op, b2_out)].into();

        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::Medical,
                    endpoint: "med-ep".into(),
                    split_bps: 6_000,
                },
                PackageSpec {
                    code: PackageCode::RescueAndTransport,
                    endpoint: "tr-ep".into(),
                    split_bps: 4_000,
                },
            ],
            caller_bounty: 100_000,
            caller_reward: 400_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: false,
        };
        let tmpl = Template {
            pots: [50_000, 400_000, 100_000],
            intervener_pct: 70,
            good_faith_pct: 0,
            max_signers: 4,
            joining_window: 10,
            dispute_blocks: 3,
            arb_fee: 10_000,
            refund_delay: 200,
            refund_xpub: "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".into(),
            commit_blocks: 6,
            reveal_blocks: 3,
            review_delay: 2,
            review_pct: Some(0),
            min_labor_score: 0,
            stepdown_if_unfilled: false,
            endpoint_blocks: 0,
            service_offer: Some(offer),
        };
        let alerted = Alerted {
            case_hex: "aa".repeat(32),
            case_id: [0xaa; 32],
            caller: xo_hex(&caller),
            cell: "8866441103fffff".into(),
            place: String::new(),
            template: tmpl,
            funding: OutPoint {
                txid: Txid::from_str(&"11".repeat(32)).unwrap(),
                vout: 0,
            },
            funding_value: 550_000,
            wallet_key: xo_hex(&caller_w),
            scoped_key: xo_hex(&caller),
            oracle_key: xo_hex(&oracle_kp),
            attest_key: xo_hex(&attest_kp),
            fallback_height: bf + 500,
        };

        let mk_acc = |mk: &Keypair, sc: &Keypair, c: &Keypair, op: OutPoint, pkgs: Vec<PackageCode>| AcceptInfo {
            musig_key: hex::encode(mk.public_key().serialize()),
            payout_spk: ScriptBuf::new_p2tr(&secp, c.x_only_public_key().0, None).to_hex_string(),
            bond: op.to_string(),
            bond_scoped: xo_hex(sc),
            bond_cold: xo_hex(c),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: pkgs,
            twofa_sig: None,
            twofa_digest: None,
        };
        let acc0 = mk_acc(&r0_mk, &r0_sc, &r0_c, b0_op, vec![PackageCode::Medical]);
        let acc1 = mk_acc(&r1_mk, &r1_sc, &r1_c, b1_op, vec![PackageCode::RescueAndTransport]);
        let acc2_bad_pkg = mk_acc(&r2_mk, &r2_sc, &r2_c, b2_op, vec![PackageCode::PersonalSecurity]);
        let acc2_dup_bond = mk_acc(&r2_mk, &r0_sc, &r0_c, b0_op, vec![PackageCode::RescueAndTransport]);

        let mk_roster = |seats: Vec<String>, mks: Vec<&Keypair>, accs: &[&AcceptInfo]| {
            let mut r = Rostered {
                set_version: 0,
                seats,
                musig_keys: mks.iter().map(|k| point_from(&hex::encode(k.public_key().serialize())).unwrap()).collect(),
                payout_spks: accs.iter().map(|a| ScriptBuf::from_hex(&a.payout_spk).unwrap()).collect(),
                oracle_nonces: [
                    point_from(&hex::encode(kp(60).public_key().serialize())).unwrap(),
                    point_from(&hex::encode(kp(61).public_key().serialize())).unwrap(),
                    point_from(&hex::encode(kp(62).public_key().serialize())).unwrap(),
                ],
                refund_height: tip + alerted.template.refund_delay,
                incident_txid: Txid::from_str(&"00".repeat(32)).unwrap(),
                sealed_keys: vec![],
                archivists: vec![],
                caller_musig: None,
                pot_slices: None,
                slice_nonces_reward: vec![],
                slice_nonces_bounty: vec![],
            };
            r.incident_txid = incident_tx(&alerted, &r).compute_txid();
            r
        };

        // 1. Valid 2-seat SP1 roster passes.
        let r_ok = mk_roster(vec![xo_hex(&r0_id), xo_hex(&r1_id)], vec![&r0_mk, &r1_mk], &[&acc0, &acc1]);
        let map_ok: HashMap<String, AcceptInfo> =
            [(xo_hex(&r0_id), acc0.clone()), (xo_hex(&r1_id), acc1.clone())].into();
        assert!(check_roster(&alerted, &r_ok, &map_ok, |op| utxos.get(op).cloned(), tip, 1_000_000, 100, &HashMap::new()).is_ok());

        // 2. Seat with incompatible offered_packages is refused.
        let r_bad_pkg = mk_roster(vec![xo_hex(&r0_id), xo_hex(&r2_id)], vec![&r0_mk, &r2_mk], &[&acc0, &acc2_bad_pkg]);
        let map_bad_pkg: HashMap<String, AcceptInfo> =
            [(xo_hex(&r0_id), acc0.clone()), (xo_hex(&r2_id), acc2_bad_pkg)].into();
        let err = check_roster(&alerted, &r_bad_pkg, &map_bad_pkg, |op| utxos.get(op).cloned(), tip, 1_000_000, 100, &HashMap::new()).unwrap_err();
        assert!(err.contains("offered_packages"), "unexpected error: {err}");

        // 3. Duplicate bond across two seats is refused.
        let r_dup = mk_roster(vec![xo_hex(&r0_id), xo_hex(&r2_id)], vec![&r0_mk, &r2_mk], &[&acc0, &acc2_dup_bond]);
        let map_dup: HashMap<String, AcceptInfo> =
            [(xo_hex(&r0_id), acc0.clone()), (xo_hex(&r2_id), acc2_dup_bond)].into();
        let err = check_roster(&alerted, &r_dup, &map_dup, |op| utxos.get(op).cloned(), tip, 1_000_000, 100, &HashMap::new()).unwrap_err();
        assert!(err.contains("duplicate bond"), "unexpected error: {err}");

        // 4. Roster exceeding offer.max_seats (3 > 2, even though Template.max_signers == 4) is refused.
        let acc2_ok = mk_acc(&r2_mk, &r2_sc, &r2_c, b2_op, vec![PackageCode::Medical]);
        let r_too_many = mk_roster(
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk, &r2_mk],
            &[&acc0, &acc1, &acc2_ok],
        );
        let map_too_many: HashMap<String, AcceptInfo> =
            [(xo_hex(&r0_id), acc0), (xo_hex(&r1_id), acc1), (xo_hex(&r2_id), acc2_ok)].into();
        let err = check_roster(&alerted, &r_too_many, &map_too_many, |op| utxos.get(op).cloned(), tip, 1_000_000, 100, &HashMap::new()).unwrap_err();
        assert!(err.contains("max 2"), "unexpected error: {err}");
    }
}
