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
    /// the pool's preferred co-signing key (B.1 two doors), empty if the pool has none
    pub preferred_key: String,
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

/// The full pool id: with a preferred co-signing key (B.1 two doors) the id commits to it too, so
/// every holder of the id rebuilds the same two-door scripts. Without one it is `pool_id`.
pub fn pool_id_full(cosign: &str, attest: &str, preferred: &str) -> String {
    format!("{cosign}{attest}{preferred}")
}

/// The commitment an alert makes to its exact location: coordinates to six decimals (about 0.1 m)
/// with a random salt, so the cell's few million possible points cannot be tried against it.
pub fn place_commitment(case: &str, lat: f64, lon: f64, salt: &str) -> String {
    hex::encode(tagged(
        "Bitaid/place",
        format!("{case}|{lat:.6}|{lon:.6}|{salt}").as_bytes(),
    ))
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
            preferred_key,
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
        if pool_id_full(&oracle_key, &attest_key, &preferred_key) != oracle_expected
            || oracle_key == attest_key
            || (!preferred_key.is_empty()
                && (preferred_key == oracle_key || preferred_key == attest_key))
        {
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
            preferred_key,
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
    pub candidates: Vec<String>,
    pub reissue: u8,
    pub dropped_faults: Vec<wire::SigningFaultProof>,
    pub witness_lists: Vec<String>,
    pub answered_omissions: Vec<String>,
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
            candidates,
            reissue,
            dropped_faults,
            witness_lists,
            answered_omissions,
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
            candidates: candidates.clone(),
            reissue: *reissue,
            dropped_faults: dropped_faults.clone(),
            witness_lists: witness_lists.clone(),
            answered_omissions: answered_omissions.clone(),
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
    pub claimed_eta_secs: u32,
    pub accept_hash: String,
    pub twofa_sig: Option<String>,
    pub twofa_digest: Option<[u8; 32]>,
}

impl AcceptInfo {
    pub fn from_msg(m: &Msg) -> Option<Self> {
        Self::from_event(m, "")
    }

    pub fn from_event(m: &Msg, event_id: &str) -> Option<Self> {
        let Msg::Accept {
            musig_key,
            payout_spk,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            claimed_eta_secs,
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
            claimed_eta_secs: *claimed_eta_secs,
            accept_hash: event_id.to_string(),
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
    let funded_sp1_pkgs: Option<Vec<bitaid_core::packages::PackageCode>> =
        a.template.service_offer.as_ref().map(|o| {
            o.packages
                .iter()
                .filter(|p| p.split_bps > 0)
                .map(|p| p.code)
                .collect()
        });
    let secp = Secp256k1::verification_only();
    let oracle = wire::xonly(&a.oracle_key).ok_or("oracle key")?;
    let mut seen_bonds: HashSet<OutPoint> = HashSet::new();
    for (i, who) in r.seats.iter().enumerate() {
        let acc = accepts
            .get(who)
            .ok_or_else(|| format!("seat {} never accepted this case", &who[..8.min(who.len())]))?;
        if let Some(ref funded) = funded_sp1_pkgs {
            if !acc.offered_packages.iter().any(|c| funded.contains(c)) {
                return Err(format!(
                    "seat {i}: offered_packages has no overlap with funded SP1 packages"
                ));
            }
        }
        if point_hex(&r.musig_keys[i]) != acc.musig_key {
            return Err(format!("seat {i}: not the signing key it accepted with"));
        }
        if r.payout_spks[i].to_hex_string() != acc.payout_spk {
            return Err(format!("seat {i}: not the payout script it accepted with"));
        }
        if acc.bond_fallback < tip + fallback_margin {
            return Err(format!(
                "seat {i}: its bond's fallback (block {}) is too near",
                acc.bond_fallback
            ));
        }
        let op: OutPoint = acc
            .bond
            .parse()
            .map_err(|_| format!("seat {i}: bond outpoint"))?;
        if !seen_bonds.insert(op) {
            return Err(format!(
                "seat {i}: duplicate bond outpoint across roster seats"
            ));
        }
        let out =
            utxo(&op).ok_or_else(|| format!("seat {i}: its bond is not an unspent output"))?;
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
                .is_some_and(|(sig, d)| {
                    crate::twofa::verify_accept_sig(twofa_key, &a.case_hex, &d, sig)
                });
            if !valid {
                return Err(format!("seat {i}: missing or invalid 2FA signature"));
            }
        }
    }
    if r.pot_slices.is_some()
        || !r.slice_nonces_reward.is_empty()
        || !r.slice_nonces_bounty.is_empty()
    {
        let slices = r
            .pot_slices
            .ok_or("slice nonces provided without pot_slices")?;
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

/// Returns funded package codes across caller and eligible insurer layers for an SP1 offer.
pub fn funded_sp1_packages(
    offer: &bitaid_core::packages::ServiceOffer,
) -> Result<Vec<bitaid_core::packages::PackageCode>, String> {
    let pots = bitaid_core::packages::allocate_all_source_pots(offer)?;
    Ok(pots
        .into_values()
        .filter(|p| p.funded)
        .map(|p| p.code)
        .collect())
}

fn verify_accept_bond_and_2fa(
    label: &str,
    who: &str,
    acc: &AcceptInfo,
    case_hex: &str,
    oracle: &bitcoin::XOnlyPublicKey,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
    utxo: &dyn Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    tip: u32,
    min_bond: u64,
    fallback_margin: u32,
    twofa_keys: &std::collections::HashMap<String, crate::twofa::TwoFaKey>,
) -> Result<(OutPoint, u64), String> {
    if acc.bond_fallback < tip + fallback_margin {
        return Err(format!(
            "{label}: its bond's fallback (block {}) is too near",
            acc.bond_fallback
        ));
    }
    let op: OutPoint = acc
        .bond
        .parse()
        .map_err(|_| format!("{label}: bond outpoint"))?;
    let out = utxo(&op).ok_or_else(|| format!("{label}: its bond is not an unspent output"))?;
    let pol = wire::bond_policy_from_fields(
        &acc.bond_scoped,
        &acc.bond_scoped_keys,
        acc.bond_scoped_threshold,
    )
    .ok_or("bond key policy")?;
    let t = bitaid_core::outputs::bond_with(
        secp,
        &pol,
        &wire::xonly(&acc.bond_cold).ok_or("bond key")?,
        oracle,
        acc.bond_fallback,
    );
    if out.script_pubkey != t.script_pubkey() || out.value.to_sat() < min_bond {
        return Err(format!("{label}: not a bond of at least {min_bond} sats"));
    }
    if let Some(twofa_key) = twofa_keys.get(who) {
        let valid = acc
            .twofa_sig
            .as_deref()
            .zip(acc.twofa_digest)
            .is_some_and(|(sig, d)| crate::twofa::verify_accept_sig(twofa_key, case_hex, &d, sig));
        if !valid {
            return Err(format!("{label}: missing or invalid 2FA signature"));
        }
    }
    Ok((op, out.value.to_sat()))
}

/// Keeps only the highest-ranked eligible candidate per bond outpoint (excluding any
/// bond already held by `excluded_bonds` such as pinned seats during replacement).
pub fn dedup_bond_candidates(
    cands: Vec<crate::seat_rank::SeatCandidate>,
    accept_bonds: &std::collections::HashMap<String, String>,
    excluded_bonds: &std::collections::HashSet<String>,
) -> Vec<crate::seat_rank::SeatCandidate> {
    if cands.is_empty() {
        return cands;
    }
    let (ranked, _) = crate::seat_rank::rank_seats(&cands, cands.len(), 0, true);
    let mut seen_bonds: std::collections::HashSet<&str> =
        excluded_bonds.iter().map(String::as_str).collect();
    ranked
        .into_iter()
        .filter(|rc| match accept_bonds.get(&rc.pubkey) {
            Some(b) => seen_bonds.insert(b.as_str()),
            None => true,
        })
        .collect()
}

/// Deterministic SP1 initial seating (caller & pool shared code, no caller customization).
pub fn select_sp1_seats(
    offer: &bitaid_core::packages::ServiceOffer,
    rank_cands: &[crate::seat_rank::SeatCandidate],
    accept_bonds: &std::collections::HashMap<String, String>,
    accept_packages: &std::collections::HashMap<String, Vec<bitaid_core::packages::PackageCode>>,
    classes: &[wire::SeatClass],
    timely: &std::collections::HashSet<String>,
) -> Result<(Vec<String>, Vec<bitaid_core::packages::PackageCode>), String> {
    let (ranked_all, _) =
        crate::seat_rank::rank_seats(rank_cands, rank_cands.len().max(1), 0, true);
    let sp1_cands: Vec<bitaid_core::packages::SeatCandidate> = ranked_all
        .iter()
        .enumerate()
        .map(|(idx, rc)| bitaid_core::packages::SeatCandidate {
            bond_id: accept_bonds
                .get(&rc.pubkey)
                .cloned()
                .unwrap_or_else(|| rc.pubkey.clone()),
            rank_score: (ranked_all.len() - idx) as u64,
            offered_packages: accept_packages.get(&rc.pubkey).cloned().unwrap_or_default(),
        })
        .collect();
    let plan = if classes.is_empty() {
        bitaid_core::packages::reserve_seats(offer, &sp1_cands)?
    } else {
        // per-service seat classes (§3.6 Seats): a unit meets class k when its bond and labor meet
        // the bars and a pool majority witnessed its accept within the five-second cut
        let pcs = package_classes(classes)?;
        let by_bond: std::collections::HashMap<String, &crate::seat_rank::SeatCandidate> =
            ranked_all
                .iter()
                .map(|rc| {
                    (
                        accept_bonds
                            .get(&rc.pubkey)
                            .cloned()
                            .unwrap_or_else(|| rc.pubkey.clone()),
                        rc,
                    )
                })
                .collect();
        let meets = |bond: &str, k: usize| {
            by_bond.get(bond).is_some_and(|rc| {
                classes[k].admits(rc.bond_sats, rc.labor_score) && timely.contains(&rc.accept_hash)
            })
        };
        bitaid_core::packages::reserve_seats_with_classes(offer, &sp1_cands, &pcs, &meets)?.0
    };
    let mut seated = Vec::with_capacity(plan.seated.len());
    for bid in &plan.seated {
        let pk = accept_bonds
            .iter()
            .find(|(_, b)| *b == bid)
            .map(|(k, _)| k.clone())
            .ok_or_else(|| format!("missing pubkey for seated bond {bid}"))?;
        seated.push(pk);
    }
    Ok((seated, plan.uncovered_packages))
}

/// Deterministic SP1 replacement seating preserving non-released `pinned` seats and filling
/// uncovered packages then extra open slots by canonical §5.2 rank (no caller customization).
pub fn select_sp1_replacement_seats(
    offer: &bitaid_core::packages::ServiceOffer,
    pinned: &[String],
    unpinned_cands: &[crate::seat_rank::SeatCandidate],
    accept_packages: &std::collections::HashMap<String, Vec<bitaid_core::packages::PackageCode>>,
    max_signers: usize,
) -> Result<Vec<String>, String> {
    let funded = funded_sp1_packages(offer)?;
    let max_total = offer.max_seats.min(max_signers);
    let mut out = pinned.to_vec();
    let open_slots = max_total.saturating_sub(out.len());
    if open_slots == 0 {
        return Ok(out);
    }
    let eligible: Vec<_> = unpinned_cands
        .iter()
        .filter(|rc| {
            !pinned.contains(&rc.pubkey)
                && accept_packages
                    .get(&rc.pubkey)
                    .is_some_and(|pkgs| pkgs.iter().any(|c| funded.contains(c)))
        })
        .cloned()
        .collect();
    let (ranked, _) = crate::seat_rank::rank_seats(&eligible, eligible.len().max(1), 0, true);
    let mut covered: std::collections::HashSet<bitaid_core::packages::PackageCode> = pinned
        .iter()
        .flat_map(|p| accept_packages.get(p).into_iter().flatten().copied())
        .collect();
    let mut picked: Vec<String> = Vec::new();
    for &pkg in &funded {
        if covered.contains(&pkg) || picked.len() >= open_slots {
            continue;
        }
        if let Some(rc) = ranked.iter().find(|rc| {
            !picked.contains(&rc.pubkey)
                && accept_packages
                    .get(&rc.pubkey)
                    .is_some_and(|pkgs| pkgs.contains(&pkg))
        }) {
            picked.push(rc.pubkey.clone());
            if let Some(pkgs) = accept_packages.get(&rc.pubkey) {
                covered.extend(pkgs.iter().copied());
            }
        }
    }
    for rc in &ranked {
        if picked.len() >= open_slots {
            break;
        }
        if !picked.contains(&rc.pubkey) {
            picked.push(rc.pubkey.clone());
        }
    }
    out.extend(picked);
    Ok(out)
}

/// The caller checks local, eligible nearby veterans only for timing. The
/// signed pool cut, never the caller's clock, decides restricted priority.
pub fn can_close_class_window(
    nearby: &[crate::seat_rank::SeatCandidate],
    seats: usize,
    classes: &[wire::SeatClass],
    elapsed: std::time::Duration,
) -> bool {
    if nearby.len() < seats {
        return false;
    }
    if classes.is_empty() || elapsed >= BAR_HOLD {
        return true;
    }
    // per-service (SP1) classes: no early close inside the hold, so a qualifier accepting within
    // the five seconds is never cut off by a local estimate that ignores services
    if classes.iter().any(|c| c.package.is_some()) {
        return false;
    }
    let ids = nearby.iter().map(|c| c.accept_hash.clone()).collect();
    relaxed_seat_classes(nearby, seats, classes, &ids).is_empty()
}

/// Deterministic ordinary (non-SP1) initial seating under canonical §5.2 ranking
/// (no caller min_labor_score or stepdown customization).
pub fn select_ordinary_seats(
    rank_cands: &[crate::seat_rank::SeatCandidate],
    max_signers: usize,
    classes: &[crate::wire::SeatClass],
    timely: &std::collections::HashSet<String>,
) -> Vec<String> {
    if classes.is_empty() {
        let (seated, _) = crate::seat_rank::rank_seats(rank_cands, max_signers, 0, true);
        return seated.into_iter().map(|rc| rc.pubkey).collect();
    }
    let (seated, _) = crate::seat_rank::rank_seats_with_classes(
        rank_cands,
        max_signers,
        &class_bars(classes),
        timely,
    );
    seated.into_iter().map(|rc| rc.pubkey).collect()
}

/// SP1 seat classes as core per-service classes, in committed order (indices match `classes`).
pub fn package_classes(
    classes: &[wire::SeatClass],
) -> Result<Vec<bitaid_core::packages::PackageClass>, String> {
    classes
        .iter()
        .map(|c| {
            let package = c
                .package
                .and_then(bitaid_core::packages::PackageCode::from_u8)
                .ok_or("SP1 seat class without a package")?;
            Ok(bitaid_core::packages::PackageClass {
                package,
                count: c.count as usize,
            })
        })
        .collect()
}

/// The template's seat classes as ranking bars.
pub fn class_bars(classes: &[crate::wire::SeatClass]) -> Vec<crate::seat_rank::ClassBar> {
    classes
        .iter()
        .map(|c| crate::seat_rank::ClassBar {
            count: c.count as usize,
            min_bond_sats: c.min_bond_sats,
            min_labor: c.min_labor,
        })
        .collect()
}

/// Restricted seats that relaxed at the bar cutoff for want of a qualifying unit, as
/// `(class index, seats)`: public audit data every node derives from the template and candidates
/// (§3.6 audit fields, PR #74).
pub fn relaxed_seat_classes(
    rank_cands: &[crate::seat_rank::SeatCandidate],
    max_signers: usize,
    classes: &[crate::wire::SeatClass],
    timely: &std::collections::HashSet<String>,
) -> Vec<(usize, usize)> {
    if classes.is_empty() {
        return Vec::new();
    }
    crate::seat_rank::rank_seats_with_classes(rank_cands, max_signers, &class_bars(classes), timely)
        .1
}

/// Deterministic ordinary (non-SP1) replacement seating preserving non-released `pinned`
/// seats and filling open slots from `unpinned_cands` by canonical §5.2 rank.
pub fn select_ordinary_replacement_seats(
    pinned: &[String],
    unpinned_cands: &[crate::seat_rank::SeatCandidate],
    max_signers: usize,
) -> Vec<String> {
    let mut out = pinned.to_vec();
    let open_slots = max_signers.saturating_sub(out.len());
    if open_slots == 0 {
        return out;
    }
    let eligible: Vec<_> = unpinned_cands
        .iter()
        .filter(|rc| !pinned.contains(&rc.pubkey))
        .cloned()
        .collect();
    let (promoted, _) = crate::seat_rank::rank_seats(&eligible, open_slots, 0, true);
    for rc in promoted {
        out.push(rc.pubkey);
    }
    out
}

pub const MAX_OMISSION_REISSUES: u8 = 2;
pub const OMISSION_MIN_MARGIN_SECS: u64 = 15;

/// Digest binding a roster issue `(set_version, reissue, candidates, answered_omissions, bound_id)`
/// for `RosterOmission` matching.
pub fn roster_digest(a: &Alerted, r: &Rostered) -> [u8; 32] {
    let mut b = bound_id(a, r).to_vec();
    b.extend_from_slice(&r.set_version.to_le_bytes());
    b.push(r.reissue);
    b.extend_from_slice(&(r.candidates.len() as u32).to_le_bytes());
    for c in &r.candidates {
        b.extend_from_slice(c.as_bytes());
        b.push(0);
    }
    b.extend_from_slice(&(r.answered_omissions.len() as u32).to_le_bytes());
    for om in &r.answered_omissions {
        b.extend_from_slice(om.as_bytes());
        b.push(0);
    }
    if r.set_version == 0 && !a.template.seat_classes.is_empty() {
        for witness in &r.witness_lists {
            b.extend_from_slice(&tagged("Bitaid/bar-witness/v1", witness.as_bytes()));
        }
    }
    tagged("Bitaid/roster-digest/v1", &b)
}

/// Canonical 32-byte digest of a signed `Msg::RosterOmission` envelope's raw signed bytes.
pub fn roster_omission_digest(raw_envelope: &[u8]) -> [u8; 32] {
    tagged("Bitaid/roster-omission-digest/v1", raw_envelope)
}

/// Bind classed roster acknowledgements to the witness evidence as well as the seats.
pub fn roster_ack_id(a: &Alerted, r: &Rostered) -> [u8; 32] {
    if r.set_version == 0 && !a.template.seat_classes.is_empty() {
        roster_digest(a, r)
    } else {
        bound_id(a, r)
    }
}

pub const BAR_HOLD: std::time::Duration = std::time::Duration::from_secs(5);

/// A second cut over the original receipt times, before the omission grace margin.
/// Sign both cuts in one envelope. A shorter actual window truncates the hold.
pub fn bar_cut(
    seen: &std::collections::HashMap<String, std::time::Instant>,
    accepts: &std::collections::HashMap<String, AcceptInfo>,
    close: std::time::Instant,
    released: &std::collections::HashSet<String>,
) -> Vec<String> {
    let Some(first) = seen.values().min() else {
        return vec![];
    };
    let cutoff = (*first + BAR_HOLD).min(close);
    let mut ids: Vec<_> = seen
        .iter()
        .filter_map(|(pk, at)| {
            if *at > cutoff || released.contains(pk) {
                return None;
            }
            Some(accepts.get(pk)?.accept_hash.clone())
        })
        .collect();
    ids.sort_unstable();
    ids.dedup();
    ids
}

/// Each designated signer has one vote per signed Accept hash. An empty cut
/// is evidence, an absent cut is not. Never shrink the denominator.
pub fn bar_majority(
    case_id: &str,
    pool: &[String],
    lists: &[String],
) -> Result<std::collections::HashSet<String>, String> {
    use std::collections::{HashMap, HashSet};
    let mut voters = HashSet::new();
    let mut counts = HashMap::<String, usize>::new();
    for list in lists {
        let bytes = wire::unb64(list).ok_or("invalid bar witness encoding")?;
        let env = wire::verify(&bytes).map_err(|_| "invalid bar witness signature")?;
        let Msg::AcceptWitness {
            case_id: cid,
            set_version: 0,
            bar_hashes: Some(ids),
            ..
        } = env.msg
        else {
            return Err("missing initial bar cut".into());
        };
        if cid != case_id || !pool.contains(&env.sender) || !voters.insert(env.sender) {
            return Err("wrong case, foreign or duplicate bar witness".into());
        }
        for id in ids.into_iter().collect::<HashSet<_>>() {
            *counts.entry(id).or_default() += 1;
        }
    }
    let majority = pool.len() / 2 + 1;
    if voters.len() < majority {
        return Err("insufficient signed bar cuts".into());
    }
    Ok(counts
        .into_iter()
        .filter_map(|(id, count)| (count >= majority).then_some(id))
        .collect())
}

/// Parses and verifies base64-encoded BIP340-signed `Msg::AcceptWitness` envelopes from
/// designated pool members for `(case_id, set_version)`. Rejects bad signatures, non-pool senders,
/// wrong case/version, and duplicate members.
pub fn parse_embedded_witness_lists(
    case_id: &str,
    set_version: u32,
    pool_members: &[String],
    raw_b64s: &[String],
) -> Result<std::collections::HashMap<String, std::collections::HashSet<String>>, String> {
    let mut out = std::collections::HashMap::new();
    for b64 in raw_b64s {
        let raw =
            wire::unb64(b64).ok_or_else(|| "embedded witness list: invalid base64".to_string())?;
        let env =
            wire::verify(&raw).map_err(|_| "embedded witness list: bad signature".to_string())?;
        let Msg::AcceptWitness {
            case_id: cid,
            set_version: sv,
            witnessed,
            ..
        } = env.msg
        else {
            return Err("embedded witness list: expected AcceptWitness".into());
        };
        if cid != case_id || sv != set_version {
            return Err("embedded witness list: case or set_version mismatch".into());
        }
        if !pool_members.contains(&env.sender) {
            return Err("embedded witness list: signer is not a designated pool member".into());
        }
        if out.contains_key(&env.sender) {
            return Err("embedded witness list: duplicate pool member witness list".into());
        }
        out.insert(env.sender, witnessed.into_iter().collect());
    }
    Ok(out)
}

pub(crate) fn is_omitted_candidate_eligible(
    cand_pk: &str,
    acc: &AcceptInfo,
    alerted: &Alerted,
    oracle: &bitcoin::XOnlyPublicKey,
    secp: &Secp256k1<bitcoin::secp256k1::VerifyOnly>,
    funded_sp1: Option<&[bitaid_core::packages::PackageCode]>,
    standings: &std::collections::HashMap<String, (u32, crate::seat_rank::ResponderStanding)>,
    released: &std::collections::HashSet<String>,
    twofa_keys: &std::collections::HashMap<String, crate::twofa::TwoFaKey>,
    utxo: &dyn Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    is_bond_busy: &dyn Fn(&str) -> bool,
    check_height: u32,
    min_bond: u64,
    fallback_margin: u32,
) -> Option<OutPoint> {
    if released.contains(cand_pk) || is_bond_busy(&acc.bond) {
        return None;
    }
    if let Some(funded) = funded_sp1 {
        if !acc.offered_packages.iter().any(|c| funded.contains(c)) {
            return None;
        }
    }
    if standings.get(cand_pk).is_some_and(|(_, st)| {
        matches!(
            st.status_at(check_height),
            crate::seat_rank::StandingStatus::Suspended
                | crate::seat_rank::StandingStatus::CooldownUntil(_)
        )
    }) {
        return None;
    }
    verify_accept_bond_and_2fa(
        "omission witness candidate",
        cand_pk,
        acc,
        &alerted.case_hex,
        oracle,
        secp,
        utxo,
        check_height,
        min_bond,
        fallback_margin,
        twofa_keys,
    )
    .ok()
    .map(|(op, _)| op)
}

/// Computes the pool member's local `AcceptWitness` list: eligible accepters that arrived
/// inside `window_cutoff` AND at least `max(slack, 15s)` before `roster_seen`.
#[allow(clippy::too_many_arguments)]
pub fn locally_witnessed_accepts(
    alerted: &Alerted,
    accepts: &std::collections::HashMap<String, AcceptInfo>,
    accept_seen_at: &std::collections::HashMap<String, std::time::Instant>,
    roster_seen: std::time::Instant,
    window_cutoff: Option<std::time::Instant>,
    slack: std::time::Duration,
    standings: &std::collections::HashMap<String, (u32, crate::seat_rank::ResponderStanding)>,
    released: &std::collections::HashSet<String>,
    twofa_keys: &std::collections::HashMap<String, crate::twofa::TwoFaKey>,
    utxo: &dyn Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    is_bond_busy: &dyn Fn(&str) -> bool,
    check_height: u32,
    min_bond: u64,
    fallback_margin: u32,
) -> Vec<String> {
    let secp = Secp256k1::verification_only();
    let Some(oracle) = wire::xonly(&alerted.oracle_key) else {
        return vec![];
    };
    let funded_sp1 = alerted
        .template
        .service_offer
        .as_ref()
        .and_then(|o| funded_sp1_packages(o).ok());
    let margin = slack.max(std::time::Duration::from_secs(OMISSION_MIN_MARGIN_SECS));
    let mut out: Vec<String> = accepts
        .iter()
        .filter_map(|(pk, acc)| {
            let seen_t = *accept_seen_at.get(pk)?;
            if window_cutoff.is_some_and(|wc| seen_t > wc) {
                return None;
            }
            if roster_seen.saturating_duration_since(seen_t) < margin {
                return None;
            }
            is_omitted_candidate_eligible(
                pk,
                acc,
                alerted,
                &oracle,
                &secp,
                funded_sp1.as_deref(),
                standings,
                released,
                twofa_keys,
                utxo,
                is_bond_busy,
                check_height,
                min_bond,
                fallback_margin,
            )?;
            Some(pk.clone())
        })
        .collect();
    out.sort();
    out
}

/// Verifies an unforgeable pre-signing fault proof permitting pre-confirmation replacement
/// of a faulty seat without a signed `Msg::Release`.
pub fn verify_signing_fault_proof(
    a: &Alerted,
    prev: &Rostered,
    proof: &wire::SigningFaultProof,
    silent_ok: &dyn Fn(&str) -> bool,
) -> Result<String, String> {
    if proof.set_version() != prev.set_version {
        return Err(format!(
            "fault proof set_version {} does not match previous roster v{}",
            proof.set_version(),
            prev.set_version
        ));
    }
    let seat = proof.seat();
    let Some(seat_pos) = prev.seats.iter().position(|s| s == seat) else {
        return Err(format!(
            "faulted responder {} was not seated in v{}",
            &seat[..8.min(seat.len())],
            prev.set_version
        ));
    };
    let signer_idx = seat_pos + 1;
    let parties: Vec<String> = std::iter::once(a.caller.clone())
        .chain(prev.seats.iter().cloned())
        .collect();
    let nsig = parties.len();

    match proof {
        wire::SigningFaultProof::BadPartial {
            sig_nonces,
            sig_partial,
            ..
        } => {
            if sig_nonces.len() != nsig {
                return Err(format!(
                    "bad-partial proof: expected {nsig} SigNonces envelopes, got {}",
                    sig_nonces.len()
                ));
            }
            let mut all_nonces: Vec<Option<Vec<musig2::PubNonce>>> = vec![None; nsig];
            for b64 in sig_nonces {
                let raw = wire::unb64(b64).ok_or("bad-partial proof: invalid base64 SigNonces")?;
                let env = wire::verify(&raw)
                    .map_err(|_| "bad-partial proof: bad SigNonces signature".to_string())?;
                let Msg::SigNonces {
                    case_id,
                    set_version,
                    signer,
                    nonces,
                } = env.msg
                else {
                    return Err("bad-partial proof: envelope is not SigNonces".into());
                };
                if case_id != a.case_hex || set_version != prev.set_version {
                    return Err(
                        "bad-partial proof: SigNonces bound to wrong case or version".into(),
                    );
                }
                let s_idx = signer as usize;
                if parties.get(s_idx) != Some(&env.sender) {
                    return Err("bad-partial proof: SigNonces sender/index mismatch".into());
                }
                if all_nonces[s_idx].is_some() {
                    return Err("bad-partial proof: duplicate signer index in SigNonces".into());
                }
                let pns: Vec<musig2::PubNonce> = nonces
                    .iter()
                    .map(|h| {
                        hex::decode(h)
                            .ok()
                            .and_then(|b| musig2::PubNonce::from_bytes(&b).ok())
                    })
                    .collect::<Option<Vec<_>>>()
                    .ok_or("bad-partial proof: invalid PubNonce bytes")?;
                all_nonces[s_idx] = Some(pns);
            }
            let all_nonces: Vec<Vec<musig2::PubNonce>> = all_nonces
                .into_iter()
                .map(|x| x.ok_or_else(|| "bad-partial proof: missing signer nonces".to_string()))
                .collect::<Result<_, _>>()?;

            let mut view_bytes = Vec::new();
            for x in all_nonces.iter().flatten() {
                view_bytes.extend(x.serialize());
            }
            let expected_view = {
                use bitcoin::hashes::Hash as _;
                hex::encode(bitcoin::hashes::sha256::Hash::hash(&view_bytes).to_byte_array())
            };

            let p_raw =
                wire::unb64(sig_partial).ok_or("bad-partial proof: invalid base64 SigPartials")?;
            let p_env = wire::verify(&p_raw)
                .map_err(|_| "bad-partial proof: bad SigPartials signature".to_string())?;
            let Msg::SigPartials {
                case_id,
                set_version,
                signer,
                partials,
                seen,
            } = p_env.msg
            else {
                return Err("bad-partial proof: envelope is not SigPartials".into());
            };
            if case_id != a.case_hex
                || set_version != prev.set_version
                || p_env.sender != seat
                || signer as usize != signer_idx
            {
                return Err(
                    "bad-partial proof: SigPartials sender, case, version, or signer mismatch"
                        .into(),
                );
            }
            if !seen.is_empty() && seen != expected_view {
                return Err(
                    "bad-partial proof rejected: signer signed against a different nonce view"
                        .into(),
                );
            }
            let ps_opt: Option<Vec<musig2::PartialSignature>> = partials
                .iter()
                .map(|h| {
                    hex::decode(h)
                        .ok()
                        .and_then(|b| musig2::secp::MaybeScalar::from_slice(&b).ok())
                })
                .collect();
            let Some(ps) = ps_opt else {
                return Ok(seat.to_string());
            };
            let set = build_set(a, prev);
            match set.verify_signer_partials(signer_idx, &all_nonces, &ps) {
                Err(_) => Ok(seat.to_string()),
                Ok(()) => {
                    Err("forged bad-partial proof: signer's partial signatures are valid".into())
                }
            }
        }
        wire::SigningFaultProof::NonceEquivocation { first, second, .. } => {
            let parse_n = |b64: &str| -> Result<Vec<String>, String> {
                let raw = wire::unb64(b64).ok_or("equivocation proof: invalid base64")?;
                let env = wire::verify(&raw)
                    .map_err(|_| "equivocation proof: bad signature".to_string())?;
                let Msg::SigNonces {
                    case_id,
                    set_version,
                    signer,
                    nonces,
                } = env.msg
                else {
                    return Err("equivocation proof: expected SigNonces".into());
                };
                if case_id != a.case_hex
                    || set_version != prev.set_version
                    || env.sender != seat
                    || signer as usize != signer_idx
                {
                    return Err("equivocation proof: sender/case/version/signer mismatch".into());
                }
                Ok(nonces)
            };
            if parse_n(first)? == parse_n(second)? {
                return Err("equivocation proof: both SigNonces payloads are identical".into());
            }
            Ok(seat.to_string())
        }
        wire::SigningFaultProof::PartialEquivocation { first, second, .. } => {
            let parse_p = |b64: &str| -> Result<Vec<String>, String> {
                let raw = wire::unb64(b64).ok_or("equivocation proof: invalid base64")?;
                let env = wire::verify(&raw)
                    .map_err(|_| "equivocation proof: bad signature".to_string())?;
                let Msg::SigPartials {
                    case_id,
                    set_version,
                    signer,
                    partials,
                    ..
                } = env.msg
                else {
                    return Err("equivocation proof: expected SigPartials".into());
                };
                if case_id != a.case_hex
                    || set_version != prev.set_version
                    || env.sender != seat
                    || signer as usize != signer_idx
                {
                    return Err("equivocation proof: sender/case/version/signer mismatch".into());
                }
                Ok(partials)
            };
            if parse_p(first)? == parse_p(second)? {
                return Err("equivocation proof: both SigPartials payloads are identical".into());
            }
            Ok(seat.to_string())
        }
        wire::SigningFaultProof::SilentTimeout { .. } => {
            if silent_ok(seat) {
                Ok(seat.to_string())
            } else {
                Err("silent-timeout drop refused: seat has not timed out or already sent signing messages".into())
            }
        }
    }
}

pub struct OmissionWitness<'a> {
    pub direct_witnesses: &'a std::collections::HashMap<String, std::collections::HashSet<String>>,
    pub pool_members: &'a [String],
    pub previously_flagged: &'a std::collections::HashSet<String>,
    pub prev_omission_digests: &'a std::collections::HashSet<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RankingOk {
    pub waived_omissions: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum RankingError {
    Invalid(String),
    Omission {
        missing: Vec<String>,
        detail: String,
    },
}

impl std::fmt::Display for RankingError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            RankingError::Invalid(s) => f.write_str(s),
            RankingError::Omission { detail, .. } => f.write_str(detail),
        }
    }
}

impl From<String> for RankingError {
    fn from(s: String) -> Self {
        RankingError::Invalid(s)
    }
}

/// Canonical hash of a signed `Msg::Accept` envelope: sha256 of the raw signed bytes. The same
/// derivation ingestion uses for classed cases; stable across direct receipt and re-delivery inside
/// a `RosterOmission`.
pub fn signed_accept_hash(raw: &[u8]) -> String {
    use bitcoin::hashes::Hash as _;
    hex::encode(bitcoin::hashes::sha256::Hash::hash(raw).to_byte_array())
}

/// Open a raw signed accept for this case from `who`, with its canonical hash as `accept_hash`.
pub fn open_signed_accept(a: &Alerted, who: &str, raw: &[u8]) -> Option<AcceptInfo> {
    let e = wire::verify(raw).ok()?;
    if e.sender != who {
        return None;
    }
    match &e.msg {
        Msg::Accept { case_id, .. } if *case_id == a.case_hex => {}
        _ => return None,
    }
    AcceptInfo::from_event(&e.msg, &signed_accept_hash(raw))
}

/// The reconciled decision record both stall groups must agree on before any expiry vote or
/// signature: everything needed to reconstruct the winners and the payout, committed directly.
/// Vectors are normalized (sorted where order carries no meaning) before hashing; the roster chain
/// and the winners keep their order. Two views that differ in any accept, witness cut, release,
/// roster, correction, ranking input, winner, destination or amount hash differently, including two
/// views with no caller roster at all.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize)]
pub struct StallDecision {
    pub case_hex: String,
    pub funding_a: String,
    pub version: u32,
    pub deadline_secs: u32,
    pub corrections: u8,
    pub commission_sats: u64,
    /// The single caller funding output's value and the caller's own reward in it (returned in every
    /// row), so two views that disagree on what the output holds never share a record.
    pub funding_value: u64,
    pub reward_sats: u64,
    /// Canonical signed hashes of the verified, eligible-at-intake accepts.
    pub accept_hashes: Vec<String>,
    /// Hashes of the signed AcceptWitness records used (direct and embedded), i.e. both receipt cuts.
    pub witness_records: Vec<String>,
    /// Released responder keys.
    pub releases: Vec<String>,
    /// sha256 of each caller-signed roster, in issue order (empty: no roster was ever issued).
    pub roster_chain: Vec<String>,
    /// Correction evidence: bound RosterOmission digests.
    pub corrections_bound: Vec<String>,
    /// Digest of the ranking inputs (standings snapshot) the replay used.
    pub ranking_snapshot: String,
    /// Reconstructed winners in seat order with their payout destinations.
    pub winners: Vec<(String, String)>,
    /// `bitaid_core::stall::StallPlan::digest` of the exact distribution.
    pub plan: String,
}

impl StallDecision {
    pub fn digest(&self) -> [u8; 32] {
        let mut c = self.clone();
        for v in [
            &mut c.accept_hashes,
            &mut c.witness_records,
            &mut c.releases,
            &mut c.corrections_bound,
        ] {
            v.sort();
            v.dedup();
        }
        bitaid_core::hashes::tagged(
            "Bitaid/stall-decision/v1",
            &serde_json::to_vec(&c).expect("decision serializes"),
        )
    }
}

/// A member's local signing gate for `StallExpiry` (§3.6). Started on the member's first locally
/// verified valid acceptance for the alert, on a monotonic clock: wall-clock jumps cannot reach it,
/// and early closure, corrections or message order never reset it. After a restart without
/// trustworthy elapsed time the member waits the full interval again from recovery.
#[derive(Clone, Debug)]
pub struct ExpiryTimer {
    start_accept: String,
    started: std::time::Instant,
}

/// What survives a restart: the start evidence, never an elapsed time.
#[derive(Clone, Debug, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct PersistedExpiryTimer {
    pub start_accept: String,
}

impl ExpiryTimer {
    /// Start on the first verified acceptance. Later acceptances do not move the start.
    pub fn start(start_accept: &str, now: std::time::Instant) -> Self {
        Self {
            start_accept: start_accept.to_string(),
            started: now,
        }
    }
    pub fn persist(&self) -> PersistedExpiryTimer {
        PersistedExpiryTimer {
            start_accept: self.start_accept.clone(),
        }
    }
    /// After a restart: the full interval runs again from recovery.
    pub fn recover(p: &PersistedExpiryTimer, now: std::time::Instant) -> Self {
        Self {
            start_accept: p.start_accept.clone(),
            started: now,
        }
    }
    pub fn start_accept(&self) -> &str {
        &self.start_accept
    }
    pub fn elapsed(&self, now: std::time::Instant, deadline_secs: u32) -> bool {
        now.saturating_duration_since(self.started)
            > std::time::Duration::from_secs(deadline_secs as u64)
    }
    /// The vote this member may sign now, or `None` while its own interval has not elapsed.
    pub fn vote(&self, now: std::time::Instant, d: &StallDecision) -> Option<Msg> {
        self.elapsed(now, d.deadline_secs)
            .then(|| Msg::StallExpiry {
                case_id: d.case_hex.clone(),
                funding_a: d.funding_a.clone(),
                version: d.version,
                start_accept: self.start_accept.clone(),
                deadline_secs: d.deadline_secs,
                decision: hex::encode(d.digest()),
            })
    }
}

/// Why expiry is not (yet) established.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum ExpiryError {
    /// Fewer than a strict majority of the designated pool voted on this record. Pending.
    Pending(String),
    /// Votes reference start accepts the verifier does not hold: fetch them before counting.
    Incomplete { fetch: Vec<String> },
}

/// Expiry evidence: a strict majority of the full designated pool signed `StallExpiry` on the same
/// alert, A and version, frozen duration and reconciled decision record. Each vote's own start
/// accept must be an original signed accept for this alert (`accepts_by_hash`, keyed by canonical
/// hash) that is in the record's verified accept set. Members need not agree on their start. Each
/// member counts once. Votes for another record stay pending until reconciled; expiry never
/// overrides an accepted roster or an existing terminal authorization (those are checked by
/// `resolve` and the terminal log).
pub fn verify_stall_expiry(
    a: &Alerted,
    d: &StallDecision,
    votes: &[Vec<u8>],
    pool_members: &[String],
    accepts_by_hash: &std::collections::HashMap<String, Vec<u8>>,
) -> Result<usize, ExpiryError> {
    use std::collections::{BTreeSet, HashSet};
    let pool: HashSet<&str> = pool_members.iter().map(String::as_str).collect();
    if pool.is_empty() {
        return Err(ExpiryError::Pending("empty pool".into()));
    }
    if d.case_hex != a.case_hex {
        return Err(ExpiryError::Pending(
            "decision record is for another case".into(),
        ));
    }
    let want = hex::encode(d.digest());
    let in_record: HashSet<&str> = d.accept_hashes.iter().map(String::as_str).collect();
    let mut members: BTreeSet<String> = BTreeSet::new();
    let mut fetch: BTreeSet<String> = BTreeSet::new();
    for raw in votes {
        let Ok(e) = wire::verify(raw) else { continue };
        if !pool.contains(e.sender.as_str()) {
            continue;
        }
        let Msg::StallExpiry {
            case_id,
            funding_a,
            version,
            start_accept,
            deadline_secs,
            decision,
        } = &e.msg
        else {
            continue;
        };
        if *case_id != a.case_hex
            || *funding_a != d.funding_a
            || *version != d.version
            || *deadline_secs != d.deadline_secs
            || *decision != want
        {
            continue;
        }
        if !in_record.contains(start_accept.as_str()) {
            continue; // the start must be a verified, eligible accept of this record
        }
        let Some(acc_raw) = accepts_by_hash.get(start_accept) else {
            fetch.insert(start_accept.clone());
            continue;
        };
        let ok = signed_accept_hash(acc_raw) == *start_accept
            && wire::verify(acc_raw).ok().is_some_and(|ae| {
                matches!(&ae.msg, Msg::Accept { case_id, .. } if *case_id == a.case_hex)
                    && open_signed_accept(a, &ae.sender, acc_raw).is_some()
            });
        if ok {
            members.insert(e.sender.clone());
        }
    }
    let majority = pool.len() / 2 + 1;
    if members.len() >= majority {
        return Ok(members.len());
    }
    if !fetch.is_empty() {
        return Err(ExpiryError::Incomplete {
            fetch: fetch.into_iter().collect(),
        });
    }
    Err(ExpiryError::Pending(format!(
        "expiry voted by {} of {} pool members on this record, {majority} needed",
        members.len(),
        pool.len()
    )))
}

/// Direct witness votes for a roster's set version, deterministic in arrival order (see
/// `verify_active_stall`). Members whose signed records conflict are left out.
pub fn direct_witness_votes(
    a: &Alerted,
    roster: &Rostered,
    raws: &[Vec<u8>],
    pool_members: &[String],
) -> std::collections::HashMap<String, std::collections::HashSet<String>> {
    use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
    let embedded = parse_embedded_witness_lists(
        &a.case_hex,
        roster.set_version,
        pool_members,
        &roster.witness_lists,
    )
    .unwrap_or_default();
    let mut records: BTreeMap<String, BTreeSet<Vec<String>>> = BTreeMap::new();
    for raw in raws {
        let Ok(w) = wire::verify(raw) else { continue };
        let Msg::AcceptWitness {
            case_id,
            set_version,
            witnessed,
            ..
        } = w.msg
        else {
            continue;
        };
        if case_id != a.case_hex
            || set_version != roster.set_version
            || !pool_members.contains(&w.sender)
        {
            continue;
        }
        let mut list = witnessed;
        list.sort();
        list.dedup();
        records.entry(w.sender).or_default().insert(list);
    }
    let mut out: HashMap<String, HashSet<String>> = HashMap::new();
    for (member, lists) in records {
        if lists.len() != 1 {
            continue; // two different signed lists from one member
        }
        let only: HashSet<String> = lists.into_iter().next().unwrap().into_iter().collect();
        if embedded.get(&member).is_some_and(|e| *e != only) {
            continue; // direct record conflicts with the one embedded in the roster
        }
        out.insert(member, only);
    }
    out
}

/// Everything the stall-proof replay needs besides the rosters and notices. Accepts and witness
/// lists are the original signed envelopes; the replay rebuilds eligibility and witness evidence
/// from them, never from pre-parsed state.
pub struct StallReplay<'a> {
    /// Responder key -> its raw signed accept, as ingested.
    pub accepts_raw: &'a std::collections::HashMap<String, Vec<u8>>,
    pub standings:
        &'a std::collections::HashMap<String, (u32, crate::seat_rank::ResponderStanding)>,
    pub released: &'a std::collections::HashSet<String>,
    pub twofa_keys: &'a std::collections::HashMap<String, crate::twofa::TwoFaKey>,
    pub utxo: &'a dyn Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    pub is_bond_busy: &'a dyn Fn(&str) -> bool,
    pub check_height: u32,
    pub min_bond: u64,
    pub fallback_margin: u32,
    pub test_labor_pk: Option<&'a str>,
    /// Raw signed `Msg::AcceptWitness` envelopes from pool members (first per member stands).
    pub witnesses_raw: &'a [Vec<u8>],
    pub pool_members: &'a [String],
}

/// Why an active-stall proof did not hold.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum StallProofError {
    /// Not a proof (wrong transcript, no prior-delivery majority, corrected, not eligible, …).
    Refused(String),
    /// The successor binds notices the verifier was not handed: fetch these digests and retry.
    /// A partial replay never decides against the caller.
    Incomplete { fetch: Vec<String> },
}

impl std::fmt::Display for StallProofError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StallProofError::Refused(s) => f.write_str(s),
            StallProofError::Incomplete { fetch } => {
                write!(f, "fetch {} bound notice(s) and retry", fetch.len())
            }
        }
    }
}

/// Open a raw caller-signed `Msg::Roster` for this case.
pub fn open_caller_roster(a: &Alerted, raw: &[u8]) -> Result<Rostered, String> {
    let env = wire::verify(raw)?;
    if env.sender != a.caller {
        return Err("roster is not signed by the caller".into());
    }
    match &env.msg {
        Msg::Roster { case_id, .. } if *case_id == a.case_hex => {}
        _ => return Err("not a roster for this case".into()),
    }
    Rostered::from_msg(&env.msg).ok_or_else(|| "malformed roster".into())
}

/// Proof of an active stall (§3.6 "Active stall"), from raw signed envelopes only.
///
/// `prev_raw` is the caller-signed roster at correction index k and `succ_raw` the caller-signed
/// reissue k+1 (>= 1) of the same set version. A key X is proven omitted when:
/// - X is absent from both rosters (a disputed priority for a listed candidate is not this);
/// - a majority of distinct pool members each signed a `RosterOmission` against exactly the
///   predecessor (case, set version, correction index k, roster digest) naming X and carrying X's
///   exact signed accept (signer X, this case, the bond and MuSig key the replay uses);
/// - each of those notices is bound by digest in the successor's `answered_omissions`: prior delivery
///   is shown for every counted member, never inferred from later gossip. Unbound notices count for
///   nothing; a duplicate relay of the same notice counts once and invalidates nothing;
/// - the ordinary ranking replay on the successor, built from this same transcript with the proven
///   keys flagged, refuses it for omitting them (eligibility, releases, majority witness, and for a
///   classed roster the receipt cuts embedded in it).
///
/// Returns the proven keys; one suffices for the row. If the successor binds notices that were not
/// supplied and the supplied ones do not prove anything, the answer is `Incomplete`, never a refusal.
pub fn verify_active_stall(
    a: &Alerted,
    prev_raw: &[u8],
    succ_raw: &[u8],
    notices_raw: &[Vec<u8>],
    env: &StallReplay<'_>,
) -> Result<Vec<String>, StallProofError> {
    use std::collections::{BTreeMap, BTreeSet, HashSet};
    let refuse = |s: &str| StallProofError::Refused(s.to_string());
    let prev = open_caller_roster(a, prev_raw).map_err(|e| refuse(&format!("predecessor: {e}")))?;
    let succ = open_caller_roster(a, succ_raw).map_err(|e| refuse(&format!("successor: {e}")))?;
    if succ.set_version != prev.set_version || succ.reissue == 0 || succ.reissue != prev.reissue + 1
    {
        return Err(refuse(
            "successor is not the next reissue of the preceding roster",
        ));
    }
    let pool: HashSet<&str> = env.pool_members.iter().map(String::as_str).collect();
    if pool.is_empty() {
        return Err(refuse("empty pool"));
    }
    let majority = pool.len() / 2 + 1;
    let prev_dig = hex::encode(roster_digest(a, &prev));
    let bound: HashSet<&str> = succ.answered_omissions.iter().map(String::as_str).collect();
    let in_prev: HashSet<&str> = prev.candidates.iter().map(String::as_str).collect();
    let in_succ: HashSet<&str> = succ.candidates.iter().map(String::as_str).collect();

    // eligibility from the original signed accepts, hashed canonically
    let accepts: std::collections::HashMap<String, AcceptInfo> = env
        .accepts_raw
        .iter()
        .filter_map(|(pk, raw)| open_signed_accept(a, pk, raw).map(|i| (pk.clone(), i)))
        .collect();
    // witness evidence from the original signed AcceptWitness envelopes for this set version,
    // independent of arrival order: identical records count once; a member with two different
    // signed lists (directly, or a direct list differing from its list embedded in the successor)
    // is in conflict and its direct vote is excluded until reconciled. The pool denominator stays full.
    let witnesses = direct_witness_votes(a, &succ, env.witnesses_raw, env.pool_members);

    // key -> members with a bound, valid notice for it carrying exactly the replay's accept
    let mut delivered: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    let mut supplied: HashSet<String> = HashSet::new();
    for raw in notices_raw {
        let dig = hex::encode(roster_omission_digest(raw));
        if !supplied.insert(dig.clone()) {
            continue; // duplicate relay: count once
        }
        if !bound.contains(dig.as_str()) {
            continue; // no evidence the caller had it before signing
        }
        let Ok(e) = wire::verify(raw) else { continue };
        if !pool.contains(e.sender.as_str()) {
            continue;
        }
        let Msg::RosterOmission {
            case_id,
            set_version,
            reissue,
            roster_digest: rd,
            missing,
            missing_accepts,
            ..
        } = &e.msg
        else {
            continue;
        };
        if *case_id != a.case_hex
            || *set_version != prev.set_version
            || *reissue != prev.reissue
            || *rd != prev_dig
        {
            continue; // not a delivery record against exactly this predecessor
        }
        for x in missing {
            if in_prev.contains(x.as_str()) || in_succ.contains(x.as_str()) {
                continue;
            }
            // the replay's accept for X, by canonical hash; no hash, no proof
            let Some(info) = accepts.get(x) else { continue };
            if info.accept_hash.is_empty() {
                continue;
            }
            let carries_exact = missing_accepts.iter().any(|b| {
                wire::unb64(b)
                    .and_then(|r| open_signed_accept(a, x, &r))
                    .is_some_and(|carried| carried.accept_hash == info.accept_hash)
            });
            if carries_exact {
                delivered
                    .entry(x.clone())
                    .or_default()
                    .insert(e.sender.clone());
            }
        }
    }
    let proven: Vec<String> = delivered
        .into_iter()
        .filter(|(_, m)| m.len() >= majority)
        .map(|(k, _)| k)
        .collect();
    if proven.is_empty() {
        let mut fetch: Vec<String> = succ
            .answered_omissions
            .iter()
            .filter(|d| !supplied.contains(*d))
            .cloned()
            .collect();
        fetch.sort();
        fetch.dedup();
        return Err(if fetch.is_empty() {
            refuse("no omission is proven against this reissue: prior delivery by a majority is not shown")
        } else {
            StallProofError::Incomplete { fetch }
        });
    }
    let flagged: HashSet<String> = proven.iter().cloned().collect();
    let answered: HashSet<String> = succ.answered_omissions.iter().cloned().collect();
    let ctx = RosterRankingCtx {
        alerted: a,
        roster: &succ,
        prev_roster: None,
        accepts: &accepts,
        standings: env.standings,
        released: env.released,
        twofa_keys: env.twofa_keys,
        utxo: env.utxo,
        is_bond_busy: env.is_bond_busy,
        check_height: env.check_height,
        min_bond: env.min_bond,
        fallback_margin: env.fallback_margin,
        test_labor_pk: env.test_labor_pk,
        omission_witness: Some(OmissionWitness {
            direct_witnesses: &witnesses,
            pool_members: env.pool_members,
            previously_flagged: &flagged,
            prev_omission_digests: &answered,
        }),
    };
    match verify_roster_ranking(&ctx) {
        Err(RankingError::Omission { missing, .. }) => {
            let still: Vec<String> = proven.into_iter().filter(|k| missing.contains(k)).collect();
            if still.is_empty() {
                Err(refuse(
                    "the replay does not find the noticed keys eligible and majority-witnessed",
                ))
            } else {
                Ok(still)
            }
        }
        Err(RankingError::Invalid(e)) => Err(refuse(&format!(
            "successor fails replay for another reason: {e}"
        ))),
        Ok(_) => Err(refuse("the replay accepts the successor")),
    }
}

pub struct RosterRankingCtx<'a> {
    pub alerted: &'a Alerted,
    pub roster: &'a Rostered,
    pub prev_roster: Option<&'a Rostered>,
    pub accepts: &'a std::collections::HashMap<String, AcceptInfo>,
    pub standings:
        &'a std::collections::HashMap<String, (u32, crate::seat_rank::ResponderStanding)>,
    pub released: &'a std::collections::HashSet<String>,
    pub twofa_keys: &'a std::collections::HashMap<String, crate::twofa::TwoFaKey>,
    pub utxo: &'a dyn Fn(&OutPoint) -> Option<bitcoin::TxOut>,
    pub is_bond_busy: &'a dyn Fn(&str) -> bool,
    pub check_height: u32,
    pub min_bond: u64,
    pub fallback_margin: u32,
    pub test_labor_pk: Option<&'a str>,
    pub omission_witness: Option<OmissionWitness<'a>>,
}

/// Verifies committed `roster.candidates` completeness against majority-witnessed accepters and
/// re-runs deterministic seat selection so neither caller nor a griefer stalls or cherry-picks (§3.6 / §5.2).
pub fn verify_roster_ranking(ctx: &RosterRankingCtx<'_>) -> Result<RankingOk, RankingError> {
    use std::collections::{HashMap, HashSet};
    let offer_opt = ctx.alerted.template.service_offer.as_ref();
    if ctx.roster.reissue > MAX_OMISSION_REISSUES {
        return Err(RankingError::Invalid(format!(
            "roster reissue {} exceeds maximum {MAX_OMISSION_REISSUES}",
            ctx.roster.reissue
        )));
    }
    if ctx.roster.reissue == 0 && !ctx.roster.answered_omissions.is_empty() {
        return Err(RankingError::Invalid(
            "initial roster (reissue 0) must not carry answered_omissions".into(),
        ));
    }
    if ctx.roster.reissue > 0 {
        if ctx.roster.answered_omissions.is_empty() {
            return Err(RankingError::Invalid(
                "re-issued roster must carry answered_omissions digests".into(),
            ));
        }
        let mut seen_digs: HashSet<&str> = HashSet::new();
        for d in &ctx.roster.answered_omissions {
            if wire::h32(d).is_none() {
                return Err(RankingError::Invalid(
                    "re-issued roster answered_omissions contains invalid 32-byte hex digest"
                        .into(),
                ));
            }
            if !seen_digs.insert(d.as_str()) {
                return Err(RankingError::Invalid(
                    "re-issued roster answered_omissions contains duplicate digest".into(),
                ));
            }
        }
        if let Some(ow) = &ctx.omission_witness {
            if !ow.prev_omission_digests.is_empty()
                && !ctx
                    .roster
                    .answered_omissions
                    .iter()
                    .any(|d| ow.prev_omission_digests.contains(d))
            {
                return Err(RankingError::Invalid(
                    "re-issued roster answered_omissions does not reference any observed RosterOmission for prior reissue".into(),
                ));
            }
        }
    }
    if ctx.roster.candidates.is_empty() {
        return Err(RankingError::Invalid(
            "roster missing committed candidate list".into(),
        ));
    }
    let funded_sp1 = match offer_opt {
        Some(offer) => Some(funded_sp1_packages(offer).map_err(RankingError::Invalid)?),
        None => None,
    };

    let secp = Secp256k1::verification_only();
    let oracle = wire::xonly(&ctx.alerted.oracle_key)
        .ok_or_else(|| RankingError::Invalid("oracle key".into()))?;
    let mut seen_cands: HashSet<&str> = HashSet::new();
    let mut seen_bonds: HashSet<OutPoint> = HashSet::new();
    let mut rank_cands = Vec::with_capacity(ctx.roster.candidates.len());
    let mut accept_bonds = HashMap::new();
    let mut accept_packages = HashMap::new();

    for (idx, who) in ctx.roster.candidates.iter().enumerate() {
        if !seen_cands.insert(who.as_str()) {
            return Err(RankingError::Invalid(
                "duplicate responder in roster candidates".into(),
            ));
        }
        if ctx.released.contains(who) {
            return Err(RankingError::Invalid(format!(
                "candidate {idx} already released this case"
            )));
        }
        let acc = ctx.accepts.get(who).ok_or_else(|| {
            RankingError::Invalid(format!("candidate {idx} never accepted this case"))
        })?;
        if (ctx.is_bond_busy)(&acc.bond) {
            return Err(RankingError::Invalid(format!(
                "candidate {idx} has a busy bond on another open case"
            )));
        }
        if let Some(ref funded) = funded_sp1 {
            if !acc.offered_packages.iter().any(|c| funded.contains(c)) {
                return Err(RankingError::Invalid(format!(
                    "candidate {idx} has no overlap with funded SP1 packages"
                )));
            }
        }
        let (ls, clean) = match ctx.standings.get(who) {
            Some((ls, st)) => match st.status_at(ctx.check_height) {
                crate::seat_rank::StandingStatus::Suspended
                | crate::seat_rank::StandingStatus::CooldownUntil(_) => {
                    return Err(RankingError::Invalid(format!(
                        "candidate {idx} is suspended or in cooldown"
                    )));
                }
                _ => (*ls, st.is_clean_at(ctx.check_height)),
            },
            None => (0, true),
        };
        let ls = ls.max(if ctx.test_labor_pk == Some(who.as_str()) {
            5
        } else {
            0
        });
        let (op, bond_sats) = verify_accept_bond_and_2fa(
            &format!("candidate {idx}"),
            who,
            acc,
            &ctx.alerted.case_hex,
            &oracle,
            &secp,
            ctx.utxo,
            ctx.check_height,
            ctx.min_bond,
            ctx.fallback_margin,
            ctx.twofa_keys,
        )
        .map_err(RankingError::Invalid)?;
        if !seen_bonds.insert(op) {
            return Err(RankingError::Invalid(format!(
                "candidate {idx} shares a duplicate bond outpoint"
            )));
        }
        rank_cands.push(crate::seat_rank::SeatCandidate {
            pubkey: who.clone(),
            labor_score: ls,
            clean_no_show: clean,
            claimed_eta_secs: acc.claimed_eta_secs,
            bond_sats,
            accept_hash: if acc.accept_hash.is_empty() {
                who.clone()
            } else {
                acc.accept_hash.clone()
            },
        });
        accept_bonds.insert(who.clone(), acc.bond.clone());
        accept_packages.insert(who.clone(), acc.offered_packages.clone());
    }

    for seat in &ctx.roster.seats {
        if !seen_cands.contains(seat.as_str()) {
            return Err(RankingError::Invalid(format!(
                "seated responder {} absent from roster candidates",
                &seat[..8.min(seat.len())]
            )));
        }
    }

    let mut waived_omissions = Vec::new();
    if let Some(ow) = &ctx.omission_witness {
        let embedded = parse_embedded_witness_lists(
            &ctx.alerted.case_hex,
            ctx.roster.set_version,
            ow.pool_members,
            &ctx.roster.witness_lists,
        )
        .map_err(RankingError::Invalid)?;
        let mut merged_witnesses: HashMap<String, HashSet<String>> = embedded;
        for (member, ws) in ow.direct_witnesses {
            if ow.pool_members.contains(member) {
                merged_witnesses
                    .entry(member.clone())
                    .or_default()
                    .extend(ws.iter().cloned());
            }
        }
        let pool_size = ow.pool_members.len();
        if pool_size > 0 {
            let majority = pool_size / 2 + 1;
            let mut must_refuse = Vec::new();
            let mut omitted_pks: Vec<&str> = ctx
                .accepts
                .keys()
                .filter(|pk| !seen_cands.contains(pk.as_str()))
                .map(String::as_str)
                .collect();
            omitted_pks.sort();
            for cand_pk in omitted_pks {
                let witnesses = merged_witnesses
                    .values()
                    .filter(|s| s.contains(cand_pk))
                    .count();
                if witnesses < majority {
                    continue;
                }
                let acc = &ctx.accepts[cand_pk];
                let Some(op) = is_omitted_candidate_eligible(
                    cand_pk,
                    acc,
                    ctx.alerted,
                    &oracle,
                    &secp,
                    funded_sp1.as_deref(),
                    ctx.standings,
                    ctx.released,
                    ctx.twofa_keys,
                    ctx.utxo,
                    ctx.is_bond_busy,
                    ctx.check_height,
                    ctx.min_bond,
                    ctx.fallback_margin,
                ) else {
                    continue;
                };
                if seen_bonds.contains(&op) {
                    continue;
                }
                if ctx.roster.reissue < MAX_OMISSION_REISSUES
                    || ow.previously_flagged.contains(cand_pk)
                {
                    must_refuse.push(cand_pk.to_string());
                } else {
                    waived_omissions.push(cand_pk.to_string());
                }
            }
            if !must_refuse.is_empty() {
                let first = &must_refuse[0];
                return Err(RankingError::Omission {
                    detail: format!(
                        "roster omitted majority-witnessed eligible candidate {} ({} total missing)",
                        &first[..8.min(first.len())],
                        must_refuse.len()
                    ),
                    missing: must_refuse,
                });
            }
        }
    }

    if let Some(offer) = offer_opt {
        let expected_seats = if ctx.roster.set_version == 0 {
            let classes = &ctx.alerted.template.seat_classes;
            let timely = if classes.is_empty() {
                HashSet::new()
            } else {
                let ow = ctx.omission_witness.as_ref().ok_or_else(|| {
                    RankingError::Invalid("bar cut requires pool identities".into())
                })?;
                bar_majority(
                    &ctx.alerted.case_hex,
                    ow.pool_members,
                    &ctx.roster.witness_lists,
                )
                .map_err(RankingError::Invalid)?
            };
            select_sp1_seats(
                offer,
                &rank_cands,
                &accept_bonds,
                &accept_packages,
                classes,
                &timely,
            )
            .map_err(RankingError::Invalid)?
            .0
        } else {
            let prev = ctx.prev_roster.ok_or_else(|| {
                RankingError::Invalid(
                    "missing previous roster for replacement ranking verification".into(),
                )
            })?;
            let pinned: Vec<String> = prev
                .seats
                .iter()
                .filter(|s| !ctx.released.contains(*s))
                .cloned()
                .collect();
            let unpinned: Vec<_> = rank_cands
                .into_iter()
                .filter(|c| !pinned.contains(&c.pubkey))
                .collect();
            select_sp1_replacement_seats(
                offer,
                &pinned,
                &unpinned,
                &accept_packages,
                ctx.alerted.template.max_signers as usize,
            )
            .map_err(RankingError::Invalid)?
        };
        if expected_seats != ctx.roster.seats {
            return Err(RankingError::Invalid(format!(
                "SP1 roster seats {:?} do not match deterministic reserve_seats ranking {:?}",
                ctx.roster.seats, expected_seats
            )));
        }
    } else {
        let max_signers = ctx.alerted.template.max_signers as usize;
        let expected_seats = if ctx.roster.set_version == 0 {
            let classes = &ctx.alerted.template.seat_classes;
            let timely = if classes.is_empty() {
                HashSet::new()
            } else {
                let ow = ctx.omission_witness.as_ref().ok_or_else(|| {
                    RankingError::Invalid("bar cut requires pool identities".into())
                })?;
                bar_majority(
                    &ctx.alerted.case_hex,
                    ow.pool_members,
                    &ctx.roster.witness_lists,
                )
                .map_err(RankingError::Invalid)?
            };
            select_ordinary_seats(&rank_cands, max_signers, classes, &timely)
        } else {
            let prev = ctx.prev_roster.ok_or_else(|| {
                RankingError::Invalid(
                    "missing previous roster for replacement ranking verification".into(),
                )
            })?;
            let pinned: Vec<String> = prev
                .seats
                .iter()
                .filter(|s| !ctx.released.contains(*s))
                .cloned()
                .collect();
            let unpinned: Vec<_> = rank_cands
                .into_iter()
                .filter(|c| !pinned.contains(&c.pubkey))
                .collect();
            select_ordinary_replacement_seats(&pinned, &unpinned, max_signers)
        };
        if expected_seats != ctx.roster.seats {
            return Err(RankingError::Invalid(format!(
                "ordinary roster seats {:?} do not match deterministic §5.2 ranking {:?}",
                ctx.roster.seats, expected_seats
            )));
        }
    }
    Ok(RankingOk { waived_omissions })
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
    let rec = bitcoin::script::PushBytesBuf::try_from(crate::ledger::incident_record(&a.case_id))
        .expect("37 bytes");
    t.output.push(bitcoin::TxOut {
        value: bitcoin::Amount::ZERO,
        script_pubkey: ScriptBuf::new_op_return(&rec),
    });
    t
}

/// Protected distribution template for this case (Appendix B.1 / §11.7.1): oracle threshold + majority
/// of committed archivists, or caller's cold key (`wallet_key`) after `PROTECTED_COLD_DELAY` blocks.
pub fn protected_template(
    a: &Alerted,
    r: &Rostered,
) -> Option<bitaid_core::protected::ProtectedTemplate> {
    let mut ks: Vec<bitcoin::XOnlyPublicKey> =
        r.archivists.iter().filter_map(|x| wire::xonly(x)).collect();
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
) -> Option<(
    bitaid_core::tree::ScriptTree,
    bitaid_core::scripts::KeyPolicy,
)> {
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

    /// A minimal valid template around an SP1 offer, for template checks.
    fn mk_template_for_classes(offer: ServiceOffer) -> Template {
        Template {
            pots: [50_000, offer.caller_reward, offer.caller_bounty],
            intervener_pct: offer.intervener_pct,
            good_faith_pct: offer.good_faith_pct,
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
            seat_classes: vec![],
            stall: None,
        }
    }

    #[test]
    fn stall_terms_are_gated_and_fixed_for_the_prototype() {
        let mut t = Template {
            pots: [50_000, 200_000, 100_000],
            intervener_pct: 70,
            good_faith_pct: 10,
            max_signers: 2,
            joining_window: 20,
            dispute_blocks: 6,
            arb_fee: 20_000,
            refund_delay: 200,
            refund_xpub: "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp".into(),
            commit_blocks: 6,
            reveal_blocks: 6,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 6,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        };
        let base = t.check();
        // off by default, and an old template without the field reads the same
        let json = serde_json::to_string(&t).unwrap();
        assert!(
            !json.contains("stall"),
            "absent field stays absent on the wire"
        );
        let terms = |d: u32, c: u8, fee: u64| wire::StallTerms {
            stall_deadline_secs: d,
            stall_corrections: c,
            stall_commission_sats: fee,
        };
        t.stall = Some(terms(180, 2, 0));
        assert_eq!(
            t.check(),
            base,
            "180 s for a 20 s window, two corrections, zero dev commission"
        );
        t.stall = Some(terms(180, 2, 2_000));
        assert_eq!(t.check(), base, "an explicit 2,000 sat quote");
        t.stall = Some(terms(120, 2, 0));
        assert!(t.check().unwrap_err().contains("must be 180"));
        t.stall = Some(terms(180, 3, 0));
        assert!(t.check().unwrap_err().contains("stall_corrections"));
        t.stall = Some(terms(180, 2, 0));
        let back: Template = serde_json::from_str(&serde_json::to_string(&t).unwrap()).unwrap();
        assert_eq!(back.stall, t.stall);
    }

    #[test]
    fn sp1_seat_classes_use_bond_labor_and_the_witnessed_cut() {
        use std::collections::HashSet;
        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::Medical,
                    endpoint: "med".into(),
                    split_bps: 6_000,
                },
                PackageSpec {
                    code: PackageCode::RescueAndTransport,
                    endpoint: "tr".into(),
                    split_bps: 4_000,
                },
            ],
            caller_bounty: 100_000,
            caller_reward: 400_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 3,
            frozen: false,
            insurer_layers: vec![],
        };
        let med = PackageCode::Medical.as_u8();
        let rc = |pk: &str, labor: u32, bond: u64| crate::seat_rank::SeatCandidate {
            pubkey: pk.into(),
            labor_score: labor,
            clean_no_show: true,
            claimed_eta_secs: 60,
            bond_sats: bond,
            accept_hash: format!("h-{pk}"),
        };
        // m1 outranks m2 for Medical; only m2 carries a 2M bond
        let cands = vec![
            rc("m1", 9, 1_000_000),
            rc("m2", 8, 2_000_000),
            rc("t1", 7, 1_000_000),
            rc("x", 1, 1_000_000),
        ];
        let bonds: HashMap<String, String> = cands
            .iter()
            .map(|c| (c.pubkey.clone(), format!("bond-{}", c.pubkey)))
            .collect();
        let pk = |v: &[PackageCode]| v.to_vec();
        let pkgs: HashMap<String, Vec<PackageCode>> = [
            ("m1".to_string(), pk(&[PackageCode::Medical])),
            ("m2".to_string(), pk(&[PackageCode::Medical])),
            ("t1".to_string(), pk(&[PackageCode::RescueAndTransport])),
            (
                "x".to_string(),
                pk(&[PackageCode::Medical, PackageCode::RescueAndTransport]),
            ),
        ]
        .into();
        let class = vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 2_000_000,
            min_labor: 0,
            package: Some(med),
        }];
        let all: HashSet<String> = cands.iter().map(|c| c.accept_hash.clone()).collect();
        // no classes: plain rank puts m1 on Medical
        let (plain, _) =
            select_sp1_seats(&offer, &cands, &bonds, &pkgs, &[], &HashSet::new()).unwrap();
        assert!(plain.contains(&"m1".to_string()) && plain.contains(&"t1".to_string()));
        // timely and qualifying: m2 takes the restricted Medical primary
        let (seated, uncovered) =
            select_sp1_seats(&offer, &cands, &bonds, &pkgs, &class, &all).unwrap();
        assert!(uncovered.is_empty());
        assert!(
            seated.contains(&"m2".to_string()) && seated.contains(&"t1".to_string()),
            "{seated:?}"
        );
        // m2 qualified by bond but the pool did not witness it within the cut: no priority
        let late: HashSet<String> = all.iter().filter(|h| *h != "h-m2").cloned().collect();
        let (seated_late, _) =
            select_sp1_seats(&offer, &cands, &bonds, &pkgs, &class, &late).unwrap();
        assert!(seated_late.contains(&"m1".to_string()), "{seated_late:?}");

        // template checks for SP1 classes
        let mut t = mk_template_for_classes(offer.clone());
        t.seat_classes = class.clone();
        assert!(t.check().is_ok(), "{:?}", t.check());
        t.seat_classes = vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 1,
            min_labor: 0,
            package: None,
        }];
        assert!(t.check().unwrap_err().contains("must name a package"));
        t.seat_classes = vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 1,
            min_labor: 0,
            package: Some(1),
        }];
        assert!(t.check().is_err(), "a package the offer does not fund");
        t.seat_classes = vec![wire::SeatClass {
            count: 3,
            min_bond_sats: 1,
            min_labor: 0,
            package: Some(med),
        }];
        assert!(
            t.check().is_err(),
            "more restricted seats than the package or the cap allows"
        );
        // an ordinary template may not name a package
        let mut o = mk_template_for_classes(offer);
        o.service_offer = None;
        o.seat_classes = vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 1,
            min_labor: 0,
            package: Some(med),
        }];
        assert!(o.check().unwrap_err().contains("no service offer"));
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
            let t = bitaid_core::outputs::bond_with(
                &secp,
                &pol,
                &c.x_only_public_key().0,
                &oracle_xo,
                bf,
            );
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
        let utxos: HashMap<OutPoint, TxOut> =
            [(b0_op, b0_out), (b1_op, b1_out), (b2_op, b2_out)].into();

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
            insurer_layers: vec![],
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
            seat_classes: vec![],
            stall: None,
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
            preferred_key: String::new(),
            fallback_height: bf + 500,
        };

        let mk_acc = |mk: &Keypair,
                      sc: &Keypair,
                      c: &Keypair,
                      op: OutPoint,
                      pkgs: Vec<PackageCode>| AcceptInfo {
            musig_key: hex::encode(mk.public_key().serialize()),
            payout_spk: ScriptBuf::new_p2tr(&secp, c.x_only_public_key().0, None).to_hex_string(),
            bond: op.to_string(),
            bond_scoped: xo_hex(sc),
            bond_cold: xo_hex(c),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: pkgs,
            claimed_eta_secs: 120,
            accept_hash: xo_hex(c),
            twofa_sig: None,
            twofa_digest: None,
        };
        let acc0 = mk_acc(&r0_mk, &r0_sc, &r0_c, b0_op, vec![PackageCode::Medical]);
        let acc1 = mk_acc(
            &r1_mk,
            &r1_sc,
            &r1_c,
            b1_op,
            vec![PackageCode::RescueAndTransport],
        );
        let acc2_bad_pkg = mk_acc(
            &r2_mk,
            &r2_sc,
            &r2_c,
            b2_op,
            vec![PackageCode::PersonalSecurity],
        );
        let acc2_dup_bond = mk_acc(
            &r2_mk,
            &r0_sc,
            &r0_c,
            b0_op,
            vec![PackageCode::RescueAndTransport],
        );

        let mk_roster = |seats: Vec<String>, mks: Vec<&Keypair>, accs: &[&AcceptInfo]| {
            let mut r = Rostered {
                set_version: 0,
                seats,
                musig_keys: mks
                    .iter()
                    .map(|k| point_from(&hex::encode(k.public_key().serialize())).unwrap())
                    .collect(),
                payout_spks: accs
                    .iter()
                    .map(|a| ScriptBuf::from_hex(&a.payout_spk).unwrap())
                    .collect(),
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
                candidates: vec![],
                reissue: 0,
                dropped_faults: vec![],
                witness_lists: vec![],
                answered_omissions: vec![],
            };
            r.incident_txid = incident_tx(&alerted, &r).compute_txid();
            r
        };

        // 1. Valid 2-seat SP1 roster passes.
        let r_ok = mk_roster(
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![&r0_mk, &r1_mk],
            &[&acc0, &acc1],
        );
        let map_ok: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), acc0.clone()),
            (xo_hex(&r1_id), acc1.clone()),
        ]
        .into();
        assert!(check_roster(
            &alerted,
            &r_ok,
            &map_ok,
            |op| utxos.get(op).cloned(),
            tip,
            1_000_000,
            100,
            &HashMap::new()
        )
        .is_ok());

        // 2. Seat with incompatible offered_packages is refused.
        let r_bad_pkg = mk_roster(
            vec![xo_hex(&r0_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r2_mk],
            &[&acc0, &acc2_bad_pkg],
        );
        let map_bad_pkg: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), acc0.clone()),
            (xo_hex(&r2_id), acc2_bad_pkg),
        ]
        .into();
        let err = check_roster(
            &alerted,
            &r_bad_pkg,
            &map_bad_pkg,
            |op| utxos.get(op).cloned(),
            tip,
            1_000_000,
            100,
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("offered_packages"), "unexpected error: {err}");

        // 3. Duplicate bond across two seats is refused.
        let r_dup = mk_roster(
            vec![xo_hex(&r0_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r2_mk],
            &[&acc0, &acc2_dup_bond],
        );
        let map_dup: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), acc0.clone()),
            (xo_hex(&r2_id), acc2_dup_bond),
        ]
        .into();
        let err = check_roster(
            &alerted,
            &r_dup,
            &map_dup,
            |op| utxos.get(op).cloned(),
            tip,
            1_000_000,
            100,
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("duplicate bond"), "unexpected error: {err}");

        // 4. Roster exceeding offer.max_seats (3 > 2, even though Template.max_signers == 4) is refused.
        let acc2_ok = mk_acc(&r2_mk, &r2_sc, &r2_c, b2_op, vec![PackageCode::Medical]);
        let r_too_many = mk_roster(
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk, &r2_mk],
            &[&acc0, &acc1, &acc2_ok],
        );
        let map_too_many: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), acc0),
            (xo_hex(&r1_id), acc1),
            (xo_hex(&r2_id), acc2_ok),
        ]
        .into();
        let err = check_roster(
            &alerted,
            &r_too_many,
            &map_too_many,
            |op| utxos.get(op).cloned(),
            tip,
            1_000_000,
            100,
            &HashMap::new(),
        )
        .unwrap_err();
        assert!(err.contains("max 2"), "unexpected error: {err}");
    }

    #[test]
    fn sp1_verify_roster_ranking_rejects_accomplice_and_omission_and_accepts_release() {
        use bitaid_core::packages::{
            PackageCode, PackageSpec, ServiceOffer, SP1_CATALOGUE_VERSION,
        };
        use std::collections::{HashMap, HashSet};

        let secp = Secp256k1::new();
        let (caller, caller_w, oracle_kp, attest_kp) = (kp(1), kp(2), kp(3), kp(4));
        let (r0_id, r1_id, r2_id) = (kp(10), kp(11), kp(12));
        let (r0_mk, r1_mk, r2_mk) = (kp(20), kp(21), kp(22));
        let (r0_sc, r1_sc, r2_sc) = (kp(30), kp(31), kp(32));
        let (r0_c, r1_c, r2_c) = (kp(40), kp(41), kp(42));
        let tip = 1_000u32;
        let bf = tip + 1_000;

        let mk_bond = |sc: &Keypair, c: &Keypair, sats: u64, vout: u32| {
            let pol = bitaid_core::scripts::KeyPolicy::single(sc.x_only_public_key().0);
            let spk = bitaid_core::outputs::bond_with(
                &secp,
                &pol,
                &c.x_only_public_key().0,
                &oracle_kp.x_only_public_key().0,
                bf,
            )
            .script_pubkey();
            let op = OutPoint {
                txid: Txid::from_str(&"33".repeat(32)).unwrap(),
                vout,
            };
            (
                op,
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(sats),
                    script_pubkey: spk,
                },
            )
        };
        let (b0_op, b0_out) = mk_bond(&r0_sc, &r0_c, 3_000_000, 0);
        let (b1_op, b1_out) = mk_bond(&r1_sc, &r1_c, 2_000_000, 1);
        let (b2_op, b2_out) = mk_bond(&r2_sc, &r2_c, 1_500_000, 2);
        let utxos: HashMap<OutPoint, bitcoin::TxOut> =
            [(b0_op, b0_out), (b1_op, b1_out), (b2_op, b2_out)].into();

        let offer = ServiceOffer {
            catalogue_version: SP1_CATALOGUE_VERSION,
            packages: vec![
                PackageSpec {
                    code: PackageCode::Medical,
                    endpoint: "m".into(),
                    split_bps: 6_000,
                },
                PackageSpec {
                    code: PackageCode::RescueAndTransport,
                    endpoint: "t".into(),
                    split_bps: 4_000,
                },
            ],
            caller_bounty: 100_000,
            caller_reward: 400_000,
            intervener_pct: 70,
            good_faith_pct: 0,
            max_seats: 2,
            frozen: false,
            insurer_layers: vec![],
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
            stepdown_if_unfilled: true,
            endpoint_blocks: 0,
            service_offer: Some(offer),
            seat_classes: vec![],
            stall: None,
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
            preferred_key: String::new(),
            fallback_height: bf + 500,
        };
        let mk_acc = |mk: &Keypair,
                      sc: &Keypair,
                      c: &Keypair,
                      op: OutPoint,
                      pkgs: Vec<PackageCode>,
                      ah: &str| AcceptInfo {
            musig_key: hex::encode(mk.public_key().serialize()),
            payout_spk: ScriptBuf::new_p2tr(&secp, c.x_only_public_key().0, None).to_hex_string(),
            bond: op.to_string(),
            bond_scoped: xo_hex(sc),
            bond_cold: xo_hex(c),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: pkgs,
            claimed_eta_secs: 120,
            accept_hash: ah.into(),
            twofa_sig: None,
            twofa_digest: None,
        };
        // r0 (Medical, 3M bond), r1 (Transport, 2M bond), r2 (Medical, 1.5M bond - lower ranked!)
        let accs: HashMap<String, AcceptInfo> = [
            (
                xo_hex(&r0_id),
                mk_acc(
                    &r0_mk,
                    &r0_sc,
                    &r0_c,
                    b0_op,
                    vec![PackageCode::Medical],
                    "a0",
                ),
            ),
            (
                xo_hex(&r1_id),
                mk_acc(
                    &r1_mk,
                    &r1_sc,
                    &r1_c,
                    b1_op,
                    vec![PackageCode::RescueAndTransport],
                    "a1",
                ),
            ),
            (
                xo_hex(&r2_id),
                mk_acc(
                    &r2_mk,
                    &r2_sc,
                    &r2_c,
                    b2_op,
                    vec![PackageCode::Medical],
                    "a2",
                ),
            ),
        ]
        .into();

        let all_cands = vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)];
        let pool_members: Vec<String> = ["m0", "m1", "m2", "m3"]
            .into_iter()
            .map(String::from)
            .collect();
        let member_witnesses: HashMap<String, HashSet<String>> = ["m0", "m1", "m2"]
            .into_iter()
            .map(|m| (m.to_string(), all_cands.iter().cloned().collect()))
            .collect();
        let no_flagged: HashSet<String> = HashSet::new();
        let no_digests: HashSet<String> = HashSet::new();
        let standings = HashMap::new();
        let rel = HashSet::new();
        let twofa = HashMap::new();
        let utxo_fn = |op: &OutPoint| utxos.get(op).cloned();
        let busy_fn = |_: &str| false;

        let mk_roster = |ver: u32, seats: Vec<String>, cands: Vec<String>| Rostered {
            set_version: ver,
            seats,
            musig_keys: vec![],
            payout_spks: vec![],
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
            candidates: cands,
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };

        // 1. Valid SP1 roster picking [r0, r1] over [r0, r1, r2] passes
        let r_ok = mk_roster(0, vec![xo_hex(&r0_id), xo_hex(&r1_id)], all_cands.clone());
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_ok,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_fn,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .expect("canonical SP1 roster passes");

        // 2. Caller hand-picking accomplice [r2, r1] instead of [r0, r1] is rejected
        let r_bad = mk_roster(0, vec![xo_hex(&r2_id), xo_hex(&r1_id)], all_cands);
        assert!(verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_bad,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_fn,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .is_err());

        // 3. Omitting majority-witnessed r0 from candidates so r2 looks best is rejected
        let r_omit = mk_roster(
            0,
            vec![xo_hex(&r2_id), xo_hex(&r1_id)],
            vec![xo_hex(&r2_id), xo_hex(&r1_id)],
        );
        let omit_err = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_omit,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_fn,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .unwrap_err()
        .to_string();
        assert!(omit_err.contains("omitted"), "{omit_err}");

        // 4. Replacement after r0 sends Msg::Release seats [r1, r2] preserving pinned r1
        let mut rel_after = HashSet::new();
        rel_after.insert(xo_hex(&r0_id));
        let r_repl = mk_roster(
            1,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
        );
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_repl,
            prev_roster: Some(&r_ok),
            accepts: &accs,
            standings: &standings,
            released: &rel_after,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_fn,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .expect("SP1 replacement preserving pinned r1 and promoting r2 passes");
    }

    #[test]
    fn ordinary_verify_roster_ranking_rejects_accomplice_omission_busy_and_accepts_release() {
        use std::collections::{HashMap, HashSet};

        let secp = Secp256k1::new();
        let (caller, caller_w, oracle_kp, attest_kp) = (kp(1), kp(2), kp(3), kp(4));
        let (r0_id, r1_id, r2_id) = (kp(10), kp(11), kp(12));
        let (r0_mk, r1_mk, r2_mk) = (kp(20), kp(21), kp(22));
        let (r0_sc, r1_sc, r2_sc) = (kp(30), kp(31), kp(32));
        let (r0_c, r1_c, r2_c) = (kp(40), kp(41), kp(42));
        let tip = 1_000u32;
        let bf = tip + 1_000;

        let mk_bond = |sc: &Keypair, c: &Keypair, sats: u64, vout: u32| {
            let pol = bitaid_core::scripts::KeyPolicy::single(sc.x_only_public_key().0);
            let spk = bitaid_core::outputs::bond_with(
                &secp,
                &pol,
                &c.x_only_public_key().0,
                &oracle_kp.x_only_public_key().0,
                bf,
            )
            .script_pubkey();
            let op = OutPoint {
                txid: Txid::from_str(&"44".repeat(32)).unwrap(),
                vout,
            };
            (
                op,
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(sats),
                    script_pubkey: spk,
                },
            )
        };
        let (b0_op, b0_out) = mk_bond(&r0_sc, &r0_c, 3_000_000, 0);
        let (b1_op, b1_out) = mk_bond(&r1_sc, &r1_c, 2_000_000, 1);
        let (b2_op, b2_out) = mk_bond(&r2_sc, &r2_c, 1_500_000, 2);
        let utxos: HashMap<OutPoint, bitcoin::TxOut> =
            [(b0_op, b0_out), (b1_op, b1_out), (b2_op, b2_out)].into();

        let tmpl = wire::Template {
            pots: [50_000, 200_000, 100_000],
            intervener_pct: 70,
            good_faith_pct: 10,
            max_signers: 2,
            joining_window: 20,
            dispute_blocks: 6,
            arb_fee: 20_000,
            refund_delay: 200,
            refund_xpub: "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp".into(),
            commit_blocks: 6,
            reveal_blocks: 6,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 6,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        };
        let alerted = Alerted {
            case_hex: "de".repeat(32),
            case_id: [0xde; 32],
            caller: xo_hex(&caller),
            cell: "881f1d4887fffff".into(),
            place: "Town".into(),
            template: tmpl,
            funding: OutPoint {
                txid: Txid::from_str(&"45".repeat(32)).unwrap(),
                vout: 0,
            },
            funding_value: 350_000,
            wallet_key: xo_hex(&caller_w),
            scoped_key: xo_hex(&caller),
            oracle_key: xo_hex(&oracle_kp),
            attest_key: xo_hex(&attest_kp),
            preferred_key: String::new(),
            fallback_height: bf + 500,
        };
        let mk_acc = |mk: &Keypair, sc: &Keypair, c: &Keypair, op: OutPoint, ah: &str| AcceptInfo {
            musig_key: hex::encode(mk.public_key().serialize()),
            payout_spk: hex::encode([0x51, 0x20]),
            bond: op.to_string(),
            bond_scoped: xo_hex(sc),
            bond_cold: xo_hex(c),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            twofa_sig: None,
            twofa_digest: None,
            offered_packages: vec![],
            claimed_eta_secs: 100,
            accept_hash: ah.into(),
        };
        let accs: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), mk_acc(&r0_mk, &r0_sc, &r0_c, b0_op, "h0")),
            (xo_hex(&r1_id), mk_acc(&r1_mk, &r1_sc, &r1_c, b1_op, "h1")),
            (xo_hex(&r2_id), mk_acc(&r2_mk, &r2_sc, &r2_c, b2_op, "h2")),
        ]
        .into();
        let all_cands = vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)];
        let pool_members: Vec<String> = ["m0", "m1", "m2", "m3"]
            .into_iter()
            .map(String::from)
            .collect();
        let member_witnesses: HashMap<String, HashSet<String>> = ["m0", "m1", "m2"]
            .into_iter()
            .map(|m| (m.to_string(), all_cands.iter().cloned().collect()))
            .collect();
        let no_flagged: HashSet<String> = HashSet::new();
        let no_digests: HashSet<String> = HashSet::new();
        let standings = HashMap::new();
        let rel = HashSet::new();
        let twofa = HashMap::new();
        let utxo_fn = |op: &OutPoint| utxos.get(op).cloned();
        let busy_none = |_: &str| false;

        let mk_roster = |ver: u32, seats: Vec<String>, cands: Vec<String>| Rostered {
            set_version: ver,
            seats,
            musig_keys: vec![],
            payout_spks: vec![],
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
            candidates: cands,
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };

        // 1. Canonical ordinary roster picks [r0, r1] over [r0, r1, r2]
        let r_ok = mk_roster(0, vec![xo_hex(&r0_id), xo_hex(&r1_id)], all_cands.clone());
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_ok,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .expect("canonical ordinary roster passes");

        // 2. Hand-picking accomplice [r0, r2] instead of [r0, r1] is rejected
        let r_bad = mk_roster(0, vec![xo_hex(&r0_id), xo_hex(&r2_id)], all_cands.clone());
        assert!(verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_bad,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .is_err());

        // 3. Omitting majority-witnessed r0 from candidates is rejected
        let r_omit = mk_roster(
            0,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
        );
        let omit_err = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_omit,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .unwrap_err()
        .to_string();
        assert!(omit_err.contains("omitted"), "{omit_err}");

        // 4. Busy candidate in committed candidates is rejected
        let busy_r0 = |bond_s: &str| bond_s == b0_op.to_string();
        assert!(verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_ok,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_r0,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .is_err());

        // 5. Replacement after r0 releases preserves pinned r1 and promotes r2
        let mut rel_after = HashSet::new();
        rel_after.insert(xo_hex(&r0_id));
        let r_repl = mk_roster(
            1,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
        );
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_repl,
            prev_roster: Some(&r_ok),
            accepts: &accs,
            standings: &standings,
            released: &rel_after,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .expect("ordinary replacement preserving pinned r1 and promoting r2 passes");

        // 5. Seat classes (§5.2, PR #74). All three are veterans (labor 5); r0 carries the largest bond
        //    but is farther away (ETA band 3), so plain ranking seats [r1, r2]. A one-seat class
        //    requiring a 2.5M bond seats r0 in the restricted seat and the best of the rest (r1) in
        //    the open seat; a roster ignoring the class is refused; a bar nobody meets relaxes.
        let vet: HashMap<String, (u32, crate::seat_rank::ResponderStanding)> = all_cands
            .iter()
            .map(|pk| {
                (
                    pk.clone(),
                    (5u32, crate::seat_rank::ResponderStanding::default()),
                )
            })
            .collect();
        let mut accs_far = accs.clone();
        accs_far.get_mut(&xo_hex(&r0_id)).unwrap().claimed_eta_secs = 1_000;
        let with_classes = |classes: Vec<wire::SeatClass>| {
            let mut a = alerted.clone();
            a.template.seat_classes = classes;
            a
        };
        let members = [kp(70), kp(71), kp(72), kp(73)];
        let pool_members: Vec<_> = members.iter().map(xo_hex).collect();
        let cuts = |votes: usize| -> Vec<String> {
            members
                .iter()
                .enumerate()
                .map(|(i, k)| {
                    wire::b64(&wire::sign(
                        k,
                        tip,
                        Msg::AcceptWitness {
                            case_id: alerted.case_hex.clone(),
                            set_version: 0,
                            witnessed: all_cands.clone(),
                            bar_hashes: Some(if i < votes {
                                vec!["h0".into(), "h0".into()]
                            } else {
                                vec![]
                            }),
                        },
                    ))
                })
                .collect()
        };
        let check = |a: &Alerted, seats: Vec<String>, votes: usize| {
            let mut r = mk_roster(0, seats, all_cands.clone());
            if !a.template.seat_classes.is_empty() {
                r.witness_lists = cuts(votes);
            }
            verify_roster_ranking(&RosterRankingCtx {
                alerted: a,
                roster: &r,
                prev_roster: None,
                accepts: &accs_far,
                standings: &vet,
                released: &rel,
                twofa_keys: &twofa,
                utxo: &utxo_fn,
                is_bond_busy: &busy_none,
                check_height: tip,
                min_bond: 1_000_000,
                fallback_margin: 100,
                test_labor_pk: None,
                omission_witness: Some(OmissionWitness {
                    direct_witnesses: &member_witnesses,
                    pool_members: &pool_members,
                    previously_flagged: &no_flagged,
                    prev_omission_digests: &no_digests,
                }),
            })
        };
        let (r0, r1, r2) = (xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id));
        let plain = with_classes(vec![]);
        check(&plain, vec![r1.clone(), r2.clone()], 3)
            .expect("plain ranking seats the two nearest");
        let classed = with_classes(vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 2_500_000,
            min_labor: 0,
            package: None,
        }]);
        assert!(
            classed.template.check().is_ok(),
            "one restricted seat of two is within the cap"
        );
        check(&classed, vec![r0.clone(), r1.clone()], 3)
            .expect("restricted seat to the qualifying unit, open seat by rank");
        assert!(
            check(&classed, vec![r1.clone(), r2.clone()], 3).is_err(),
            "a roster ignoring the class is refused"
        );
        let unmet = with_classes(vec![wire::SeatClass {
            count: 1,
            min_bond_sats: 9_000_000,
            min_labor: 0,
            package: None,
        }]);
        check(&unmet, vec![r1.clone(), r2.clone()], 3)
            .expect("an unmet bar relaxes to ordinary ranking");
        let cands_rc: Vec<crate::seat_rank::SeatCandidate> = [
            (&r0, 3_000_000u64, 1_000u32),
            (&r1, 2_000_000, 100),
            (&r2, 1_500_000, 100),
        ]
        .iter()
        .map(|(pk, b, eta)| crate::seat_rank::SeatCandidate {
            pubkey: (*pk).clone(),
            labor_score: 5,
            clean_no_show: true,
            claimed_eta_secs: *eta,
            bond_sats: *b,
            accept_hash: (*pk).clone(),
        })
        .collect();
        assert!(!can_close_class_window(
            &cands_rc,
            2,
            &unmet.template.seat_classes,
            BAR_HOLD - std::time::Duration::from_millis(1)
        ));
        assert!(can_close_class_window(
            &cands_rc,
            2,
            &unmet.template.seat_classes,
            BAR_HOLD
        ));
        assert!(can_close_class_window(
            &cands_rc,
            2,
            &classed.template.seat_classes,
            std::time::Duration::ZERO
        ));
        assert!(!can_close_class_window(
            &cands_rc[..1],
            2,
            &unmet.template.seat_classes,
            BAR_HOLD
        ));
        check(&classed, vec![r1.clone(), r2.clone()], 2).expect("half the pool cannot keep a bar");
        assert!(check(&classed, vec![r0.clone(), r1.clone()], 2).is_err());
        let signed = cuts(3);
        assert!(bar_majority(&alerted.case_hex, &pool_members, &signed[..2]).is_err());
        assert!(bar_majority("wrong", &pool_members, &signed).is_err());
        let duplicate = vec![signed[0].clone(); 3];
        assert!(bar_majority(&alerted.case_hex, &pool_members, &duplicate).is_err());
        let now = std::time::Instant::now();
        let arrivals = [
            (r0.clone(), now),
            (r1.clone(), now + BAR_HOLD),
            (
                r2.clone(),
                now + BAR_HOLD + std::time::Duration::from_millis(1),
            ),
        ]
        .into();
        assert_eq!(
            bar_cut(&arrivals, &accs, now + BAR_HOLD * 2, &rel),
            vec!["h0", "h1"]
        );
        assert_eq!(bar_cut(&arrivals, &accs, now, &rel), vec!["h0"]);
        let withdrew = [r0.clone()].into_iter().collect();
        assert_eq!(
            bar_cut(&arrivals, &accs, now + BAR_HOLD * 2, &withdrew),
            vec!["h1"]
        );
        let early = [r0.clone()].into_iter().collect();
        assert_eq!(
            relaxed_seat_classes(&cands_rc, 2, &unmet.template.seat_classes, &early),
            vec![(0, 1)]
        );
        assert!(
            relaxed_seat_classes(&cands_rc, 2, &classed.template.seat_classes, &early).is_empty()
        );
    }

    #[test]
    fn omission_majority_and_dummy_reissue_and_15s_margin_and_fault_proofs() {
        use bitaid_core::oracle::Oracle;
        use std::collections::{HashMap, HashSet};
        use std::time::{Duration, Instant};

        let secp = Secp256k1::new();
        let (caller, caller_w, oracle_kp, attest_kp) = (kp(1), kp(2), kp(3), kp(4));
        let (r0_id, r1_id, r2_id, r3_id) = (kp(10), kp(11), kp(12), kp(13));
        let (r0_mk, r1_mk, r2_mk, r3_mk) = (kp(20), kp(21), kp(22), kp(23));
        let (r0_sc, r1_sc, r2_sc, r3_sc) = (kp(30), kp(31), kp(32), kp(33));
        let (r0_c, r1_c, r2_c, r3_c) = (kp(40), kp(41), kp(42), kp(43));
        let tip = 1_000u32;
        let bf = tip + 1_000;

        let mk_bond = |sc: &Keypair, c: &Keypair, sats: u64, vout: u32| {
            let pol = bitaid_core::scripts::KeyPolicy::single(sc.x_only_public_key().0);
            let spk = bitaid_core::outputs::bond_with(
                &secp,
                &pol,
                &c.x_only_public_key().0,
                &oracle_kp.x_only_public_key().0,
                bf,
            )
            .script_pubkey();
            let op = OutPoint {
                txid: Txid::from_str(&"66".repeat(32)).unwrap(),
                vout,
            };
            (
                op,
                bitcoin::TxOut {
                    value: bitcoin::Amount::from_sat(sats),
                    script_pubkey: spk,
                },
            )
        };
        let (b0_op, b0_out) = mk_bond(&r0_sc, &r0_c, 4_000_000, 0);
        let (b1_op, b1_out) = mk_bond(&r1_sc, &r1_c, 3_000_000, 1);
        let (b2_op, b2_out) = mk_bond(&r2_sc, &r2_c, 2_000_000, 2);
        let (b3_op, b3_out) = mk_bond(&r3_sc, &r3_c, 1_000_000, 3);
        let utxos: HashMap<OutPoint, bitcoin::TxOut> = [
            (b0_op, b0_out),
            (b1_op, b1_out),
            (b2_op, b2_out),
            (b3_op, b3_out),
        ]
        .into();

        let tmpl = wire::Template {
            pots: [50_000, 200_000, 100_000],
            intervener_pct: 70,
            good_faith_pct: 10,
            max_signers: 2,
            joining_window: 20,
            dispute_blocks: 6,
            arb_fee: 20_000,
            refund_delay: 200,
            refund_xpub: "tpubD6NzVbkrYhZ4XgiXtGrdW5XDAPFCL9h7we1vwNCpn8tGbBcgfVYjXyhWo4E1xkh56hjod1RhGjxbaTLV3X4FyWuejifB9jusQ46QzG87VKp".into(),
            commit_blocks: 6,
            reveal_blocks: 6,
            review_delay: 2,
            review_pct: None,
            min_labor_score: 0,
            stepdown_if_unfilled: true,
            endpoint_blocks: 6,
            service_offer: None,
            seat_classes: vec![],
            stall: None,
        };
        let alerted = Alerted {
            case_hex: "ef".repeat(32),
            case_id: [0xef; 32],
            caller: xo_hex(&caller),
            cell: "881f1d4887fffff".into(),
            place: "Town".into(),
            template: tmpl,
            funding: OutPoint {
                txid: Txid::from_str(&"77".repeat(32)).unwrap(),
                vout: 0,
            },
            funding_value: 350_000,
            wallet_key: xo_hex(&caller_w),
            scoped_key: xo_hex(&caller),
            oracle_key: xo_hex(&oracle_kp),
            attest_key: xo_hex(&attest_kp),
            preferred_key: String::new(),
            fallback_height: bf + 500,
        };
        let mk_acc = |mk: &Keypair, sc: &Keypair, c: &Keypair, op: OutPoint, ah: &str| AcceptInfo {
            musig_key: hex::encode(mk.public_key().serialize()),
            payout_spk: ScriptBuf::new_p2tr(&secp, c.x_only_public_key().0, None).to_hex_string(),
            bond: op.to_string(),
            bond_scoped: xo_hex(sc),
            bond_cold: xo_hex(c),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            twofa_sig: None,
            twofa_digest: None,
            offered_packages: vec![],
            claimed_eta_secs: 100,
            accept_hash: ah.into(),
        };
        let accs: HashMap<String, AcceptInfo> = [
            (xo_hex(&r0_id), mk_acc(&r0_mk, &r0_sc, &r0_c, b0_op, "h0")),
            (xo_hex(&r1_id), mk_acc(&r1_mk, &r1_sc, &r1_c, b1_op, "h1")),
            (xo_hex(&r2_id), mk_acc(&r2_mk, &r2_sc, &r2_c, b2_op, "h2")),
            (xo_hex(&r3_id), mk_acc(&r3_mk, &r3_sc, &r3_c, b3_op, "h3")),
        ]
        .into();
        let standings = HashMap::new();
        let rel = HashSet::new();
        let twofa = HashMap::new();
        let utxo_fn = |op: &OutPoint| utxos.get(op).cloned();
        let busy_none = |_: &str| false;

        // 1. 15s arrival margin: r0 arrived 16s before roster (witnessed), r1 arrived 6s before roster (ignored)
        let t_roster = Instant::now();
        let t_r0 = t_roster - Duration::from_secs(16);
        let t_r1 = t_roster - Duration::from_secs(6);
        let seen_times: HashMap<String, Instant> =
            [(xo_hex(&r0_id), t_r0), (xo_hex(&r1_id), t_r1)].into();
        let local_w = locally_witnessed_accepts(
            &alerted,
            &accs,
            &seen_times,
            t_roster,
            Some(t_roster),
            Duration::from_secs(5),
            &standings,
            &rel,
            &twofa,
            &utxo_fn,
            &busy_none,
            tip,
            1_000_000,
            100,
        );
        assert_eq!(local_w, vec![xo_hex(&r0_id)]);

        let mut oracle_obj = Oracle::new();
        let nonces = bitaid_core::endings::Pot::ALL
            .map(|p| oracle_obj.announce(&bitaid_core::presign::event_id(&alerted.case_id, p)));
        let mk_roster =
            |ver: u32, reissue: u8, seats: Vec<String>, cands: Vec<String>, mks: Vec<&Keypair>| {
                let mut r = Rostered {
                    set_version: ver,
                    seats,
                    musig_keys: mks
                        .iter()
                        .map(|k| point_from(&hex::encode(k.public_key().serialize())).unwrap())
                        .collect(),
                    payout_spks: mks
                        .iter()
                        .map(|k| ScriptBuf::new_p2tr(&secp, k.x_only_public_key().0, None))
                        .collect(),
                    oracle_nonces: nonces,
                    refund_height: tip + alerted.template.refund_delay,
                    incident_txid: Txid::from_str(&"00".repeat(32)).unwrap(),
                    sealed_keys: vec![],
                    archivists: vec![],
                    caller_musig: Some(
                        point_from(&hex::encode(kp(99).public_key().serialize())).unwrap(),
                    ),
                    pot_slices: None,
                    slice_nonces_reward: vec![],
                    slice_nonces_bounty: vec![],
                    candidates: cands,
                    reissue,
                    dropped_faults: vec![],
                    witness_lists: vec![],
                    answered_omissions: vec![],
                };
                r.incident_txid = incident_tx(&alerted, &r).compute_txid();
                r
            };

        let m_kps = [kp(70), kp(71), kp(72), kp(73)];
        let pool_members: Vec<String> = m_kps.iter().map(xo_hex).collect();
        let no_digests: HashSet<String> = HashSet::new();
        let empty_direct: HashMap<String, HashSet<String>> = HashMap::new();
        let sign_w = |k: &Keypair, w: Vec<String>| -> String {
            wire::b64(&wire::sign(
                k,
                tip,
                Msg::AcceptWitness {
                    case_id: alerted.case_hex.clone(),
                    set_version: 0,
                    witnessed: w,
                    bar_hashes: None,
                },
            ))
        };

        // 2. Single-member witness (1 of 4) never refuses a roster omitting r0
        let w_single: HashMap<String, HashSet<String>> = [(
            pool_members[0].clone(),
            [xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)]
                .into_iter()
                .collect(),
        )]
        .into();
        let no_flagged = HashSet::new();
        let r_omit_v0 = mk_roster(
            0,
            0,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r1_mk, &r2_mk],
        );
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_omit_v0,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_single,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .expect("single-member witness never blocks roster");

        // 2b. Embedded signed witness lists alone (3 of 4, empty direct_witnesses) refuse omission of r0
        let mut r_omit_embedded = r_omit_v0.clone();
        r_omit_embedded.witness_lists = vec![
            sign_w(&m_kps[0], vec![xo_hex(&r0_id), xo_hex(&r1_id)]),
            sign_w(&m_kps[1], vec![xo_hex(&r0_id), xo_hex(&r1_id)]),
            sign_w(&m_kps[2], vec![xo_hex(&r0_id), xo_hex(&r1_id)]),
        ];
        let err_emb = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_omit_embedded,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &empty_direct,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .unwrap_err();
        assert!(
            matches!(err_emb, RankingError::Omission { ref missing, .. } if missing == &[xo_hex(&r0_id)])
        );

        // 2c. Union rule anti-withholding: caller embeds only m0 & m1 WITHOUT r0, while direct_witnesses
        //     holds m1, m2, m3 WITH r0 -> union gives 3 of 4 -> STILL refused for omission
        let mut r_withhold = r_omit_v0.clone();
        r_withhold.witness_lists = vec![
            sign_w(&m_kps[0], vec![xo_hex(&r1_id)]),
            sign_w(&m_kps[1], vec![xo_hex(&r1_id)]),
        ];
        let w_maj_m123: HashMap<String, HashSet<String>> = [1usize, 2, 3]
            .into_iter()
            .map(|i| {
                (
                    pool_members[i].clone(),
                    [xo_hex(&r0_id), xo_hex(&r1_id)].into_iter().collect(),
                )
            })
            .collect();
        let err_union = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_withhold,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_maj_m123,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .unwrap_err();
        assert!(
            matches!(err_union, RankingError::Omission { ref missing, .. } if missing == &[xo_hex(&r0_id)])
        );

        // 2d. Invalid embedded witness lists (non-pool signer, duplicate member, bad set_version) -> Invalid
        let non_pool_w = sign_w(&kp(88), vec![xo_hex(&r1_id)]);
        assert!(
            parse_embedded_witness_lists(&alerted.case_hex, 0, &pool_members, &[non_pool_w])
                .is_err()
        );
        let dup_w = vec![
            sign_w(&m_kps[0], vec![]),
            sign_w(&m_kps[0], vec![xo_hex(&r1_id)]),
        ];
        assert!(parse_embedded_witness_lists(&alerted.case_hex, 0, &pool_members, &dup_w).is_err());
        assert!(parse_embedded_witness_lists(
            &alerted.case_hex,
            1,
            &pool_members,
            &[sign_w(&m_kps[0], vec![])]
        )
        .is_err());

        // 3. Majority witness (3 of 4) refuses omission; reissue digest binding enforced;
        //    dummy reissues (1, 2) with valid RosterOmission digest STILL refuse flagged r0;
        //    reissue 1 including r0 passes; unflagged late omit r3 at reissue 2 is waived
        let w_maj: HashMap<String, HashSet<String>> = [0usize, 1, 2]
            .into_iter()
            .map(|i| {
                (
                    pool_members[i].clone(),
                    [xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)]
                        .into_iter()
                        .collect(),
                )
            })
            .collect();
        let raw_om_v0 = wire::sign(
            &m_kps[0],
            tip,
            Msg::RosterOmission {
                case_id: alerted.case_hex.clone(),
                set_version: 0,
                reissue: 0,
                roster_digest: hex::encode(roster_digest(&alerted, &r_omit_v0)),
                missing: vec![xo_hex(&r0_id)],
                missing_accepts: vec![],
                missing_witnesses: vec![],
            },
        );
        let om_v0_dig = hex::encode(roster_omission_digest(&raw_om_v0));
        let prev_digs_v0: HashSet<String> = [om_v0_dig.clone()].into_iter().collect();

        // reissue 0 with non-empty answered_omissions rejected
        let mut r_bad_re0 = r_omit_v0.clone();
        r_bad_re0.answered_omissions = vec![om_v0_dig.clone()];
        assert!(matches!(
            verify_roster_ranking(&RosterRankingCtx {
                alerted: &alerted,
                roster: &r_bad_re0,
                prev_roster: None,
                accepts: &accs,
                standings: &standings,
                released: &rel,
                twofa_keys: &twofa,
                utxo: &utxo_fn,
                is_bond_busy: &busy_none,
                check_height: tip,
                min_bond: 1_000_000,
                fallback_margin: 100,
                test_labor_pk: None,
                omission_witness: None,
            }),
            Err(RankingError::Invalid(_))
        ));

        let err0 = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_omit_v0,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_maj,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        })
        .unwrap_err();
        assert!(
            matches!(err0, RankingError::Omission { ref missing, .. } if missing == &[xo_hex(&r0_id)])
        );

        let flagged_r0: HashSet<String> = [xo_hex(&r0_id)].into_iter().collect();
        // reissue 1 with missing answered_omissions or wrong digest -> Invalid
        let r_no_dig = mk_roster(
            0,
            1,
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk],
        );
        assert!(matches!(
            verify_roster_ranking(&RosterRankingCtx {
                alerted: &alerted,
                roster: &r_no_dig,
                prev_roster: None,
                accepts: &accs,
                standings: &standings,
                released: &rel,
                twofa_keys: &twofa,
                utxo: &utxo_fn,
                is_bond_busy: &busy_none,
                check_height: tip,
                min_bond: 1_000_000,
                fallback_margin: 100,
                test_labor_pk: None,
                omission_witness: Some(OmissionWitness {
                    direct_witnesses: &w_maj,
                    pool_members: &pool_members,
                    previously_flagged: &flagged_r0,
                    prev_omission_digests: &prev_digs_v0,
                }),
            }),
            Err(RankingError::Invalid(_))
        ));
        let mut r_wrong_dig = r_no_dig.clone();
        r_wrong_dig.answered_omissions = vec!["11".repeat(32)];
        assert!(matches!(
            verify_roster_ranking(&RosterRankingCtx {
                alerted: &alerted,
                roster: &r_wrong_dig,
                prev_roster: None,
                accepts: &accs,
                standings: &standings,
                released: &rel,
                twofa_keys: &twofa,
                utxo: &utxo_fn,
                is_bond_busy: &busy_none,
                check_height: tip,
                min_bond: 1_000_000,
                fallback_margin: 100,
                test_labor_pk: None,
                omission_witness: Some(OmissionWitness {
                    direct_witnesses: &w_maj,
                    pool_members: &pool_members,
                    previously_flagged: &flagged_r0,
                    prev_omission_digests: &prev_digs_v0,
                }),
            }),
            Err(RankingError::Invalid(_))
        ));

        let mut r_dummy_re2 = mk_roster(
            0,
            MAX_OMISSION_REISSUES,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r1_mk, &r2_mk],
        );
        r_dummy_re2.answered_omissions = vec![om_v0_dig.clone()];
        let err2 = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_dummy_re2,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_maj,
                pool_members: &pool_members,
                previously_flagged: &flagged_r0,
                prev_omission_digests: &prev_digs_v0,
            }),
        })
        .unwrap_err();
        assert!(
            matches!(err2, RankingError::Omission { ref missing, .. } if missing == &[xo_hex(&r0_id)])
        );

        let mut r_re1_ok = mk_roster(
            0,
            1,
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk],
        );
        r_re1_ok.answered_omissions = vec![om_v0_dig.clone()];
        verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_re1_ok,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_maj,
                pool_members: &pool_members,
                previously_flagged: &flagged_r0,
                prev_omission_digests: &prev_digs_v0,
            }),
        })
        .expect("reissue 1 including flagged r0 with valid RosterOmission digest passes");

        // Unflagged r3 added to majority witnesses at reissue 2 is waived without blocking
        let w_maj_r3: HashMap<String, HashSet<String>> = [0usize, 1, 2]
            .into_iter()
            .map(|i| {
                (
                    pool_members[i].clone(),
                    [
                        xo_hex(&r0_id),
                        xo_hex(&r1_id),
                        xo_hex(&r2_id),
                        xo_hex(&r3_id),
                    ]
                    .into_iter()
                    .collect(),
                )
            })
            .collect();
        let mut r_re2_ok = mk_roster(
            0,
            MAX_OMISSION_REISSUES,
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk],
        );
        r_re2_ok.answered_omissions = vec![om_v0_dig];
        let ok2 = verify_roster_ranking(&RosterRankingCtx {
            alerted: &alerted,
            roster: &r_re2_ok,
            prev_roster: None,
            accepts: &accs,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(OmissionWitness {
                direct_witnesses: &w_maj_r3,
                pool_members: &pool_members,
                previously_flagged: &flagged_r0,
                prev_omission_digests: &prev_digs_v0,
            }),
        })
        .expect("unflagged omission at reissue cap waives without blocking");
        assert_eq!(ok2.waived_omissions, vec![xo_hex(&r3_id)]);

        // 3b. Stall exit (§3.6 Active stall), from raw signed envelopes only.
        let ph = |p: &Point| hex::encode(p.serialize());
        let roster_raw = |signer: &Keypair, r: &Rostered| -> Vec<u8> {
            wire::sign(
                signer,
                tip,
                Msg::Roster {
                    case_id: alerted.case_hex.clone(),
                    set_version: r.set_version,
                    seats: r.seats.clone(),
                    musig_keys: r.musig_keys.iter().map(ph).collect(),
                    payout_spks: r.payout_spks.iter().map(|s| s.to_hex_string()).collect(),
                    oracle_nonces: r.oracle_nonces.iter().map(ph).collect(),
                    refund_height: r.refund_height,
                    incident_txid: r.incident_txid.to_string(),
                    sealed_keys: r.sealed_keys.clone(),
                    archivists: r.archivists.clone(),
                    caller_musig: r.caller_musig.as_ref().map(ph).unwrap_or_default(),
                    dropped_releases: vec![],
                    pot_slices: r.pot_slices,
                    slice_nonces_reward: r.slice_nonces_reward.iter().map(ph).collect(),
                    slice_nonces_bounty: r.slice_nonces_bounty.iter().map(ph).collect(),
                    candidates: r.candidates.clone(),
                    reissue: r.reissue,
                    dropped_faults: r.dropped_faults.clone(),
                    witness_lists: r.witness_lists.clone(),
                    answered_omissions: r.answered_omissions.clone(),
                },
            )
        };
        let accept_bytes = |id: &Keypair,
                            mk: &Keypair,
                            sc: &Keypair,
                            c: &Keypair,
                            op: OutPoint,
                            pkgs: Vec<PackageCode>|
         -> Vec<u8> {
            wire::sign(
                id,
                tip,
                Msg::Accept {
                    case_id: alerted.case_hex.clone(),
                    musig_key: hex::encode(mk.public_key().serialize()),
                    bond: op.to_string(),
                    bond_scoped: xo_hex(sc),
                    bond_cold: xo_hex(c),
                    bond_fallback: bf,
                    bond_scoped_keys: vec![],
                    bond_scoped_threshold: None,
                    payout_spk: ScriptBuf::new_p2tr(&secp, c.x_only_public_key().0, None)
                        .to_hex_string(),
                    mode: String::new(),
                    claimed_eta_secs: 100,
                    lat: None,
                    lon: None,
                    accuracy_m: None,
                    offered_packages: pkgs,
                    twofa_sig: None,
                },
            )
        };
        let raw_acc = |i: usize, pkgs: Vec<PackageCode>| -> Vec<u8> {
            let (id, mk, sc, c, op) = [
                (&r0_id, &r0_mk, &r0_sc, &r0_c, b0_op),
                (&r1_id, &r1_mk, &r1_sc, &r1_c, b1_op),
                (&r2_id, &r2_mk, &r2_sc, &r2_c, b2_op),
                (&r3_id, &r3_mk, &r3_sc, &r3_c, b3_op),
            ][i];
            accept_bytes(id, mk, sc, c, op, pkgs)
        };
        // r0's accept A (as ingested) and a second signed accept B: same identity, case, bond and
        // MuSig key, different offered packages
        let r0_a = raw_acc(0, vec![]);
        let r0_b = raw_acc(0, vec![PackageCode::Medical]);
        assert_ne!(signed_accept_hash(&r0_a), signed_accept_hash(&r0_b));
        let r0_accept = wire::b64(&r0_a);
        let r0_accept_b = wire::b64(&r0_b);
        // each signing yields new bytes, so one signed copy per responder, as ingested
        let (r1_raw, r2_raw, r3_raw) = (raw_acc(1, vec![]), raw_acc(2, vec![]), raw_acc(3, vec![]));
        let r3_accept = wire::b64(&r3_raw);
        let ingested = |r0: &Vec<u8>| -> HashMap<String, Vec<u8>> {
            [
                (xo_hex(&r0_id), r0.clone()),
                (xo_hex(&r1_id), r1_raw.clone()),
                (xo_hex(&r2_id), r2_raw.clone()),
                (xo_hex(&r3_id), r3_raw.clone()),
            ]
            .into()
        };
        let accepts_a = ingested(&r0_a);
        let accepts_b = ingested(&r0_b);
        let witness_raw: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                wire::sign(
                    &m_kps[i],
                    tip,
                    Msg::AcceptWitness {
                        case_id: alerted.case_hex.clone(),
                        set_version: 0,
                        witnessed: vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
                        bar_hashes: None,
                    },
                )
            })
            .collect();
        let prev_raw = roster_raw(&caller, &r_omit_v0);
        let prev_open = open_caller_roster(&alerted, &prev_raw).unwrap();
        let notice_raw = |k: &Keypair,
                          against: &Rostered,
                          missing: Vec<String>,
                          accepts: Vec<String>|
         -> Vec<u8> {
            wire::sign(
                k,
                tip,
                Msg::RosterOmission {
                    case_id: alerted.case_hex.clone(),
                    set_version: against.set_version,
                    reissue: against.reissue,
                    roster_digest: hex::encode(roster_digest(&alerted, against)),
                    missing,
                    missing_accepts: accepts,
                    missing_witnesses: vec![],
                },
            )
        };
        let dig = |raw: &Vec<u8>| hex::encode(roster_omission_digest(raw));
        let n3: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                notice_raw(
                    &m_kps[i],
                    &prev_open,
                    vec![xo_hex(&r0_id)],
                    vec![r0_accept.clone()],
                )
            })
            .collect();
        let succ_with = |answered: Vec<String>,
                         seats: Vec<String>,
                         cands: Vec<String>,
                         mks: Vec<&Keypair>|
         -> Vec<u8> {
            let mut r = mk_roster(0, 1, seats, cands, mks);
            r.answered_omissions = answered;
            roster_raw(&caller, &r)
        };
        let omit_r0 = |answered: Vec<String>| {
            succ_with(
                answered,
                vec![xo_hex(&r1_id), xo_hex(&r2_id)],
                vec![xo_hex(&r1_id), xo_hex(&r2_id)],
                vec![&r1_mk, &r2_mk],
            )
        };
        let env = StallReplay {
            accepts_raw: &accepts_a,
            standings: &standings,
            released: &rel,
            twofa_keys: &twofa,
            utxo: &utxo_fn,
            is_bond_busy: &busy_none,
            check_height: tip,
            min_bond: 1_000_000,
            fallback_margin: 100,
            test_labor_pk: None,
            witnesses_raw: &witness_raw,
            pool_members: &pool_members,
        };
        let refused_for = |r: Result<Vec<String>, StallProofError>, why: &str| match r {
            Err(StallProofError::Refused(e)) => {
                assert!(
                    e.contains(why),
                    "refused for the wrong reason: {e} (expected {why})"
                );
                true
            }
            other => panic!("expected a refusal ({why}), got {other:?}"),
        };
        const NO_DELIVERY: &str = "prior delivery";

        // valid: three members' notices, each bound in the successor, r0 still omitted
        let succ_ok = omit_r0(n3.iter().map(dig).collect());
        assert_eq!(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env).unwrap(),
            vec![xo_hex(&r0_id)]
        );
        // a duplicate relay counts once and invalidates nothing
        let mut relayed = n3.clone();
        relayed.push(n3[0].clone());
        assert_eq!(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &relayed, &env).unwrap(),
            vec![xo_hex(&r0_id)]
        );
        // partial replay of a bound quorum: incomplete (fetch the rest), never a refusal
        assert_eq!(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3[..2], &env),
            Err(StallProofError::Incomplete {
                fetch: vec![dig(&n3[2])]
            })
        );

        // the exact accept: two notices carry accept A and one carries accept B (same identity, case,
        // bond and MuSig key, different packages). Neither accept has a quorum.
        let n_mixed: Vec<Vec<u8>> = vec![
            notice_raw(
                &m_kps[0],
                &prev_open,
                vec![xo_hex(&r0_id)],
                vec![r0_accept.clone()],
            ),
            notice_raw(
                &m_kps[1],
                &prev_open,
                vec![xo_hex(&r0_id)],
                vec![r0_accept.clone()],
            ),
            notice_raw(
                &m_kps[2],
                &prev_open,
                vec![xo_hex(&r0_id)],
                vec![r0_accept_b.clone()],
            ),
        ];
        let succ_mixed = omit_r0(n_mixed.iter().map(dig).collect());
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_mixed, &n_mixed, &env),
                NO_DELIVERY
            ),
            "2 A + 1 B, replay A"
        );
        let env_b = StallReplay {
            accepts_raw: &accepts_b,
            ..env
        };
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_mixed, &n_mixed, &env_b),
                NO_DELIVERY
            ),
            "2 A + 1 B, replay B"
        );
        // three A notices with replay B: no proof; with replay A: proven
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env_b),
                NO_DELIVERY
            ),
            "3 A, replay B"
        );
        assert_eq!(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env).unwrap(),
            vec![xo_hex(&r0_id)],
            "3 A, replay A"
        );
        // no ingested raw accept for r0: no hash, no proof
        let mut no_raw = accepts_a.clone();
        no_raw.remove(&xo_hex(&r0_id));
        let env_none = StallReplay {
            accepts_raw: &no_raw,
            ..env
        };
        assert!(refused_for(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env_none),
            NO_DELIVERY
        ));
        // witness evidence is rebuilt from the signed envelopes: forged or outsider witness lists count for nothing
        let forged: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                wire::sign(
                    &kp(90 + i as u8),
                    tip,
                    Msg::AcceptWitness {
                        case_id: alerted.case_hex.clone(),
                        set_version: 0,
                        witnessed: vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
                        bar_hashes: None,
                    },
                )
            })
            .collect();
        let env_forged = StallReplay {
            witnesses_raw: &forged,
            ..env
        };
        assert!(refused_for(
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env_forged),
            "replay accepts the successor"
        ));

        // one early (bound) plus two late (unbound) notices: no forfeiture
        let succ_one = omit_r0(vec![dig(&n3[0])]);
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_one, &n3, &env),
                NO_DELIVERY
            ),
            "one early + two late"
        );

        // notices against a different predecessor do not count
        let wrong_prev: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                notice_raw(
                    &m_kps[i],
                    &r_re1_ok,
                    vec![xo_hex(&r0_id)],
                    vec![r0_accept.clone()],
                )
            })
            .collect();
        let succ_wrong = omit_r0(wrong_prev.iter().map(dig).collect());
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_wrong, &wrong_prev, &env),
                NO_DELIVERY
            ),
            "wrong predecessor"
        );
        // the successor must be the next reissue of the predecessor
        let mut r_skip = mk_roster(
            0,
            2,
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r1_mk, &r2_mk],
        );
        r_skip.answered_omissions = n3.iter().map(dig).collect();
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &prev_raw,
                &roster_raw(&caller, &r_skip),
                &n3,
                &env
            ),
            "next reissue"
        ));
        // rosters must be signed by the caller
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &roster_raw(&kp(88), &r_omit_v0),
                &succ_ok,
                &n3,
                &env
            ),
            "not signed by the caller"
        ));

        // a notice without X's exact signed accept, or with another accept, counts for nothing
        let no_acc: Vec<Vec<u8>> = (0..3)
            .map(|i| notice_raw(&m_kps[i], &prev_open, vec![xo_hex(&r0_id)], vec![]))
            .collect();
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &prev_raw,
                &omit_r0(no_acc.iter().map(dig).collect()),
                &no_acc,
                &env
            ),
            NO_DELIVERY
        ));
        let other_acc: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                notice_raw(
                    &m_kps[i],
                    &prev_open,
                    vec![xo_hex(&r0_id)],
                    vec![r3_accept.clone()],
                )
            })
            .collect();
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &prev_raw,
                &omit_r0(other_acc.iter().map(dig).collect()),
                &other_acc,
                &env
            ),
            NO_DELIVERY
        ));
        // an outsider's notice does not make a majority
        let mut outsider = n3[..2].to_vec();
        outsider.push(notice_raw(
            &kp(88),
            &prev_open,
            vec![xo_hex(&r0_id)],
            vec![r0_accept.clone()],
        ));
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &prev_raw,
                &omit_r0(outsider.iter().map(dig).collect()),
                &outsider,
                &env
            ),
            NO_DELIVERY
        ));

        // an honest correction (r0 back in the successor) proves nothing
        let fixed = succ_with(
            n3.iter().map(dig).collect(),
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk],
        );
        assert!(refused_for(
            verify_active_stall(&alerted, &prev_raw, &fixed, &n3, &env),
            NO_DELIVERY
        ));
        // a key the replay does not find majority-witnessed (r3) is not a stall: pool members cannot fabricate one
        let n_r3: Vec<Vec<u8>> = (0..3)
            .map(|i| {
                notice_raw(
                    &m_kps[i],
                    &prev_open,
                    vec![xo_hex(&r3_id)],
                    vec![r3_accept.clone()],
                )
            })
            .collect();
        let succ_r3 = succ_with(
            n_r3.iter().map(dig).collect(),
            vec![xo_hex(&r0_id), xo_hex(&r1_id)],
            vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)],
            vec![&r0_mk, &r1_mk],
        );
        assert!(
            refused_for(
                verify_active_stall(&alerted, &prev_raw, &succ_r3, &n_r3, &env),
                "replay accepts the successor"
            ),
            "unwitnessed key"
        );
        // a disputed priority for a key already listed in the predecessor is not a missing accept
        let listed: Vec<Vec<u8>> = (0..3)
            .map(|i| notice_raw(&m_kps[i], &prev_open, vec![xo_hex(&r1_id)], vec![]))
            .collect();
        assert!(refused_for(
            verify_active_stall(
                &alerted,
                &prev_raw,
                &omit_r0(listed.iter().map(dig).collect()),
                &listed,
                &env
            ),
            NO_DELIVERY
        ));

        // 3c. Witness records are order-free: identical records count once, conflicting ones are excluded.
        let wsign = |k: &Keypair, list: Vec<String>| {
            wire::sign(
                k,
                tip,
                Msg::AcceptWitness {
                    case_id: alerted.case_hex.clone(),
                    set_version: 0,
                    witnessed: list,
                    bar_hashes: None,
                },
            )
        };
        let full = vec![xo_hex(&r0_id), xo_hex(&r1_id), xo_hex(&r2_id)];
        let r_any = open_caller_roster(&alerted, &succ_ok).unwrap();
        let mut dupes = witness_raw.clone();
        dupes.push(witness_raw[1].clone());
        assert_eq!(
            direct_witness_votes(&alerted, &r_any, &dupes, &pool_members).len(),
            3,
            "identical relays count once"
        );
        // member 2 also signed a list without r0: conflicting, excluded whatever the order
        let mut conflicted = witness_raw.clone();
        conflicted.push(wsign(&m_kps[2], vec![xo_hex(&r1_id), xo_hex(&r2_id)]));
        let fwd = direct_witness_votes(&alerted, &r_any, &conflicted, &pool_members);
        let mut rev_in = conflicted.clone();
        rev_in.reverse();
        let rev = direct_witness_votes(&alerted, &r_any, &rev_in, &pool_members);
        assert_eq!(fwd, rev, "arrival order does not matter");
        assert!(
            !fwd.contains_key(&pool_members[2]) && fwd.len() == 2,
            "conflicting member excluded"
        );
        let env_conf = StallReplay {
            witnesses_raw: &conflicted,
            ..env
        };
        let env_conf_rev = StallReplay {
            witnesses_raw: &rev_in,
            ..env
        };
        let p1 = verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env_conf);
        assert_eq!(
            p1,
            verify_active_stall(&alerted, &prev_raw, &succ_ok, &n3, &env_conf_rev),
            "same proof result either order"
        );
        assert!(
            refused_for(p1, "replay accepts the successor"),
            "2 of 4 remaining witnesses: no majority, full denominator kept"
        );
        let _ = full;

        // 3d. Expiry (§3.6): independent monotonic timers, per-member starts, one reconciled record.
        let epool: Vec<Keypair> = (60..65).map(kp).collect();
        let emembers: Vec<String> = epool.iter().map(xo_hex).collect();
        let (ha, hb, hc) = (
            signed_accept_hash(&r0_a),
            signed_accept_hash(&r1_raw),
            signed_accept_hash(&r2_raw),
        );
        let by_hash: HashMap<String, Vec<u8>> = [
            (ha.clone(), r0_a.clone()),
            (hb.clone(), r1_raw.clone()),
            (hc.clone(), r2_raw.clone()),
        ]
        .into();
        let decision = |winners: Vec<(String, String)>, roster_chain: Vec<String>| StallDecision {
            case_hex: alerted.case_hex.clone(),
            funding_a: format!("{}:0", "ab".repeat(32)),
            version: 0,
            deadline_secs: 180,
            corrections: 2,
            commission_sats: 0,
            funding_value: 230_000,
            reward_sats: 80_000,
            accept_hashes: vec![hc.clone(), ha.clone(), hb.clone()],
            witness_records: witness_raw.iter().map(|r| signed_accept_hash(r)).collect(),
            releases: vec![],
            roster_chain,
            corrections_bound: vec![],
            ranking_snapshot: "00".repeat(32),
            winners,
            plan: "11".repeat(32),
        };
        let w_ab = vec![
            (xo_hex(&r0_id), "5120aa".to_string()),
            (xo_hex(&r1_id), "5120bb".to_string()),
        ];
        let d = decision(w_ab.clone(), vec![]);
        // no roster at all, but different winners or destinations: different records
        assert_ne!(
            d.digest(),
            decision(vec![(xo_hex(&r0_id), "5120aa".into())], vec![]).digest()
        );
        assert_ne!(
            d.digest(),
            decision(
                vec![
                    (xo_hex(&r0_id), "5120aa".into()),
                    (xo_hex(&r1_id), "5120cc".into())
                ],
                vec![]
            )
            .digest()
        );
        let mut d_other_acc = d.clone();
        d_other_acc.accept_hashes = vec![ha.clone(), hb.clone()];
        assert_ne!(
            d.digest(),
            d_other_acc.digest(),
            "a different accept set is a different record"
        );
        let mut d_reward = d.clone();
        d_reward.reward_sats = 0;
        assert_ne!(
            d.digest(),
            d_reward.digest(),
            "a different reward is a different record"
        );
        let mut reordered = d.clone();
        reordered.accept_hashes.reverse();
        assert_eq!(d.digest(), reordered.digest(), "set fields are order-free");

        // five members with first receipts A/B/C/A/B, all valid
        let t0 = std::time::Instant::now();
        let starts = [&ha, &hb, &hc, &ha, &hb];
        let timers: Vec<ExpiryTimer> = (0..5)
            .map(|i| ExpiryTimer::start(starts[i], t0 + std::time::Duration::from_secs(i as u64)))
            .collect();
        let at = |secs: u64| t0 + std::time::Duration::from_secs(secs);
        let vote = |i: usize, now: std::time::Instant, d: &StallDecision| {
            timers[i]
                .vote(now, d)
                .map(|m| wire::sign(&epool[i], tip, m))
        };
        // three elapsed votes on the shared record suffice, though their starts differ
        let three: Vec<Vec<u8>> = (0..3).map(|i| vote(i, at(183), &d).unwrap()).collect();
        assert_eq!(
            verify_stall_expiry(&alerted, &d, &three, &emembers, &by_hash),
            Ok(3)
        );
        // two elapsed plus an early one: the honest gate refuses to sign the third, so it stays pending
        assert!(
            vote(4, at(183), &d).is_none(),
            "member 4 started at t0+4s: not elapsed at t0+183s"
        );
        let two = three[..2].to_vec();
        assert!(matches!(
            verify_stall_expiry(&alerted, &d, &two, &emembers, &by_hash),
            Err(ExpiryError::Pending(_))
        ));
        // votes on a different record do not combine with these
        let d2 = decision(vec![(xo_hex(&r0_id), "5120aa".into())], vec![]);
        let mut mixed = two.clone();
        mixed.push(vote(2, at(183), &d2).unwrap());
        assert!(matches!(
            verify_stall_expiry(&alerted, &d, &mixed, &emembers, &by_hash),
            Err(ExpiryError::Pending(_))
        ));
        // a member counts once; an outsider never
        let mut again = two.clone();
        again.push(vote(0, at(190), &d).unwrap());
        again.push(wire::sign(
            &kp(99),
            tip,
            timers[2].vote(at(190), &d).unwrap(),
        ));
        assert!(matches!(
            verify_stall_expiry(&alerted, &d, &again, &emembers, &by_hash),
            Err(ExpiryError::Pending(_))
        ));
        // missing start evidence: fetch before counting
        let mut partial = by_hash.clone();
        partial.remove(&hc);
        assert_eq!(
            verify_stall_expiry(&alerted, &d, &three, &emembers, &partial),
            Err(ExpiryError::Incomplete {
                fetch: vec![hc.clone()]
            })
        );
        // a start that is not a verified accept of this record does not count
        let stray = ExpiryTimer::start(&"ee".repeat(32), t0);
        let mut strays = two.clone();
        strays.push(wire::sign(&epool[2], tip, stray.vote(at(183), &d).unwrap()));
        assert!(matches!(
            verify_stall_expiry(&alerted, &d, &strays, &emembers, &by_hash),
            Err(ExpiryError::Pending(_))
        ));
        // another funding version is another vote
        let mut d_v1 = d.clone();
        d_v1.version = 1;
        let mut wrong_v = two.clone();
        wrong_v.push(vote(2, at(183), &d_v1).unwrap());
        assert!(matches!(
            verify_stall_expiry(&alerted, &d, &wrong_v, &emembers, &by_hash),
            Err(ExpiryError::Pending(_))
        ));
        // the gate is monotonic only (Instant): no wall-clock input exists to jump forward, and an
        // Instant earlier than the start never counts as elapsed
        assert!(!timers[0].elapsed(t0, 180) && !timers[1].elapsed(t0, 180));
        assert!(
            !timers[0].elapsed(at(180), 180) && timers[0].elapsed(at(181), 180),
            "strictly after the full interval"
        );
        // restart: only the start evidence survives; the full interval runs again from recovery
        let saved = serde_json::to_string(&timers[0].persist()).unwrap();
        let back: PersistedExpiryTimer = serde_json::from_str(&saved).unwrap();
        let recovered = ExpiryTimer::recover(&back, at(500));
        assert_eq!(recovered.start_accept(), ha.as_str());
        assert!(
            recovered.vote(at(600), &d).is_none(),
            "100 s after recovery: wait"
        );
        assert!(
            recovered.vote(at(681), &d).is_some(),
            "full interval after recovery"
        );
        // the record is for this case only
        let mut d_case = d.clone();
        d_case.case_hex = "12".repeat(32);
        assert_ne!(d_case.case_hex, alerted.case_hex);
        let r_case = verify_stall_expiry(&alerted, &d_case, &three, &emembers, &by_hash);
        assert!(
            matches!(r_case, Err(ExpiryError::Pending(_))),
            "{r_case:?} case {}",
            alerted.case_hex
        );

        // 4. Provable signing fault proof: real bad partial passes, forged or mismatched view fails, SilentTimeout obeys silent_ok
        let sc =
            |k: &Keypair| musig2::secp::Scalar::from_slice(&k.secret_key().secret_bytes()).unwrap();
        let secrets = [sc(&kp(99)), sc(&r0_mk), sc(&r1_mk)];
        let set = build_set(&alerted, &r_re1_ok);
        let mut s0 = set.round1(&secrets[0]);
        let mut s1 = set.round1(&secrets[1]);
        let mut s2 = set.round1(&secrets[2]);
        let all_n = vec![
            s0.pubnonces.clone(),
            s1.pubnonces.clone(),
            s2.pubnonces.clone(),
        ];
        let signers_kp = [&caller, &r0_id, &r1_id];
        let sig_nonces_b64: Vec<String> = (0..3)
            .map(|i| {
                let raw = wire::sign(
                    signers_kp[i],
                    tip,
                    Msg::SigNonces {
                        case_id: alerted.case_hex.clone(),
                        set_version: 0,
                        signer: i as u8,
                        nonces: all_n[i]
                            .iter()
                            .map(|p| hex::encode(p.serialize()))
                            .collect(),
                    },
                );
                wire::b64(&raw)
            })
            .collect();
        let mut vb = Vec::new();
        for n in all_n.iter().flatten() {
            vb.extend(n.serialize());
        }
        let view_hex = {
            use bitcoin::hashes::Hash as _;
            hex::encode(bitcoin::hashes::sha256::Hash::hash(&vb).to_byte_array())
        };
        let p0 = set.round2(&secrets[0], &mut s0, &all_n).unwrap();
        let p1 = set.round2(&secrets[1], &mut s1, &all_n).unwrap();
        let mut p2_bad = set.round2(&secrets[2], &mut s2, &all_n).unwrap();
        let _ = p0;
        p2_bad.swap(0, 1);

        let p2_bad_b64 = wire::b64(&wire::sign(
            &r1_id,
            tip,
            Msg::SigPartials {
                case_id: alerted.case_hex.clone(),
                set_version: 0,
                signer: 2,
                partials: p2_bad.iter().map(|p| hex::encode(p.serialize())).collect(),
                seen: view_hex.clone(),
            },
        ));
        let p1_honest_b64 = wire::b64(&wire::sign(
            &r0_id,
            tip,
            Msg::SigPartials {
                case_id: alerted.case_hex.clone(),
                set_version: 0,
                signer: 1,
                partials: p1.iter().map(|p| hex::encode(p.serialize())).collect(),
                seen: view_hex,
            },
        ));
        let bad_proof = wire::SigningFaultProof::BadPartial {
            seat: xo_hex(&r1_id),
            set_version: 0,
            sig_nonces: sig_nonces_b64.clone(),
            sig_partial: p2_bad_b64,
        };
        assert_eq!(
            verify_signing_fault_proof(&alerted, &r_re1_ok, &bad_proof, &|_| false).unwrap(),
            xo_hex(&r1_id)
        );
        let forged_proof = wire::SigningFaultProof::BadPartial {
            seat: xo_hex(&r0_id),
            set_version: 0,
            sig_nonces: sig_nonces_b64,
            sig_partial: p1_honest_b64,
        };
        assert!(
            verify_signing_fault_proof(&alerted, &r_re1_ok, &forged_proof, &|_| false).is_err()
        );

        let silent_r1 = wire::SigningFaultProof::SilentTimeout {
            seat: xo_hex(&r1_id),
            set_version: 0,
        };
        assert!(
            verify_signing_fault_proof(&alerted, &r_re1_ok, &silent_r1, &|s| s == xo_hex(&r1_id))
                .is_ok()
        );
        assert!(verify_signing_fault_proof(&alerted, &r_re1_ok, &silent_r1, &|_| false).is_err());
    }
}
