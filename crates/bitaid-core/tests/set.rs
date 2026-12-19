//! The full incident set for six signers (caller + five responders): 390 payouts and three refunds,
//! every partial signature verified, every pre-signature checked against its attestation point, the
//! right attestation completing its payout and every other outcome's attestation failing.
use bitaid_core::endings::Pot;
use bitaid_core::hashes::case_id;
use bitaid_core::oracle::{random_scalar, Oracle};
use bitaid_core::payouts::Parties;
use bitaid_core::presign::{event_id, IncidentSet, IncidentTerms};
use bitcoin::hashes::Hash;
use bitcoin::{ScriptBuf, Txid};
use musig2::secp::{Point, G};
use std::time::Instant;

fn spk(b: u8) -> ScriptBuf {
    ScriptBuf::from_bytes([0x51, 0x20].into_iter().chain([b; 32]).collect())
}

#[test]
fn full_set_six_signers() {
    let secrets: Vec<_> = (0..6).map(|_| random_scalar()).collect();
    let signers: Vec<Point> = secrets.iter().map(|s| *s * G).collect();
    let mut oracle = Oracle::new();
    let case = case_id("case-rust-1");
    let nonces = Pot::ALL.map(|p| oracle.announce(&event_id(&case, p)));
    let terms = IncidentTerms {
        case_id: case,
        set_version: 0,
        pots: [100_000, 600_000, 300_000],
        parties: Parties {
            caller: spk(0),
            responders: (1..=5).map(spk).collect(),
            merit: vec![3, 1, 2, 1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        },
        signers,
        oracle: oracle.pubkey(),
        oracle_nonces: nonces,
        refund_height: 1_000,
    };
    let mut set = IncidentSet::build(terms, Txid::all_zeros());
    assert_eq!(set.len(), 390);
    let t0 = Instant::now();
    set.sign_locally(&secrets);
    eprintln!(
        "signed 390 payouts + 3 refunds for six signers in {:.2} s",
        t0.elapsed().as_secs_f64()
    );
    assert!(set.verify_all());
    // All three pots carry a protected distribution ending.
    for pot in Pot::ALL {
        assert!(
            set.find(pot, "protected distribution").is_some(),
            "missing protected route on {pot:?}"
        );
    }
    // settle the reward on one ending: only its attestation completes it
    let label = "paid (2, 1, 1, 1, 0)";
    let m = set.message(Pot::Reward, label).unwrap();
    let s = oracle.attest(&event_id(&case, Pot::Reward), &m).unwrap();
    assert!(set.complete(Pot::Reward, label, s).is_some());
    let wrong = set
        .payouts
        .iter()
        .filter(|p| p.ending.pot == Pot::Reward && p.ending.label != label);
    assert!(wrong.clone().count() == 253);
    for p in wrong {
        assert!(
            set.complete(Pot::Reward, &p.ending.label, s).is_none(),
            "{} completed with another outcome's attestation",
            p.ending.label
        );
    }
    // attesting Bounty's protected distribution route completes payout to parties.protected
    let bm = set.message(Pot::Bounty, "protected distribution").unwrap();
    let bs = oracle.attest(&event_id(&case, Pot::Bounty), &bm).unwrap();
    let btx = set
        .complete(Pot::Bounty, "protected distribution", bs)
        .unwrap();
    assert_eq!(btx.output[0].script_pubkey, spk(99));
    assert_eq!(btx.output[0].value.to_sat(), 300_000);
    // a second, different attestation under the same nonce is refused by the oracle
    assert!(oracle
        .attest(
            &event_id(&case, Pot::Reward),
            &set.message(Pot::Reward, "withheld").unwrap()
        )
        .is_err());
    assert!(set.refund(Pot::Deposit).is_some());
}

/// The same set signed the way separate machines sign it: each signer builds the set on its own,
/// publishes its nonces, signs once it has everyone's, and every signer aggregates and checks the
/// others' partial signatures. A signer who sends a bad partial is named; a nonce is never reused.
#[test]
fn distributed_signing_matches_and_catches_bad_partials() {
    let secrets: Vec<_> = (0..4).map(|_| random_scalar()).collect();
    let signers: Vec<Point> = secrets.iter().map(|s| *s * G).collect();
    let mut oracle = Oracle::new();
    let case = case_id("case-rust-dist");
    let nonces = Pot::ALL.map(|p| oracle.announce(&event_id(&case, p)));
    let terms = IncidentTerms {
        case_id: case,
        set_version: 0,
        pots: [100_000, 600_000, 300_000],
        parties: Parties {
            caller: spk(0),
            responders: (1..=3).map(spk).collect(),
            merit: vec![1, 1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        },
        signers,
        oracle: oracle.pubkey(),
        oracle_nonces: nonces,
        refund_height: 1_000,
    };
    // each "machine" builds its own copy
    let mut copies: Vec<IncidentSet> = (0..4)
        .map(|_| IncidentSet::build(terms.clone(), Txid::all_zeros()))
        .collect();
    let mut st: Vec<_> = copies
        .iter()
        .zip(&secrets)
        .map(|(c, s)| c.round1(s))
        .collect();
    let all_nonces: Vec<_> = st.iter().map(|s| s.pubnonces.clone()).collect();
    let t0 = Instant::now();
    let mut parts: Vec<_> = (0..4)
        .map(|j| {
            copies[j]
                .round2(&secrets[j], &mut st[j], &all_nonces)
                .unwrap()
        })
        .collect();
    assert!(
        copies[0]
            .round2(&secrets[0], &mut st[0], &all_nonces)
            .is_err(),
        "nonces used once"
    );
    for c in copies.iter_mut() {
        c.finish(&all_nonces, &parts).unwrap();
        assert!(c.verify_all());
    }
    eprintln!(
        "distributed: 4 signers, {} messages, {:.2} s",
        copies[0].messages().len(),
        t0.elapsed().as_secs_f64()
    );
    let label = "paid (4, 3, 3)";
    let m = copies[2].message(Pot::Reward, label).unwrap();
    let s = oracle.attest(&event_id(&case, Pot::Reward), &m).unwrap();
    assert!(copies[2].complete(Pot::Reward, label, s).is_some());
    assert!(copies[1].refund(Pot::Bounty).is_some());
    // a signer swaps two of its partials: caught and named
    parts[2].swap(5, 6);
    let mut fresh = IncidentSet::build(terms, Txid::all_zeros());
    fresh
        .verify_signer_partials(1, &all_nonces, &parts[1])
        .expect("honest signer 1 partials verify");
    let perr = fresh
        .verify_signer_partials(2, &all_nonces, &parts[2])
        .unwrap_err();
    assert!(perr.starts_with("signer 2"), "{perr}");
    let err = fresh.finish(&all_nonces, &parts).unwrap_err();
    assert!(err.starts_with("signer 2"), "{err}");
    assert!(fresh.payouts.iter().all(|p| p.presig.is_none()));
}

/// Outcome messages are bound to the set (Specification B.2): two rosters for the same case, same set
/// version and same oracle nonces, differing only in one responder's payout script, sign different
/// messages for every ending, so an attestation produced under one set completes nothing in the other.
#[test]
fn messages_bound_to_the_set() {
    let secrets: Vec<_> = (0..3).map(|_| random_scalar()).collect();
    let signers: Vec<Point> = secrets.iter().map(|s| *s * G).collect();
    let mut oracle = Oracle::new();
    let case = case_id("case-bound");
    let nonces = Pot::ALL.map(|p| oracle.announce(&event_id(&case, p)));
    let terms = |r2: u8| IncidentTerms {
        case_id: case,
        set_version: 0,
        pots: [100_000, 600_000, 300_000],
        parties: Parties {
            caller: spk(0),
            responders: vec![spk(1), spk(r2)],
            merit: vec![1, 1],
            good_faith_pct: 50,
            protected: spk(99),
        },
        signers: signers.clone(),
        oracle: oracle.pubkey(),
        oracle_nonces: nonces,
        refund_height: 1_000,
    };
    let a = IncidentSet::build(terms(2), Txid::all_zeros());
    let b = IncidentSet::build(terms(9), Txid::all_zeros());
    assert_ne!(a.bound, b.bound);
    for p in &a.payouts {
        let m = a.message(p.ending.pot, &p.ending.label).unwrap();
        assert_ne!(
            Some(m),
            b.message(p.ending.pot, &p.ending.label),
            "{}",
            p.ending.label
        );
    }
}
