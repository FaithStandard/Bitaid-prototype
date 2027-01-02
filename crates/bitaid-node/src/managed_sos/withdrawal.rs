//! Test-only positive control for an unused five-leaf A. No RPC, FROST or script VM.
use super::*;
use crate::withdraw::{build_withdrawal_tx, verify_withdrawal_tx};
use bitaid_core::{outputs::funding_leaf::WITHDRAW, txbuild};
use bitcoin::{Transaction, Witness};

fn digest(a: &Alerted, tx: &Transaction) -> Id {
    let tree = a.funding_tree();
    let prev = txbuild::txout(a.funding_value, tree.script_pubkey());
    txbuild::scriptspend_digest(tx, 0, &[prev], &tree.scripts[WITHDRAW])
}

// Verify the exact expected script and control block against the registered
// tree. CHECKSIGVERIFY consumes the wallet signature at the top of the stack.
fn valid_witness(a: &Alerted, tx: &Transaction) -> bool {
    if verify_withdrawal_tx(tx, &a.funding, a.funding_value).is_err() {
        return false;
    }
    let tree = a.funding_tree();
    let w = &tx.input[0].witness;
    if w.len() != 4 || w[2] != tree.scripts[WITHDRAW].as_bytes()[..]
        || w[3] != tree.control(WITHDRAW).serialize()[..]
    {
        return false;
    }
    let d = digest(a, tx);
    let valid = |i: usize, k: &str| {
        Signature::from_slice(&w[i]).is_ok_and(|s| check(wire::xonly(k).unwrap(), d, &s).is_ok())
    };
    valid(1, &a.wallet_key) && valid(0, &a.oracle_key)
}

#[test]
fn unused_five_leaf_a_withdraws_only_after_release() {
    let (g, consent, mut view) = enroll(true);
    // Inspect the funding tree without admitting a press to the replay log.
    let p = press(&g);
    let a = validate(&g, &consent, &p, &sign(&key(7), p.id()), &view).unwrap().alert;
    let tree = a.funding_tree();
    assert_eq!(tree.scripts.len(), 5);
    assert_eq!(view.available[&a.funding].1, tree.script_pubkey());
    let secp = Secp256k1::verification_only();
    let wallet = pk(&key(2));
    let oracle = pk(&key(4));
    let legacy = bitaid_core::outputs::funding(
        &secp, &wallet, &pk(&key(3)), &oracle, a.fallback_height,
    );
    assert_eq!(legacy.scripts[WITHDRAW], tree.scripts[WITHDRAW]);
    assert_ne!(legacy.script_pubkey(), tree.script_pubkey());

    let dest = ScriptBuf::new_p2tr(&secp, wallet, None);
    let unsigned = build_withdrawal_tx(a.funding, a.funding_value, dest, 600).unwrap();
    let d = digest(&a, &unsigned);
    let cold = sign(&key(2), d).serialize().to_vec();
    let guard = guard::Guard::fixture(a.funding);
    assert!(guard.reserve(clean(&view).replay(&view, &[(99, Event::Reserve(&g, &consent))])));
    let release = |v: &View| {
        if !unused_release_allowed(&g, &consent, v) || !guard.finish(g.id(), "release", d) {
            return None;
        }
        let mut tx = unsigned.clone();
        tx.input[0].witness = Witness::from_slice(&[
            sign(&key(4), d).serialize().to_vec(),
            cold.clone(),
            tree.scripts[WITHDRAW].to_bytes(),
            tree.control(WITHDRAW).serialize(),
        ]);
        Some(tx)
    };
    assert!(release(&view).is_none());
    view.height = g.end + 2;
    assert!(release(&view).is_none());
    view.height += 1;
    let tx = release(&view).expect("unused reservation released after replay grace");
    assert!(valid_witness(&a, &tx));

    assert!(!guard.finish(g.id(), "release", [42; 32]));
    assert!(!guard.finish(g.id(), "activate", p.id()));
    guard.cleanup();

    let mut changed = tx.clone();
    changed.output[0].value = bitcoin::Amount::from_sat(a.funding_value - 601);
    assert!(!valid_witness(&a, &changed));
    for (i, replacement) in [
        (0, sign(&key(7), d).serialize().to_vec()),
        (1, sign(&key(3), d).serialize().to_vec()),
        (3, legacy.control(WITHDRAW).serialize()),
    ] {
        let mut stack = tx.input[0].witness.to_vec();
        stack[i] = replacement;
        let mut bad = tx.clone();
        bad.input[0].witness = Witness::from_slice(&stack);
        assert!(!valid_witness(&a, &bad));
    }
}
