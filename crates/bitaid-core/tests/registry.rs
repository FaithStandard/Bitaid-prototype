//! Private asset records (§5.1.1): both proof routes against locally supplied headers.
//! `ots_vectors.json` comes from `tools/make_ots_vectors.py`, an independent stdlib OTS writer.
use bitaid_core::registry::*;
use bitcoin::absolute::LockTime;
use bitcoin::consensus::encode::serialize;
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::transaction::Version;
use bitcoin::{Amount, OutPoint, ScriptBuf, Sequence, Transaction, TxIn, TxOut, Witness};

fn vectors() -> serde_json::Value {
    serde_json::from_str(include_str!("ots_vectors.json")).unwrap()
}
fn hx(v: &serde_json::Value, k: &str) -> Vec<u8> {
    hex::decode(v[k].as_str().unwrap()).unwrap()
}

#[test]
fn ots_proof_verifies_against_the_matching_header_only() {
    let v = vectors();
    let payload: [u8; 37] = hx(&v, "payload").try_into().unwrap();
    let ots = hx(&v, "ots");
    let hdr: [u8; 80] = hx(&v, "header_800000").try_into().unwrap();
    let parsed = ots::parse(&ots).unwrap();
    assert_eq!(
        parsed.terminals.len(),
        v["terminals"].as_u64().unwrap() as usize
    );
    let btc = parsed
        .terminals
        .iter()
        .find(|t| matches!(t.attestation, ots::Attestation::Bitcoin { .. }))
        .unwrap();
    assert_eq!(hex::encode(&btc.digest), v["btc_digest"].as_str().unwrap());

    let (ok, unverifiable) =
        ots::verify(&payload, &ots, &|h| (h == 800_000).then_some(hdr)).unwrap();
    assert_eq!(
        ok,
        vec![ots::Verified {
            height: 800_000,
            block_hash: hx(&v, "block_hash").try_into().unwrap()
        }]
    );
    assert!(
        unverifiable.is_empty(),
        "pending and unknown notaries are skipped, not errors"
    );

    // header outside the locally validated range: locally unverifiable, never assumed
    let (ok, unverifiable) = ots::verify(&payload, &ots, &|_| None).unwrap();
    assert!(ok.is_empty());
    assert_eq!(unverifiable, vec![800_000]);

    // a different header at that height: no verified timestamp
    let mut other = hdr;
    other[40] ^= 1;
    let (ok, _) = ots::verify(&payload, &ots, &|_| Some(other)).unwrap();
    assert!(ok.is_empty());

    // a proof for other bytes is rejected outright
    let mut wrong = payload;
    wrong[10] ^= 1;
    assert!(ots::verify(&wrong, &ots, &|_| Some(hdr)).is_err());
}

#[test]
fn ots_profile_rejects_whole_files() {
    let v = vectors();
    for k in [
        "neg_sha1",
        "neg_trailing",
        "neg_deep_path",
        "neg_big_operand",
        "neg_17_terminals",
        "neg_version2",
    ] {
        assert!(ots::parse(&hx(&v, k)).is_err(), "{k} must be rejected");
    }
    let payload: [u8; 37] = hx(&v, "payload").try_into().unwrap();
    assert!(ots::verify(&payload, &hx(&v, "neg_wrong_digest"), &|_| None).is_err());
    assert!(ots::parse(&[0u8; 70_000]).is_err(), "over 64 KiB");
    let mut cut = hx(&v, "ots");
    cut.pop();
    assert!(ots::parse(&cut).is_err(), "truncated");
}

fn op_return_tx(payload: &[u8; 37]) -> Transaction {
    let mut script = vec![0x6a, 37];
    script.extend_from_slice(payload);
    Transaction {
        version: Version::TWO,
        lock_time: LockTime::ZERO,
        input: vec![TxIn {
            previous_output: OutPoint {
                txid: bitcoin::Txid::from_byte_array([7; 32]),
                vout: 0,
            },
            script_sig: ScriptBuf::new(),
            sequence: Sequence::MAX,
            witness: Witness::from_slice(&[vec![1u8; 64]]),
        }],
        output: vec![
            TxOut {
                value: Amount::ZERO,
                script_pubkey: ScriptBuf::from_bytes(script),
            },
            TxOut {
                value: Amount::from_sat(1_000),
                script_pubkey: ScriptBuf::from_bytes(
                    vec![0x51, 0x20].into_iter().chain([3u8; 32]).collect(),
                ),
            },
        ],
    }
}

/// A block's txid Merkle tree (Bitcoin rules: an odd level duplicates its last hash) and the branch for `idx`.
fn block_merkle(txids: &[[u8; 32]], idx: usize) -> ([u8; 32], Vec<[u8; 32]>) {
    let mut level = txids.to_vec();
    let (mut i, mut branch) = (idx, vec![]);
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().unwrap());
        }
        branch.push(level[i ^ 1]);
        level = level
            .chunks(2)
            .map(|c| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&c[0]);
                b[32..].copy_from_slice(&c[1]);
                sha256d::Hash::hash(&b).to_byte_array()
            })
            .collect();
        i /= 2;
    }
    (level[0], branch)
}

#[test]
fn direct_proof_checks_payload_branch_and_header() {
    let item = leaf(LeafKind::Item, b"signed manifest bytes");
    let root = batch_root(&[item, leaf(LeafKind::Item, b"another owner")]).unwrap();
    let payload = baar_payload(&root);
    let tx = op_return_tx(&payload);
    let mut txids: Vec<[u8; 32]> = (0..5u8).map(|i| [i + 100; 32]).collect();
    txids[3] = tx.compute_txid().to_byte_array();
    let (mroot, branch) = block_merkle(&txids, 3);
    let mut hdr = [0u8; 80];
    hdr[36..68].copy_from_slice(&mroot);
    let proof = DirectProof {
        raw_tx: serialize(&tx),
        height: 900_000,
        tx_index: 3,
        tx_count: 5,
        branch,
    };
    let at = |h: u32| (h == 900_000).then_some(hdr);
    let bh = verify_direct(&payload, &proof, &at).unwrap();
    assert_eq!(bh, header_hash(&hdr));

    // another root's bytes are not in this transaction
    assert_eq!(
        verify_direct(&baar_payload(&[0; 32]), &proof, &at),
        Err(RegistryError::PayloadMissing)
    );
    // wrong index, wrong count, a tampered sibling, a missing header
    let mut p = proof.clone();
    p.tx_index = 2;
    assert_eq!(
        verify_direct(&payload, &p, &at),
        Err(RegistryError::BadMerkleBranch)
    );
    let mut p = proof.clone();
    p.tx_count = 9;
    assert_eq!(
        verify_direct(&payload, &p, &at),
        Err(RegistryError::BadMerkleBranch)
    );
    let mut p = proof.clone();
    p.branch[1][0] ^= 1;
    assert_eq!(
        verify_direct(&payload, &p, &at),
        Err(RegistryError::BadMerkleBranch)
    );
    assert_eq!(
        verify_direct(&payload, &proof, &|_| None),
        Err(RegistryError::HeaderUnavailable(900_000))
    );
    // the leaf is in the batch the payload commits to
    let path = batch_path(&[item, leaf(LeafKind::Item, b"another owner")], 0).unwrap();
    assert_eq!(root_from_path(&item, &path), Some(root));
}
