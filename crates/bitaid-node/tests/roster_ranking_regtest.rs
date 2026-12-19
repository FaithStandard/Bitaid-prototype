//! Bitcoin Core 31.1 regtest verification of pool-enforced canonical §5.2 ranking on
//! ordinary (non-SP1, `service_offer: None`) rosters:
//! - `Template::check()` rejects `min_labor_score != 0`;
//! - canonical `v0` ordinary roster (`seats = [r0, r1]`, `candidates = [r0, r1, r2]`) passes `verify_roster_ranking`;
//! - accomplice swap (`seats = [r0, r2]`) is rejected;
//! - omitting an eligible pre-cutoff candidate (`r0`) from `candidates` is rejected;
//! - busy candidate bond in `candidates` is rejected;
//! - after `r0` releases, canonical `v1` replacement (`seats = [r1, r2]`, `candidates = [r1, r2]`) passes.

use bitaid_core::endings::Pot;
use bitaid_core::oracle::Oracle;
use bitaid_core::outputs::funding;
use bitaid_core::presign::event_id;
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::wire::{self, Msg, Template};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::ScriptBuf;
use h3o::{LatLng, Resolution};
use serde_json::json;
use std::collections::{HashMap, HashSet};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct RegtestNode {
    child: Child,
    dir: PathBuf,
    rpc: Rpc,
    mine_addr: String,
}

impl Drop for RegtestNode {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

fn free_port() -> u16 {
    TcpListener::bind("127.0.0.1:0")
        .expect("bind ephemeral port")
        .local_addr()
        .unwrap()
        .port()
}

fn find_bitcoind() -> PathBuf {
    if let Ok(b) = std::env::var("BITCOIN_BIN") {
        let p = PathBuf::from(b).join("bitcoind");
        if p.exists() {
            return p;
        }
    }
    if let Ok(home) = std::env::var("HOME") {
        let p = PathBuf::from(home).join("bitcoin-31.1/bin/bitcoind");
        if p.exists() {
            return p;
        }
    }
    PathBuf::from("bitcoind")
}

impl RegtestNode {
    fn start(tag: &str) -> Self {
        let bin = find_bitcoind();
        let dir = std::env::temp_dir().join(format!(
            "bitaid-rank-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).expect("create regtest datadir");
        let rpc_port = free_port();
        let p2p_port = free_port();
        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-server",
                "-txindex=1",
                "-fallbackfee=0.0001",
                &format!("-datadir={}", dir.display()),
                &format!("-rpcport={rpc_port}"),
                &format!("-port={p2p_port}"),
                "-rpcuser=u",
                "-rpcpassword=p",
                "-printtoconsole=0",
            ])
            .stdout(Stdio::null())
            .stderr(Stdio::null())
            .spawn()
            .unwrap_or_else(|e| panic!("failed to start {:?}: {e}", bin));

        let url = format!("http://u:p@127.0.0.1:{rpc_port}");
        let rpc = Rpc::new(&url, "w");
        let start = Instant::now();
        loop {
            if rpc.call("getblockcount", json!([])).is_ok() {
                break;
            }
            assert!(
                start.elapsed() < Duration::from_secs(20),
                "bitcoind did not start in 20s"
            );
            std::thread::sleep(Duration::from_millis(100));
        }
        let _ = rpc.call("createwallet", json!(["w"]));
        let mine_addr = rpc
            .wcall("getnewaddress", json!(["", "bech32m"]))
            .expect("getnewaddress")
            .as_str()
            .unwrap()
            .to_string();
        rpc.wcall("generatetoaddress", json!([110, mine_addr]))
            .expect("mine initial maturity blocks");
        rpc.sync_now();
        RegtestNode {
            child,
            dir,
            rpc,
            mine_addr,
        }
    }

    fn mine(&self, n: u32) -> u32 {
        self.rpc
            .wcall("generatetoaddress", json!([n, self.mine_addr]))
            .expect("generatetoaddress");
        self.rpc.sync_force();
        self.rpc.height()
    }
}

fn kp(seed: u8) -> Keypair {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
}

fn xo(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn h32(k: &Keypair) -> String {
    hex::encode(xo(k).serialize())
}

fn schnorr_sign(k: &Keypair, d: &[u8; 32]) -> [u8; 64] {
    let secp = Secp256k1::new();
    secp.sign_schnorr(&bitcoin::secp256k1::Message::from_digest(*d), k)
        .serialize()
}

fn p2tr_spk(k: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xo(k), None)
}

#[test]
fn m3_ordinary_enforced_ranking_on_live_utxos() {
    let rt = RegtestNode::start("ord");
    let secp = Secp256k1::new();

    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let (r0, r1, r2) = (kp(21), kp(22), kp(23));
    let (r0_m, r1_m, r2_m) = (kp(31), kp(32), kp(33));
    let archs = [kp(41), kp(42), kp(43)];
    let oracle_kp = kp(48);
    let mut oracle_obj = Oracle::new();
    let attest_sec = oracle_obj.secret_for_tests();
    let attest_kp = Keypair::from_secret_key(
        &secp,
        &SecretKey::from_slice(&attest_sec.serialize()).unwrap(),
    );

    let tip = rt.rpc.height();
    let bf = tip + 15_000;
    let mk_bond = |r: &Keypair, sats: u64| {
        let tree = bitaid_core::outputs::bond_with(
            &secp,
            &bitaid_core::scripts::KeyPolicy::single(xo(r)),
            &xo(r),
            &xo(&oracle_kp),
            bf,
        );
        rt.rpc.fund(&tree.script_pubkey(), sats).unwrap()
    };
    // Distinct bond sizes establish canonical tie-free order: r0 (3M) > r1 (2M) > r2 (1.5M)
    let b0_op = mk_bond(&r0, 3_000_000);
    let b1_op = mk_bond(&r1, 2_000_000);
    let b2_op = mk_bond(&r2, 1_500_000);

    let pots = [50_000u64, 200_000, 100_000];
    let funding_sats: u64 = pots.iter().sum();
    let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), bf);
    let fop = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();
    let h0 = rt.mine(1);

    let tmpl = Template {
        pots,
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
    tmpl.check().expect("canonical ordinary template valid");

    // Non-SP1 templates must reject min_labor_score customization too
    let mut bad_tmpl = tmpl.clone();
    bad_tmpl.min_labor_score = 4;
    let err = bad_tmpl.check().unwrap_err();
    assert!(err.contains("min_labor_score"), "{err}");

    let cid_bytes = [0x99u8; 32];
    let cid = hex::encode(cid_bytes);
    let cell = LatLng::new(13.6929, -89.2182)
        .unwrap()
        .to_cell(Resolution::Eight)
        .to_string();
    let reg_sig = schnorr_sign(
        &caller_w,
        &case::registration_digest(&h32(&caller_sc), &tmpl, &fop.to_string()),
    );
    let reg_bytes = wire::sign(
        &caller,
        h0,
        Msg::Registration {
            funding: fop.to_string(),
            funding_value: funding_sats,
            wallet_key: h32(&caller_w),
            scoped_key: h32(&caller_sc),
            oracle_key: h32(&oracle_kp),
            attest_key: h32(&attest_kp),
            preferred_key: String::new(),
            fallback_height: bf,
            template: tmpl.clone(),
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let oracle_id = case::pool_id(&h32(&oracle_kp), &h32(&attest_kp));
    let alert_raw = wire::sign(
        &caller,
        h0,
        Msg::Alert {
            case_id: cid.clone(),
            cell,
            registration: wire::b64(&reg_bytes),
            template: tmpl.clone(),
            pre_trigger: "aa".repeat(32),
            place: "Market Square".into(),
            sent_ms: 1,
        },
    );
    let alert_env = wire::verify(&alert_raw).unwrap();
    let alerted = Alerted::check(
        &alert_env.sender,
        &alert_env.msg,
        |op| rt.rpc.output(op),
        &oracle_id,
    )
    .unwrap();

    let mk_acc = |r: &Keypair, rm: &Keypair, op: bitcoin::OutPoint, ah: &str| case::AcceptInfo {
        musig_key: hex::encode(rm.public_key().serialize()),
        payout_spk: p2tr_spk(r).to_hex_string(),
        bond: op.to_string(),
        bond_scoped: h32(r),
        bond_cold: h32(r),
        bond_fallback: bf,
        bond_scoped_keys: vec![],
        bond_scoped_threshold: None,
        twofa_sig: None,
        twofa_digest: None,
        offered_packages: vec![],
        claimed_eta_secs: 100,
        accept_hash: ah.into(),
    };
    let acc_map: HashMap<String, case::AcceptInfo> = [
        (h32(&r0), mk_acc(&r0, &r0_m, b0_op, "h0")),
        (h32(&r1), mk_acc(&r1, &r1_m, b1_op, "h1")),
        (h32(&r2), mk_acc(&r2, &r2_m, b2_op, "h2")),
    ]
    .into();

    let nonces = Pot::ALL.map(|p| oracle_obj.announce(&event_id(&cid_bytes, p)));
    let nonce_hex: Vec<String> = nonces.iter().map(|p| hex::encode(p.serialize())).collect();
    let cands_all = vec![h32(&r0), h32(&r1), h32(&r2)];
    let mk_rostered = |ver: u32,
                       seats: Vec<String>,
                       rms: Vec<&Keypair>,
                       rpks: Vec<&Keypair>,
                       cands: Vec<String>| {
        let msg = Msg::Roster {
            case_id: cid.clone(),
            set_version: ver,
            seats,
            musig_keys: rms
                .iter()
                .map(|m| hex::encode(m.public_key().serialize()))
                .collect(),
            payout_spks: rpks.iter().map(|k| p2tr_spk(k).to_hex_string()).collect(),
            oracle_nonces: nonce_hex.clone(),
            refund_height: h0 + tmpl.refund_delay,
            incident_txid: format!("{:064x}", 0),
            sealed_keys: vec![],
            archivists: archs.iter().map(h32).collect(),
            caller_musig: hex::encode(caller_m.public_key().serialize()),
            dropped_releases: vec![],
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: cands,
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };
        Rostered::from_msg(&msg).unwrap()
    };

    let pool_kps = [kp(70), kp(71), kp(72), kp(73)];
    let pool_members: Vec<String> = pool_kps.iter().map(h32).collect();
    let member_witnesses: HashMap<String, HashSet<String>> = [0usize, 1, 2]
        .into_iter()
        .map(|i| (pool_members[i].clone(), cands_all.iter().cloned().collect()))
        .collect();
    let no_flagged = HashSet::new();
    let no_digests = HashSet::new();
    let empty_standings = HashMap::new();
    let empty_rel = HashSet::new();
    let empty_2fa = HashMap::new();
    let utxo_rpc = |op: &bitcoin::OutPoint| rt.rpc.utxo(op);
    let busy_none = |_: &str| false;

    // 1. Canonical ordinary roster [r0, r1] passes
    let r_ok = mk_rostered(
        0,
        vec![h32(&r0), h32(&r1)],
        vec![&r0_m, &r1_m],
        vec![&r0, &r1],
        cands_all.clone(),
    );
    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_ok,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .expect("canonical ordinary roster passes");

    // 2. Accomplice swap [r0, r2] rejected
    let r_bad = mk_rostered(
        0,
        vec![h32(&r0), h32(&r2)],
        vec![&r0_m, &r2_m],
        vec![&r0, &r2],
        cands_all,
    );
    let bad_err = case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_bad,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .unwrap_err()
    .to_string();
    assert!(bad_err.contains("ordinary roster seats"), "{bad_err}");

    // 3. Omitting majority-witnessed r0 rejected
    let r_omit = mk_rostered(
        0,
        vec![h32(&r1), h32(&r2)],
        vec![&r1_m, &r2_m],
        vec![&r1, &r2],
        vec![h32(&r1), h32(&r2)],
    );
    let omit_err = case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_omit,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .unwrap_err()
    .to_string();
    assert!(omit_err.contains("omitted"), "{omit_err}");

    // 4. Busy candidate bond in candidates rejected
    let busy_r0 = |bond_s: &str| bond_s == b0_op.to_string();
    let busy_err = case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_ok,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_r0,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .unwrap_err()
    .to_string();
    assert!(busy_err.contains("busy bond"), "{busy_err}");

    // 5. After r0 releases, canonical replacement [r1, r2] passes
    let mut rel_after = HashSet::new();
    rel_after.insert(h32(&r0));
    let r_repl = mk_rostered(
        1,
        vec![h32(&r1), h32(&r2)],
        vec![&r1_m, &r2_m],
        vec![&r1, &r2],
        vec![h32(&r1), h32(&r2)],
    );
    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_repl,
        prev_roster: Some(&r_ok),
        accepts: &acc_map,
        standings: &empty_standings,
        released: &rel_after,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .expect("canonical ordinary replacement passes");

    // 6. 15s arrival margin: r0 arrived 16s before roster (witnessed), r1 arrived 6s before roster (ignored)
    let t_roster = Instant::now();
    let seen_margin: HashMap<String, Instant> = [
        (h32(&r0), t_roster - Duration::from_secs(16)),
        (h32(&r1), t_roster - Duration::from_secs(6)),
    ]
    .into();
    let local_w = case::locally_witnessed_accepts(
        &alerted,
        &acc_map,
        &seen_margin,
        t_roster,
        Some(t_roster),
        Duration::from_secs(5),
        &empty_standings,
        &empty_rel,
        &empty_2fa,
        &utxo_rpc,
        &busy_none,
        rt.rpc.height(),
        case::exposure_bond(&alerted, 1_000_000),
        100,
    );
    assert_eq!(local_w, vec![h32(&r0)]);

    // 7. Single-member witness never blocks; selective withholding defeats union check;
    //    forged/duplicate embedded witness rejected; reissue digest binding enforced;
    //    majority witness blocks reissue 0 and dummy reissues 1..=2
    let w_single: HashMap<String, HashSet<String>> = [(
        pool_members[0].clone(),
        [h32(&r0), h32(&r1), h32(&r2)].into_iter().collect(),
    )]
    .into();
    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_omit,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &w_single,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .expect("single-member witness never refuses roster");

    let sign_w = |k: &Keypair, w: Vec<String>| -> String {
        wire::b64(&wire::sign(
            k,
            h0,
            Msg::AcceptWitness {
                case_id: cid.clone(),
                set_version: 0,
                witnessed: w,
                bar_hashes: None,
            },
        ))
    };
    // Selective withholding: caller embeds m0 & m1 lacking r0 while direct pool holds m1, m2, m3 with r0 -> still Omission
    let mut r_withhold = r_omit.clone();
    r_withhold.witness_lists = vec![
        sign_w(&pool_kps[0], vec![h32(&r1)]),
        sign_w(&pool_kps[1], vec![h32(&r1)]),
    ];
    let w_m123: HashMap<String, HashSet<String>> = [1usize, 2, 3]
        .into_iter()
        .map(|i| {
            (
                pool_members[i].clone(),
                [h32(&r0), h32(&r1)].into_iter().collect(),
            )
        })
        .collect();
    let withhold_err = case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_withhold,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &w_m123,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .unwrap_err();
    assert!(
        matches!(withhold_err, case::RankingError::Omission { ref missing, .. } if missing == &[h32(&r0)])
    );

    // Duplicate/non-pool embedded witness list rejected as Invalid
    let mut r_dup_w = r_omit.clone();
    r_dup_w.witness_lists = vec![
        sign_w(&pool_kps[0], vec![]),
        sign_w(&pool_kps[0], vec![h32(&r1)]),
    ];
    assert!(matches!(
        case::verify_roster_ranking(&case::RosterRankingCtx {
            alerted: &alerted,
            roster: &r_dup_w,
            prev_roster: None,
            accepts: &acc_map,
            standings: &empty_standings,
            released: &empty_rel,
            twofa_keys: &empty_2fa,
            utxo: &utxo_rpc,
            is_bond_busy: &busy_none,
            check_height: rt.rpc.height(),
            min_bond: case::exposure_bond(&alerted, 1_000_000),
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(case::OmissionWitness {
                direct_witnesses: &w_single,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &no_digests,
            }),
        }),
        Err(case::RankingError::Invalid(_))
    ));

    let raw_om_v0 = wire::sign(
        &pool_kps[0],
        h0,
        Msg::RosterOmission {
            case_id: cid.clone(),
            set_version: 0,
            reissue: 0,
            roster_digest: hex::encode(case::roster_digest(&alerted, &r_omit)),
            missing: vec![h32(&r0)],
            missing_accepts: vec![],
            missing_witnesses: vec![],
        },
    );
    let om_v0_dig = hex::encode(case::roster_omission_digest(&raw_om_v0));
    let prev_digs_v0: HashSet<String> = [om_v0_dig.clone()].into_iter().collect();

    // reissue 0 with non-empty answered_omissions rejected; reissue 1 with empty or wrong digest rejected
    let mut r_bad_re0 = r_ok.clone();
    r_bad_re0.answered_omissions = vec![om_v0_dig.clone()];
    assert!(matches!(
        case::verify_roster_ranking(&case::RosterRankingCtx {
            alerted: &alerted,
            roster: &r_bad_re0,
            prev_roster: None,
            accepts: &acc_map,
            standings: &empty_standings,
            released: &empty_rel,
            twofa_keys: &empty_2fa,
            utxo: &utxo_rpc,
            is_bond_busy: &busy_none,
            check_height: rt.rpc.height(),
            min_bond: case::exposure_bond(&alerted, 1_000_000),
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: None,
        }),
        Err(case::RankingError::Invalid(_))
    ));
    let mut r_re1_nodig = r_ok.clone();
    r_re1_nodig.reissue = 1;
    assert!(matches!(
        case::verify_roster_ranking(&case::RosterRankingCtx {
            alerted: &alerted,
            roster: &r_re1_nodig,
            prev_roster: None,
            accepts: &acc_map,
            standings: &empty_standings,
            released: &empty_rel,
            twofa_keys: &empty_2fa,
            utxo: &utxo_rpc,
            is_bond_busy: &busy_none,
            check_height: rt.rpc.height(),
            min_bond: case::exposure_bond(&alerted, 1_000_000),
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(case::OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &prev_digs_v0,
            }),
        }),
        Err(case::RankingError::Invalid(_))
    ));
    let mut r_re1_bad_dig = r_re1_nodig.clone();
    r_re1_bad_dig.answered_omissions = vec!["22".repeat(32)];
    assert!(matches!(
        case::verify_roster_ranking(&case::RosterRankingCtx {
            alerted: &alerted,
            roster: &r_re1_bad_dig,
            prev_roster: None,
            accepts: &acc_map,
            standings: &empty_standings,
            released: &empty_rel,
            twofa_keys: &empty_2fa,
            utxo: &utxo_rpc,
            is_bond_busy: &busy_none,
            check_height: rt.rpc.height(),
            min_bond: case::exposure_bond(&alerted, 1_000_000),
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(case::OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &no_flagged,
                prev_omission_digests: &prev_digs_v0,
            }),
        }),
        Err(case::RankingError::Invalid(_))
    ));

    let flagged_r0: HashSet<String> = [h32(&r0)].into_iter().collect();
    for dummy_re in [1u8, case::MAX_OMISSION_REISSUES] {
        let mut r_dummy = r_omit.clone();
        r_dummy.reissue = dummy_re;
        r_dummy.answered_omissions = vec![om_v0_dig.clone()];
        let err = case::verify_roster_ranking(&case::RosterRankingCtx {
            alerted: &alerted,
            roster: &r_dummy,
            prev_roster: None,
            accepts: &acc_map,
            standings: &empty_standings,
            released: &empty_rel,
            twofa_keys: &empty_2fa,
            utxo: &utxo_rpc,
            is_bond_busy: &busy_none,
            check_height: rt.rpc.height(),
            min_bond: case::exposure_bond(&alerted, 1_000_000),
            fallback_margin: 100,
            test_labor_pk: None,
            omission_witness: Some(case::OmissionWitness {
                direct_witnesses: &member_witnesses,
                pool_members: &pool_members,
                previously_flagged: &flagged_r0,
                prev_omission_digests: &prev_digs_v0,
            }),
        })
        .unwrap_err();
        assert!(
            matches!(err, case::RankingError::Omission { ref missing, .. } if missing == &[h32(&r0)])
        );
    }
    let mut r_re1 = r_ok.clone();
    r_re1.reissue = 1;
    r_re1.answered_omissions = vec![om_v0_dig];
    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_re1,
        prev_roster: None,
        accepts: &acc_map,
        standings: &empty_standings,
        released: &empty_rel,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &flagged_r0,
            prev_omission_digests: &prev_digs_v0,
        }),
    })
    .expect("reissue 1 including flagged r0 with valid RosterOmission digest passes");

    // 8. Provable BadPartial fault proof on live regtest bonds: real bad partial lets v1 drop saboteur,
    //    while forged proof against honest r0 is refused
    let sc =
        |k: &Keypair| musig2::secp::Scalar::from_slice(&k.secret_key().secret_bytes()).unwrap();
    let set = case::build_set(&alerted, &r_ok);
    let mut s0 = set.round1(&sc(&caller_m));
    let mut s1 = set.round1(&sc(&r0_m));
    let mut s2 = set.round1(&sc(&r1_m));
    let all_n = vec![
        s0.pubnonces.clone(),
        s1.pubnonces.clone(),
        s2.pubnonces.clone(),
    ];
    let signers_kp = [&caller, &r0, &r1];
    let sig_nonces_b64: Vec<String> = (0..3)
        .map(|i| {
            let raw = wire::sign(
                signers_kp[i],
                h0,
                Msg::SigNonces {
                    case_id: cid.clone(),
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
    let _p0 = set.round2(&sc(&caller_m), &mut s0, &all_n).unwrap();
    let p1 = set.round2(&sc(&r0_m), &mut s1, &all_n).unwrap();
    let mut p2_bad = set.round2(&sc(&r1_m), &mut s2, &all_n).unwrap();
    p2_bad.swap(0, 1);

    let p2_bad_b64 = wire::b64(&wire::sign(
        &r1,
        h0,
        Msg::SigPartials {
            case_id: cid.clone(),
            set_version: 0,
            signer: 2,
            partials: p2_bad.iter().map(|p| hex::encode(p.serialize())).collect(),
            seen: view_hex.clone(),
        },
    ));
    let p1_honest_b64 = wire::b64(&wire::sign(
        &r0,
        h0,
        Msg::SigPartials {
            case_id: cid.clone(),
            set_version: 0,
            signer: 1,
            partials: p1.iter().map(|p| hex::encode(p.serialize())).collect(),
            seen: view_hex,
        },
    ));
    let bad_proof = wire::SigningFaultProof::BadPartial {
        seat: h32(&r1),
        set_version: 0,
        sig_nonces: sig_nonces_b64.clone(),
        sig_partial: p2_bad_b64,
    };
    assert_eq!(
        case::verify_signing_fault_proof(&alerted, &r_ok, &bad_proof, &|_| false).unwrap(),
        h32(&r1)
    );
    let forged = wire::SigningFaultProof::BadPartial {
        seat: h32(&r0),
        set_version: 0,
        sig_nonces: sig_nonces_b64,
        sig_partial: p1_honest_b64,
    };
    assert!(case::verify_signing_fault_proof(&alerted, &r_ok, &forged, &|_| false).is_err());

    let mut fault_drop = HashSet::new();
    fault_drop.insert(h32(&r1));
    let r_fault_v1 = mk_rostered(
        1,
        vec![h32(&r0), h32(&r2)],
        vec![&r0_m, &r2_m],
        vec![&r0, &r2],
        vec![h32(&r0), h32(&r2)],
    );
    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &r_fault_v1,
        prev_roster: Some(&r_ok),
        accepts: &acc_map,
        standings: &empty_standings,
        released: &fault_drop,
        twofa_keys: &empty_2fa,
        utxo: &utxo_rpc,
        is_bond_busy: &busy_none,
        check_height: rt.rpc.height(),
        min_bond: case::exposure_bond(&alerted, 1_000_000),
        fallback_margin: 100,
        test_labor_pk: None,
        omission_witness: Some(case::OmissionWitness {
            direct_witnesses: &member_witnesses,
            pool_members: &pool_members,
            previously_flagged: &no_flagged,
            prev_omission_digests: &no_digests,
        }),
    })
    .expect("v1 dropping proven-faulty r1 and promoting r2 passes");
}
