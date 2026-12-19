//! Bitcoin Core 31.1 end-to-end regtest scenario for Batch 3a (SP1 Service Packages & Objective Ballot,
//! single caller source, #69/#70):
//! - `m3_two_package_medical_and_transport_single_source`: freezes a 2-package offer (`03 Medical` +
//!   `06 RescueAndTransport`, 50/50 split over 120,000 bounty + 400,000 reward + 50,000 deposit),
//!   validates `Template::check()` and frozen-offer immutability, verifies `reserve_seats` excludes an
//!   unrelated Security-only candidate and fills 3 seats deterministically, then settles the Medical-succeeds /
//!   Transport-fails ambulance outcome end to end on regtest via BOTH:
//!     * Path A: single v3 TRUC cooperative close (`260,000` Medical, `60,000` Transport, `250,000` Caller);
//!     * Path B: protected parent -> sign-child-first distribution packages (`ProtectedTemplate`).

use bitaid_core::endings::Pot;
use bitaid_core::oracle::Oracle;
use bitaid_core::outputs::{buffer, buffer_leaf, funding, funding_leaf, PROTECTED_COLD_DELAY};
use bitaid_core::packages::{
    disputed_bucket_draw, reserve_seats, settle_single_source, FundingPot, FundingRole,
    InsurerLayerSpec, LayerReservation, ObjectiveOutcome, PackageBallot, PackageCode, PackageSpec,
    SeatCandidate, ServiceOffer, UnitOutcome, SP1_CATALOGUE_VERSION,
};
use bitaid_core::payouts::caller_refund_spk;
use bitaid_core::presign::event_id;
use bitaid_core::protected::{
    attach_distribute_witness, build_distribution_child, build_parent_tx, child_sighash,
    verify_child_before_parent_release, ProtectedTemplate,
};
use bitaid_core::txbuild;
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::settle::{exact_sp1_multi_source_outputs, exact_sp1_single_source_outputs};
use bitaid_node::wire::{self, Msg, Template};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{ScriptBuf, Transaction, Witness};
use h3o::{LatLng, Resolution};
use musig2::secp::Scalar;
use serde_json::json;
use std::collections::BTreeMap;
use std::fs::{self, File};
use std::net::{TcpListener, TcpStream};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
use std::time::{Duration, Instant};

struct RegtestNode {
    child: Child,
    dir: PathBuf,
    rpc: Rpc,
    rpc_url: String,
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
            "bitaid-sp1-{}-{}-{}",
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
            rpc_url: url,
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

fn musig_scalar(k: &Keypair) -> Scalar {
    Scalar::from_slice(&k.secret_key().secret_bytes()).unwrap()
}

#[test]
fn m3_two_package_medical_and_transport_single_source() {
    let rt = RegtestNode::start("sp1");
    let secp = Secp256k1::new();

    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let r_ids = [kp(21), kp(22), kp(23)];
    let r_musigs = [kp(31), kp(32), kp(33)];
    let archs = [kp(41), kp(42), kp(43)];
    let oracle_kp = kp(48);
    let mut oracle_obj = Oracle::new();
    let attest_sec = oracle_obj.secret_for_tests();
    let attest_kp = Keypair::from_secret_key(
        &secp,
        &SecretKey::from_slice(&attest_sec.serialize()).unwrap(),
    );

    // Build and freeze SP1 two-package offer: 03 Medical + 06 RescueAndTransport (50/50 split)
    let pots = [50_000u64, 400_000, 120_000];
    let funding_sats: u64 = pots.iter().sum();
    let mut offer = ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![
            PackageSpec {
                code: PackageCode::Medical,
                endpoint: "patient-stabilized".into(),
                split_bps: 5_000,
            },
            PackageSpec {
                code: PackageCode::RescueAndTransport,
                endpoint: "hospital-er".into(),
                split_bps: 5_000,
            },
        ],
        caller_bounty: pots[2],
        caller_reward: pots[1],
        intervener_pct: 100,
        good_faith_pct: 0,
        max_seats: 3,
        frozen: false,
        insurer_layers: vec![],
    };
    let cid_a = [0x71u8; 32];
    offer.freeze(&cid_a).unwrap();
    assert!(
        offer
            .try_add_package(PackageSpec {
                code: PackageCode::FireAndHazards,
                endpoint: "fire".into(),
                split_bps: 0,
            })
            .is_err(),
        "frozen SP1 offer must reject post-acceptance package mutation"
    );

    let tmpl = Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 100,
        good_faith_pct: 0,
        max_signers: 3,
        joining_window: 10,
        dispute_blocks: 6,
        commit_blocks: 6,
        reveal_blocks: 6,
        endpoint_blocks: 0,
        refund_delay: 200,
        review_delay: 2,
        review_pct: Some(0),
        min_labor_score: 0,
        refund_xpub: "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string(),
        stepdown_if_unfilled: false,
        service_offer: Some(offer.clone()),
        seat_classes: vec![],
        stall: None,
    };
    std::env::remove_var("BITAID_SP1_EXPERIMENTAL");
    tmpl.check()
        .expect("SP1 Template::check passes without experimental flag");

    let mut bad_tmpl = tmpl.clone();
    bad_tmpl.service_offer.as_mut().unwrap().max_seats = 4;
    assert!(
        bad_tmpl.check().is_err(),
        "an SP1 template with max_seats > max_signers must still be rejected"
    );

    // Seat reservation: Security-only candidate is excluded despite highest rank; Medical, Transport,
    // and backup candidate fill the 3 slots cleanly.
    let cands = vec![
        SeatCandidate {
            bond_id: h32(&kp(90)),
            rank_score: 999,
            offered_packages: vec![PackageCode::PersonalSecurity],
        },
        SeatCandidate {
            bond_id: h32(&r_ids[0]),
            rank_score: 200,
            offered_packages: vec![PackageCode::Medical],
        },
        SeatCandidate {
            bond_id: h32(&r_ids[1]),
            rank_score: 180,
            offered_packages: vec![PackageCode::RescueAndTransport],
        },
        SeatCandidate {
            bond_id: h32(&r_ids[2]),
            rank_score: 150,
            offered_packages: vec![PackageCode::Medical, PackageCode::RescueAndTransport],
        },
    ];
    let plan = reserve_seats(&offer, &cands).unwrap();
    assert!(!plan.seated.contains(&h32(&kp(90))));
    assert_eq!(plan.seated.len(), 3);
    assert_eq!(
        plan.primary_matches[&PackageCode::Medical],
        Some(h32(&r_ids[0]))
    );
    assert_eq!(
        plan.primary_matches[&PackageCode::RescueAndTransport],
        Some(h32(&r_ids[1]))
    );
    assert!(plan.uncovered_packages.is_empty());

    // Ambulance objective ballots: both packages attempted; Medical (seat 0) succeeds, Transport (seat 1) fails.
    let med_ballot = PackageBallot {
        code: PackageCode::Medical,
        intervention_weights: [(0, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
    };
    let tr_ballot = PackageBallot {
        code: PackageCode::RescueAndTransport,
        intervention_weights: [(1, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: false,
                good_faith_eligible: false,
                contributors: [(1, 2)].into(),
            }],
        }],
    };
    let sp1 = settle_single_source(&offer, 3, &[med_ballot.clone(), tr_ballot.clone()]).unwrap();
    assert_eq!(sp1.seat_total_sats, vec![260_000, 60_000, 0]);
    assert_eq!(sp1.caller_unearned_total, 200_000);
    let bdraw = disputed_bucket_draw(
        &sp1.bounty_ratio.0,
        sp1.bounty_ratio.1,
        20,
        &"00".repeat(32),
        "sp1-regtest",
    );
    assert_eq!(bdraw.iter().sum::<u32>(), 20);

    // Helper to stand up an incident on regtest for a given case_id.
    let setup_incident = |cid_bytes: [u8; 32], oracle_o: &mut Oracle| {
        let tip = rt.rpc.height();
        let fb = tip + 15_000;
        let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), fb);
        let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();
        let h0 = rt.mine(1);

        let cid = hex::encode(cid_bytes);
        let cell = LatLng::new(13.6929, -89.2182)
            .unwrap()
            .to_cell(Resolution::Eight)
            .to_string();
        let reg_sig = schnorr_sign(
            &caller_w,
            &case::registration_digest(&h32(&caller_sc), &tmpl, &funding_op.to_string()),
        );
        let reg_bytes = wire::sign(
            &caller,
            h0,
            Msg::Registration {
                funding: funding_op.to_string(),
                funding_value: funding_sats,
                wallet_key: h32(&caller_w),
                scoped_key: h32(&caller_sc),
                oracle_key: h32(&oracle_kp),
                attest_key: h32(&attest_kp),
                preferred_key: String::new(),
                fallback_height: fb,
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
                pre_trigger: "cc".repeat(32),
                place: "Hospital Road".into(),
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

        let nonces = Pot::ALL.map(|p| oracle_o.announce(&event_id(&cid_bytes, p)));
        let nonce_hex: Vec<String> = nonces.iter().map(|p| hex::encode(p.serialize())).collect();
        let roster_prelim = Msg::Roster {
            case_id: cid,
            set_version: 0,
            seats: r_ids.iter().map(h32).collect(),
            musig_keys: r_musigs
                .iter()
                .map(|k| hex::encode(k.public_key().serialize()))
                .collect(),
            payout_spks: r_ids.iter().map(|k| p2tr_spk(k).to_hex_string()).collect(),
            oracle_nonces: nonce_hex,
            refund_height: h0 + tmpl.refund_delay,
            incident_txid: format!("{:064x}", 0),
            sealed_keys: vec![],
            archivists: archs.iter().map(h32).collect(),
            caller_musig: hex::encode(caller_m.public_key().serialize()),
            dropped_releases: vec![],
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: vec![],
            reissue: 0,
            dropped_faults: vec![],
            witness_lists: vec![],
            answered_omissions: vec![],
        };
        let mut rostered = Rostered::from_msg(&roster_prelim).unwrap();
        let inc_tx = case::incident_tx(&alerted, &rostered);
        rostered.incident_txid = inc_tx.compute_txid();
        let mut set = case::build_set(&alerted, &rostered);
        let mut secrets = vec![musig_scalar(&caller_m)];
        secrets.extend(r_musigs.iter().map(musig_scalar));
        set.sign_locally(&secrets);
        assert!(set.verify_all());

        let mut inc_signed = inc_tx;
        let inc_d = txbuild::scriptspend_digest(
            &inc_signed,
            0,
            &[txbuild::txout(funding_sats, ftree.script_pubkey())],
            &ftree.scripts[funding_leaf::ACCEPT],
        );
        inc_signed.input[0].witness = Witness::from_slice(&[
            schnorr_sign(&oracle_kp, &inc_d).to_vec(),
            schnorr_sign(&caller_sc, &inc_d).to_vec(),
            ftree.scripts[funding_leaf::ACCEPT].to_bytes(),
            ftree.control(funding_leaf::ACCEPT).serialize(),
        ]);
        rt.rpc
            .package(&inc_signed)
            .expect("confirm SP1 incident tx");
        rt.mine(1);
        (alerted, rostered, set, secrets)
    };

    // --- Path A: Cooperative Close in ONE v3 TRUC tx on regtest ---
    let (alerted_a, rostered_a, set_a, secrets_a) = setup_incident(cid_a, &mut oracle_obj);
    let parties_a = case::terms(&alerted_a, &rostered_a).parties;
    let exact_a = exact_sp1_single_source_outputs(
        pots,
        &offer,
        &parties_a,
        &[med_ballot.clone(), tr_ballot.clone()],
    )
    .unwrap();
    let xpub = bitcoin::bip32::Xpub::from_str(&tmpl.refund_xpub).unwrap();
    let caller_ref_a = caller_refund_spk(&xpub, &cid_a);
    let coop_tx = set_a.sign_cooperative_close_locally(&exact_a.merged, &secrets_a);
    rt.rpc
        .package(&coop_tx)
        .expect("relay SP1 cooperative close");
    rt.mine(1);
    let coop_id = coop_tx.compute_txid().to_string();
    assert_eq!(rt.rpc.paid_to(&coop_id, &p2tr_spk(&r_ids[0])), 260_000);
    assert_eq!(rt.rpc.paid_to(&coop_id, &p2tr_spk(&r_ids[1])), 60_000);
    assert_eq!(rt.rpc.paid_to(&coop_id, &p2tr_spk(&r_ids[2])), 0);
    assert_eq!(rt.rpc.paid_to(&coop_id, &caller_ref_a), 250_000);

    // --- Path B: Disputed exact settlement via Batch 2 protected parent -> child routes on regtest ---
    let cid_b = [0x72u8; 32];
    let (alerted_b, rostered_b, set_b, _) = setup_incident(cid_b, &mut oracle_obj);
    let parties_b = case::terms(&alerted_b, &rostered_b).parties;
    let exact_b =
        exact_sp1_single_source_outputs(pots, &offer, &parties_b, &[med_ballot, tr_ballot])
            .unwrap();
    let (_, arch_policy) = case::protected_tree(&alerted_b, &rostered_b).unwrap();
    let tpl = ProtectedTemplate::new(arch_policy, xo(&oracle_kp), xo(&caller_w)).unwrap();

    let mut sorted_archs: Vec<&Keypair> = archs.iter().collect();
    sorted_archs.sort_by_key(|k| xo(k));

    let rew_parent_id = set_b
        .find(Pot::Reward, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();
    let bou_parent_id = set_b
        .find(Pot::Bounty, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();

    let sign_child = |pot_val: u64, parent_txid: bitcoin::Txid, outs: &[(u64, ScriptBuf)]| {
        let mut child = build_distribution_child(parent_txid, pot_val, outs).unwrap();
        let dig = child_sighash(&tpl, &child, pot_val);
        attach_distribute_witness(
            &tpl,
            &mut child,
            schnorr_sign(&oracle_kp, &dig),
            &[
                Some(schnorr_sign(sorted_archs[0], &dig)),
                Some(schnorr_sign(sorted_archs[1], &dig)),
                None,
            ],
        )
        .unwrap();
        verify_child_before_parent_release(
            &tpl,
            parent_txid,
            pot_val,
            &child,
            true,
            PROTECTED_COLD_DELAY,
        )
        .unwrap();
        child
    };

    let rew_child = sign_child(pots[1], rew_parent_id, &exact_b.reward);
    let bou_child = sign_child(pots[2], bou_parent_id, &exact_b.bounty);

    let d_att = oracle_obj
        .attest(
            &event_id(&cid_b, Pot::Deposit),
            &set_b.message(Pot::Deposit, "returned").unwrap(),
        )
        .unwrap();
    let r_att = oracle_obj
        .attest(
            &event_id(&cid_b, Pot::Reward),
            &set_b
                .message(Pot::Reward, "protected distribution")
                .unwrap(),
        )
        .unwrap();
    let b_att = oracle_obj
        .attest(
            &event_id(&cid_b, Pot::Bounty),
            &set_b
                .message(Pot::Bounty, "protected distribution")
                .unwrap(),
        )
        .unwrap();

    let dep_tx = set_b.complete(Pot::Deposit, "returned", d_att).unwrap();
    let rew_parent = set_b
        .complete(Pot::Reward, "protected distribution", r_att)
        .unwrap();
    let bou_parent = set_b
        .complete(Pot::Bounty, "protected distribution", b_att)
        .unwrap();

    rt.rpc.package(&dep_tx).expect("SP1 deposit parent");
    rt.rpc.package(&rew_parent).expect("SP1 reward parent");
    rt.rpc.package(&bou_parent).expect("SP1 bounty parent");
    rt.mine(1);

    rt.rpc.package(&rew_child).expect("SP1 reward child");
    rt.rpc.package(&bou_child).expect("SP1 bounty child");
    rt.mine(1);

    let rew_cid = rew_child.compute_txid().to_string();
    let bou_cid = bou_child.compute_txid().to_string();
    let caller_ref_b = caller_refund_spk(&xpub, &cid_b);
    assert_eq!(
        rt.rpc.paid_to(&rew_cid, &p2tr_spk(&r_ids[0]))
            + rt.rpc.paid_to(&bou_cid, &p2tr_spk(&r_ids[0])),
        260_000
    );
    assert_eq!(rt.rpc.paid_to(&bou_cid, &p2tr_spk(&r_ids[1])), 60_000);
    assert_eq!(
        rt.rpc
            .paid_to(&dep_tx.compute_txid().to_string(), &caller_ref_b)
            + rt.rpc.paid_to(&rew_cid, &caller_ref_b),
        250_000
    );
}

#[test]
fn m3_live_sp1_two_package_reserve_seats_and_protected_settlement() {
    use bitcoin::consensus::encode::deserialize;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    struct LiveClusterGuard {
        dir: PathBuf,
        stop_miner: Arc<AtomicBool>,
        miner: Option<std::thread::JoinHandle<()>>,
        children: Vec<Child>,
    }

    impl Drop for LiveClusterGuard {
        fn drop(&mut self) {
            self.stop_miner.store(true, Ordering::Relaxed);
            if let Some(h) = self.miner.take() {
                let _ = h.join();
            }
            for c in &mut self.children {
                let _ = c.kill();
                let _ = c.wait();
            }
            let _ = fs::remove_dir_all(&self.dir);
        }
    }

    let rt = RegtestNode::start("m3sp1");
    rt.mine(10);
    for wname in ["caller", "resp_sec", "resp_med", "resp_tr"] {
        let _ = rt.rpc.call("createwallet", json!([wname]));
        let wrpc = Rpc::new(&rt.rpc_url, wname);
        for _ in 0..6 {
            let addr = wrpc
                .wcall("getnewaddress", json!([]))
                .expect("new wallet addr");
            rt.rpc
                .wcall("sendtoaddress", json!([addr.as_str().unwrap(), 1.0]))
                .expect("fund role wallet");
        }
    }
    rt.mine(1);
    let index_from = rt.rpc.height().to_string();

    let work_dir = std::env::temp_dir().join(format!(
        "bitaid-live-sp1-{}-{}",
        std::process::id(),
        rand::random::<u32>()
    ));
    let logs_dir = work_dir.join("logs");
    fs::create_dir_all(&logs_dir).expect("create logs dir");
    let arch_dirs: Vec<PathBuf> = (1..=3)
        .map(|i| {
            let d = work_dir.join(format!("arch{i}"));
            fs::create_dir_all(&d).expect("create arch dir");
            d
        })
        .collect();

    // Seat 0 = resp-med (3,000,000 bond), Seat 1 = resp-tr (2,000,000 bond).
    // Medical succeeds (240,000 reward + 60,000 bounty); Transport fails without good-faith
    // (0 reward, 40,000 bounty; 160,000 unearned reward returns to caller).
    let med_ballot = PackageBallot {
        code: PackageCode::Medical,
        intervention_weights: [(0, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
    };
    let tr_ballot = PackageBallot {
        code: PackageCode::RescueAndTransport,
        intervention_weights: [(1, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: false,
                good_faith_eligible: false,
                contributors: [(1, 2)].into(),
            }],
        }],
    };
    let ballots_path = work_dir.join("sp1_ballots.json");
    fs::write(
        &ballots_path,
        serde_json::to_string(&vec![med_ballot, tr_ballot]).expect("serialize sp1 ballots"),
    )
    .expect("write sp1 ballots file");
    let ballots_flag = format!("@{}", ballots_path.display());

    let stop_miner = Arc::new(AtomicBool::new(false));
    let stop_clone = stop_miner.clone();
    let mine_rpc_url = rt.rpc_url.clone();
    let mine_addr = rt.mine_addr.clone();
    let miner = std::thread::spawn(move || {
        let rpc = Rpc::new(&mine_rpc_url, "w");
        while !stop_clone.load(Ordering::Relaxed) {
            std::thread::sleep(Duration::from_secs(3));
            if stop_clone.load(Ordering::Relaxed) {
                break;
            }
            let _ = rpc.call("generatetoaddress", json!([1, mine_addr]));
        }
    });

    let mut guard = LiveClusterGuard {
        dir: work_dir.clone(),
        stop_miner,
        miner: Some(miner),
        children: Vec::new(),
    };

    let bin = env!("CARGO_BIN_EXE_bitaid-node");
    let gossip_port = free_port();
    let gossip_addr = format!("127.0.0.1:{gossip_port}");

    let spawn_logged = |name: &str, wallet: &str, args: &[String]| -> Child {
        let out_file = File::create(logs_dir.join(format!("{name}.out"))).expect("out file");
        let log_file = File::create(logs_dir.join(format!("{name}.log"))).expect("log file");
        let mut cmd = Command::new(bin);
        cmd.current_dir(&work_dir)
            .args(args)
            .env("BITAID_RPC", &rt.rpc_url)
            .env("BITAID_WALLET", wallet)
            .env("BITAID_INDEX_FROM", &index_from)
            .env("BITAID_CHECKPOINT_BLOCKS", "1")
            .env("BITAID_DRAW_BLOCKS", "12")
            .env("BITAID_TEST_SP1_BALLOTS", &ballots_flag)
            .env("HOME", &work_dir)
            .stdout(Stdio::from(out_file))
            .stderr(Stdio::from(log_file));
        cmd.spawn()
            .unwrap_or_else(|e| panic!("failed to spawn {name}: {e}"))
    };

    let s = |v: &str| v.to_string();
    guard.children.push(spawn_logged(
        "core",
        "w",
        &[
            s("--role"),
            s("core"),
            s("--name"),
            s("core"),
            s("--listen-gossip"),
            gossip_addr.clone(),
        ],
    ));
    let start_wait = Instant::now();
    loop {
        if TcpStream::connect(&gossip_addr).is_ok() {
            break;
        }
        assert!(
            start_wait.elapsed() < Duration::from_secs(15),
            "core gossip port did not open"
        );
        std::thread::sleep(Duration::from_millis(100));
    }

    let pool_args = vec![s("--peer"), gossip_addr.clone(), s("--pool"), s("sp1p")];
    for i in 1..=4 {
        let mut args = vec![
            s("--role"),
            s("pool-member"),
            s("--name"),
            format!("pool{i}"),
            s("--id"),
            i.to_string(),
            s("--n"),
            s("4"),
            s("--t"),
            s("3"),
            s("--exit-after"),
            s("300"),
        ];
        args.extend(pool_args.clone());
        guard
            .children
            .push(spawn_logged(&format!("pool{i}"), "w", &args));
    }

    for (idx, adir) in arch_dirs.iter().enumerate() {
        let i = idx + 1;
        let port = free_port();
        let mut args = vec![
            s("--role"),
            s("archivist"),
            s("--name"),
            format!("arch{i}"),
            s("--dir"),
            adir.to_string_lossy().into_owned(),
            s("--listen"),
            format!("127.0.0.1:{port}"),
            s("--exit-after"),
            s("300"),
        ];
        args.extend(pool_args.clone());
        guard
            .children
            .push(spawn_logged(&format!("arch{i}"), "w", &args));
    }

    let ready_deadline = Instant::now() + Duration::from_secs(90);
    loop {
        let pools_ok = (1..=4).all(|i| {
            fs::read_to_string(logs_dir.join(format!("pool{i}.log")))
                .map(|c| c.contains("pool ready:"))
                .unwrap_or(false)
        });
        let archs_ok = (1..=3).all(|i| {
            fs::read_to_string(logs_dir.join(format!("arch{i}.log")))
                .map(|c| c.contains("Blossom server at"))
                .unwrap_or(false)
        });
        if pools_ok && archs_ok {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "pool/archivists not ready in 90s"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    // Security-only responder bypasses client filter via --force-accept and stakes highest bond
    // (5M sats) so only caller reserve_seats + pool check_roster can exclude it!
    let mut r_sec_args = vec![
        s("--role"),
        s("responder"),
        s("--name"),
        s("resp-sec"),
        s("--bond"),
        s("5000000"),
        s("--packages"),
        s("1"),
        s("--force-accept"),
        s("--accept-delay-ms"),
        s("0"),
        s("--archivists"),
        s("3"),
        s("--settle-wait"),
        s("240"),
    ];
    r_sec_args.extend(pool_args.clone());
    let mut r_sec = spawn_logged("resp_sec", "resp_sec", &r_sec_args);

    let mut r_med_args = vec![
        s("--role"),
        s("responder"),
        s("--name"),
        s("resp-med"),
        s("--bond"),
        s("3000000"),
        s("--packages"),
        s("3"),
        s("--accept-delay-ms"),
        s("300"),
        s("--archivists"),
        s("3"),
        s("--settle-wait"),
        s("240"),
        s("--broadcast"),
    ];
    r_med_args.extend(pool_args.clone());
    let mut r_med = spawn_logged("resp_med", "resp_med", &r_med_args);

    let mut r_tr_args = vec![
        s("--role"),
        s("responder"),
        s("--name"),
        s("resp-tr"),
        s("--bond"),
        s("2000000"),
        s("--packages"),
        s("6"),
        s("--accept-delay-ms"),
        s("300"),
        s("--archivists"),
        s("3"),
        s("--settle-wait"),
        s("240"),
    ];
    r_tr_args.extend(pool_args.clone());
    let mut r_tr = spawn_logged("resp_tr", "resp_tr", &r_tr_args);

    std::thread::sleep(Duration::from_secs(2));

    let mut caller_args = vec![
        s("--role"),
        s("caller"),
        s("--name"),
        s("caller"),
        s("--deposit"),
        s("50000"),
        s("--reward"),
        s("400000"),
        s("--bounty"),
        s("100000"),
        s("--good-faith-pct"),
        s("0"),
        s("--sp1-offer"),
        s("3:6000:medical-ep,6:4000:transport-ep"),
        s("--max-seats"),
        s("2"),
        s("--window"),
        s("8"),
        s("--dispute-blocks"),
        s("3"),
        s("--commit-blocks"),
        s("8"),
        s("--reveal-blocks"),
        s("3"),
        s("--review-pct"),
        s("0"),
        s("--archivists"),
        s("3"),
        s("--alert-delay"),
        s("2"),
        s("--mine"),
        s("--settle-wait"),
        s("240"),
    ];
    caller_args.extend(pool_args.clone());
    let mut caller = spawn_logged("caller", "caller", &caller_args);

    let caller_status = caller.wait().expect("wait caller");
    let r_med_status = r_med.wait().expect("wait resp_med");
    let r_tr_status = r_tr.wait().expect("wait resp_tr");
    let _ = r_sec.kill();
    let _ = r_sec.wait();
    let _ = guard;

    let read_log = |name: &str| fs::read_to_string(logs_dir.join(name)).unwrap_or_default();
    let caller_out = read_log("caller.out");
    let r_sec_log = read_log("resp_sec.log");
    let r_med_out = read_log("resp_med.out");
    let r_tr_out = read_log("resp_tr.out");

    if !caller_status.success()
        || !r_med_status.success()
        || !r_tr_status.success()
        || caller_out.contains("FAIL")
        || r_med_out.contains("FAIL")
        || r_tr_out.contains("FAIL")
    {
        eprintln!("=== caller.out ===\n{caller_out}");
        eprintln!("=== resp_sec.log ===\n{r_sec_log}");
        eprintln!("=== resp_med.out ===\n{r_med_out}");
        eprintln!("=== resp_tr.out ===\n{r_tr_out}");
        for i in 1..=4 {
            eprintln!("=== pool{i}.log ===\n{}", read_log(&format!("pool{i}.log")));
        }
        panic!(
            "live SP1 scenario failed: caller={caller_status}, med={r_med_status}, tr={r_tr_status}"
        );
    }

    assert!(
        r_sec_log.contains("does not seat me (standby)"),
        "Security-only responder must be placed on standby / excluded from SP1 roster:\n{r_sec_log}"
    );
    assert!(
        caller_out.contains("reward: protected distribution child confirmed on chain")
            && caller_out.contains("bounty: protected distribution child confirmed on chain"),
        "caller did not confirm both SP1 protected children:\n{caller_out}"
    );
    assert!(
        r_med_out.contains("my shares arrived at my payout address") && r_med_out.contains("300000 sats"),
        "Medical responder should receive exact 300000 sats (240k reward + 60k bounty):\n{r_med_out}"
    );
    assert!(
        r_tr_out.contains("my shares arrived at my payout address")
            && r_tr_out.contains("40000 sats"),
        "Transport responder should receive exact 40000 sats (Transport bounty only):\n{r_tr_out}"
    );

    let mut rew_child: Option<Transaction> = None;
    let mut bou_child: Option<Transaction> = None;
    for adir in &arch_dirs {
        for entry in fs::read_dir(adir).expect("read arch dir") {
            let entry = entry.expect("dir entry");
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("protected-") && fname.ends_with("-1.tx") && rew_child.is_none() {
                rew_child = Some(deserialize(&fs::read(entry.path()).unwrap()).unwrap());
            } else if fname.starts_with("protected-")
                && fname.ends_with("-2.tx")
                && bou_child.is_none()
            {
                bou_child = Some(deserialize(&fs::read(entry.path()).unwrap()).unwrap());
            }
        }
    }
    let rew = rew_child.expect("persisted SP1 reward child");
    let bou = bou_child.expect("persisted SP1 bounty child");
    let rew_outs: Vec<(u64, ScriptBuf)> = rew
        .output
        .iter()
        .filter(|o| o.value.to_sat() > 0)
        .map(|o| (o.value.to_sat(), o.script_pubkey.clone()))
        .collect();
    let bou_outs: Vec<(u64, ScriptBuf)> = bou
        .output
        .iter()
        .filter(|o| o.value.to_sat() > 0)
        .map(|o| (o.value.to_sat(), o.script_pubkey.clone()))
        .collect();
    assert_eq!(rew_outs.len(), 2, "reward child outputs: {rew_outs:?}");
    assert_eq!(rew_outs[0].0, 240_000);
    assert_eq!(rew_outs[1].0, 160_000);
    assert_eq!(bou_outs.len(), 2, "bounty child outputs: {bou_outs:?}");
    assert_eq!(bou_outs[0].0, 60_000);
    assert_eq!(bou_outs[1].0, 40_000);
    assert_eq!(rt.rpc.received(&rew_outs[0].1), 300_000);
    assert_eq!(rt.rpc.received(&bou_outs[1].1), 40_000);
    assert!(
        rt.rpc.received(&rew_outs[1].1) >= 210_000,
        "caller unearned Transport reward (160k) + deposit (50k) must reach caller >= 210k"
    );
}

#[test]
fn m3_sp1_multi_source_and_enforced_ranking() {
    let rt = RegtestNode::start("sp1ms");
    let secp = Secp256k1::new();

    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let (r0, r1, r2) = (kp(21), kp(22), kp(23));
    let (r0_m, r1_m, r2_m) = (kp(31), kp(32), kp(33));
    let (fire_cold, live_cold) = (kp(36), kp(37));
    let (fire_sc, live_sc) = (kp(38), kp(39));
    let archs = [kp(41), kp(42), kp(43)];
    let oracle_kp = kp(48);
    let mut oracle_obj = Oracle::new();
    let attest_sec = oracle_obj.secret_for_tests();
    let attest_kp = Keypair::from_secret_key(
        &secp,
        &SecretKey::from_slice(&attest_sec.serialize()).unwrap(),
    );

    let fire_refund_spk = p2tr_spk(&kp(51));
    let live_refund_spk = p2tr_spk(&kp(52));
    let mut arch_pks: Vec<XOnlyPublicKey> = archs.iter().map(xo).collect();
    arch_pks.sort();
    arch_pks.dedup();
    let arch_policy = bitaid_core::scripts::KeyPolicy::of(arch_pks.len() / 2 + 1, arch_pks);

    let tip = rt.rpc.height();
    let bf = tip + 15_000;
    // Distinct on-chain insurer buffer UTXOs + ProtectedTemplate targets for Fire (450,000) and Livestock (150,000)
    let fire_buf = buffer(&secp, &xo(&fire_sc), &xo(&fire_cold), &xo(&oracle_kp), bf);
    let live_buf = buffer(&secp, &xo(&live_sc), &xo(&live_cold), &xo(&oracle_kp), bf);
    let tpl_fire =
        ProtectedTemplate::new(arch_policy.clone(), xo(&oracle_kp), xo(&fire_cold)).unwrap();
    let tpl_live =
        ProtectedTemplate::new(arch_policy.clone(), xo(&oracle_kp), xo(&live_cold)).unwrap();
    let fire_op = rt.rpc.fund(&fire_buf.script_pubkey(), 450_000).unwrap();
    let live_op = rt.rpc.fund(&live_buf.script_pubkey(), 150_000).unwrap();

    // Fund responder bonds on regtest so pool ranking verification exercises live UTXOs
    let b0_tree = bitaid_core::outputs::bond_with(
        &secp,
        &bitaid_core::scripts::KeyPolicy::single(xo(&r0)),
        &xo(&r0),
        &xo(&oracle_kp),
        bf,
    );
    let b1_tree = bitaid_core::outputs::bond_with(
        &secp,
        &bitaid_core::scripts::KeyPolicy::single(xo(&r1)),
        &xo(&r1),
        &xo(&oracle_kp),
        bf,
    );
    let b2_tree = bitaid_core::outputs::bond_with(
        &secp,
        &bitaid_core::scripts::KeyPolicy::single(xo(&r2)),
        &xo(&r2),
        &xo(&oracle_kp),
        bf,
    );
    let b0_op = rt.rpc.fund(&b0_tree.script_pubkey(), 3_000_000).unwrap();
    let b1_op = rt.rpc.fund(&b1_tree.script_pubkey(), 2_000_000).unwrap();
    let b2_op = rt.rpc.fund(&b2_tree.script_pubkey(), 1_500_000).unwrap();

    let pots = [50_000u64, 100_000, 0];
    let caller_funding_sats: u64 = pots.iter().sum();
    let caller_ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), bf);
    let caller_fop = rt
        .rpc
        .fund(&caller_ftree.script_pubkey(), caller_funding_sats)
        .unwrap();
    let h0 = rt.mine(1);

    let mut offer = ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![
            PackageSpec {
                code: PackageCode::FireAndHazards,
                endpoint: "fire-containment".into(),
                split_bps: 5_000,
            },
            PackageSpec {
                code: PackageCode::AnimalRescue,
                endpoint: "barn-safe".into(),
                split_bps: 5_000,
            },
        ],
        caller_bounty: pots[2],
        caller_reward: pots[1],
        intervener_pct: 70,
        good_faith_pct: 0,
        max_seats: 2,
        frozen: false,
        insurer_layers: vec![
            InsurerLayerSpec {
                layer_id: "fire-specialist".into(),
                catalogue_version: SP1_CATALOGUE_VERSION,
                role: FundingRole::Offer,
                covered_packages: vec![PackageCode::FireAndHazards],
                refund_spk_hex: fire_refund_spk.to_hex_string(),
                policy_cap_sats: 450_000,
                reservations: vec![LayerReservation {
                    outpoint: fire_op.to_string(),
                    package: PackageCode::FireAndHazards,
                    pot: FundingPot::Reward,
                    amount_sats: 450_000,
                }],
            },
            InsurerLayerSpec {
                layer_id: "livestock-insurer".into(),
                catalogue_version: SP1_CATALOGUE_VERSION,
                role: FundingRole::Offer,
                covered_packages: vec![PackageCode::AnimalRescue],
                refund_spk_hex: live_refund_spk.to_hex_string(),
                policy_cap_sats: 150_000,
                reservations: vec![LayerReservation {
                    outpoint: live_op.to_string(),
                    package: PackageCode::AnimalRescue,
                    pot: FundingPot::Reward,
                    amount_sats: 150_000,
                }],
            },
        ],
    };
    let cid_bytes = [0x81u8; 32];
    offer.freeze(&cid_bytes).unwrap();

    let tmpl = Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 70,
        good_faith_pct: 0,
        max_signers: 4,
        joining_window: 10,
        dispute_blocks: 6,
        commit_blocks: 6,
        reveal_blocks: 6,
        endpoint_blocks: 0,
        refund_delay: 200,
        review_delay: 2,
        review_pct: Some(0),
        min_labor_score: 0,
        refund_xpub: "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string(),
        stepdown_if_unfilled: true,
        service_offer: Some(offer.clone()),
        seat_classes: vec![],
        stall: None,
    };
    tmpl.check().expect("valid multi-source SP1 template");

    // No caller min_labor_score customization allowed on SP1 offers
    let mut bad_tmpl = tmpl.clone();
    bad_tmpl.min_labor_score = 3;
    assert!(bad_tmpl.check().is_err());

    let cid = hex::encode(cid_bytes);
    let cell = LatLng::new(13.6929, -89.2182)
        .unwrap()
        .to_cell(Resolution::Eight)
        .to_string();
    let reg_sig = schnorr_sign(
        &caller_w,
        &case::registration_digest(&h32(&caller_sc), &tmpl, &caller_fop.to_string()),
    );
    let reg_bytes = wire::sign(
        &caller,
        h0,
        Msg::Registration {
            funding: caller_fop.to_string(),
            funding_value: caller_funding_sats,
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
            pre_trigger: "dd".repeat(32),
            place: "Farm Road".into(),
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

    // Enforce deterministic SP1 ranking against live regtest UTXOs:
    // r0 offers Fire (3M bond), r1 offers Animal (2M bond), r2 offers Fire (1.5M bond).
    let acc_map: std::collections::HashMap<String, case::AcceptInfo> = [
        (
            h32(&r0),
            case::AcceptInfo {
                musig_key: hex::encode(r0_m.public_key().serialize()),
                payout_spk: p2tr_spk(&r0).to_hex_string(),
                bond: b0_op.to_string(),
                bond_scoped: h32(&r0),
                bond_cold: h32(&r0),
                bond_fallback: bf,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                offered_packages: vec![PackageCode::FireAndHazards],
                claimed_eta_secs: 100,
                accept_hash: "h0".into(),
                twofa_sig: None,
                twofa_digest: None,
            },
        ),
        (
            h32(&r1),
            case::AcceptInfo {
                musig_key: hex::encode(r1_m.public_key().serialize()),
                payout_spk: p2tr_spk(&r1).to_hex_string(),
                bond: b1_op.to_string(),
                bond_scoped: h32(&r1),
                bond_cold: h32(&r1),
                bond_fallback: bf,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                offered_packages: vec![PackageCode::AnimalRescue],
                claimed_eta_secs: 100,
                accept_hash: "h1".into(),
                twofa_sig: None,
                twofa_digest: None,
            },
        ),
        (
            h32(&r2),
            case::AcceptInfo {
                musig_key: hex::encode(r2_m.public_key().serialize()),
                payout_spk: p2tr_spk(&r2).to_hex_string(),
                bond: b2_op.to_string(),
                bond_scoped: h32(&r2),
                bond_cold: h32(&r2),
                bond_fallback: bf,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                offered_packages: vec![PackageCode::FireAndHazards],
                claimed_eta_secs: 100,
                accept_hash: "h2".into(),
                twofa_sig: None,
                twofa_digest: None,
            },
        ),
    ]
    .into();

    let nonces = Pot::ALL.map(|p| oracle_obj.announce(&event_id(&cid_bytes, p)));
    let nonce_hex: Vec<String> = nonces.iter().map(|p| hex::encode(p.serialize())).collect();
    let cands_all = vec![h32(&r0), h32(&r1), h32(&r2)];
    let roster_msg = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: vec![h32(&r0), h32(&r1)],
        musig_keys: vec![
            hex::encode(r0_m.public_key().serialize()),
            hex::encode(r1_m.public_key().serialize()),
        ],
        payout_spks: vec![p2tr_spk(&r0).to_hex_string(), p2tr_spk(&r1).to_hex_string()],
        oracle_nonces: nonce_hex,
        refund_height: h0 + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: archs.iter().map(h32).collect(),
        caller_musig: hex::encode(caller_m.public_key().serialize()),
        dropped_releases: vec![],
        pot_slices: None,
        slice_nonces_reward: vec![],
        slice_nonces_bounty: vec![],
        candidates: cands_all.clone(),
        reissue: 0,
        dropped_faults: vec![],
        witness_lists: vec![],
        answered_omissions: vec![],
    };
    let mut rostered = Rostered::from_msg(&roster_msg).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();

    let member_witnesses: std::collections::HashMap<String, std::collections::HashSet<String>> =
        ["m0", "m1", "m2"]
            .into_iter()
            .map(|m| (m.to_string(), cands_all.iter().cloned().collect()))
            .collect();
    let no_flagged = std::collections::HashSet::new();
    let no_prev_digests = std::collections::HashSet::new();
    let pool_members: Vec<String> = ["m0", "m1", "m2", "m3"]
        .into_iter()
        .map(String::from)
        .collect();
    let empty_standings = std::collections::HashMap::new();
    let empty_rel = std::collections::HashSet::new();
    let empty_2fa = std::collections::HashMap::new();
    let utxo_rpc = |op: &bitcoin::OutPoint| rt.rpc.utxo(op);
    let busy_none = |_: &str| false;

    case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &rostered,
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
            prev_omission_digests: &no_prev_digests,
        }),
    })
    .expect("canonical ranked SP1 roster accepted");

    // Accomplice hand-pick [r2, r1] rejected
    let mut rostered_acc = rostered.clone();
    rostered_acc.seats = vec![h32(&r2), h32(&r1)];
    assert!(case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &rostered_acc,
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
            prev_omission_digests: &no_prev_digests,
        }),
    })
    .is_err());

    // Omitting majority-witnessed r0 rejected
    let mut rostered_omit = rostered_acc;
    rostered_omit.candidates = vec![h32(&r2), h32(&r1)];
    assert!(case::verify_roster_ranking(&case::RosterRankingCtx {
        alerted: &alerted,
        roster: &rostered_omit,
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
            prev_omission_digests: &no_prev_digests,
        }),
    })
    .is_err());

    // Settle multi-source Burning Farm on regtest:
    // Full Fire (500k -> r0), half Animal (100k -> r1); Livestock retains 100k -> live_refund_spk (never caller!).
    let mut set = case::build_set(&alerted, &rostered);
    let secrets = vec![
        musig_scalar(&caller_m),
        musig_scalar(&r0_m),
        musig_scalar(&r1_m),
    ];
    set.sign_locally(&secrets);
    let mut inc_signed = inc_tx;
    let inc_d = txbuild::scriptspend_digest(
        &inc_signed,
        0,
        &[txbuild::txout(
            caller_funding_sats,
            caller_ftree.script_pubkey(),
        )],
        &caller_ftree.scripts[funding_leaf::ACCEPT],
    );
    inc_signed.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &inc_d).to_vec(),
        schnorr_sign(&caller_sc, &inc_d).to_vec(),
        caller_ftree.scripts[funding_leaf::ACCEPT].to_bytes(),
        caller_ftree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    rt.rpc
        .package(&inc_signed)
        .expect("confirm multi-source caller incident tx");
    rt.mine(1);

    let b_fire = PackageBallot {
        code: PackageCode::FireAndHazards,
        intervention_weights: BTreeMap::new(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
    };
    let b_live = PackageBallot {
        code: PackageCode::AnimalRescue,
        intervention_weights: BTreeMap::new(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![
                UnitOutcome {
                    applicable: true,
                    achieved: true,
                    good_faith_eligible: false,
                    contributors: [(1, 2)].into(),
                },
                UnitOutcome {
                    applicable: true,
                    achieved: false,
                    good_faith_eligible: false,
                    contributors: BTreeMap::new(),
                },
            ],
        }],
    };
    let parties = case::terms(&alerted, &rostered).parties;
    let ms = exact_sp1_multi_source_outputs(pots[0], &offer, &parties, &[b_fire, b_live], &[], &[])
        .unwrap();

    // Spend caller's incident pot via protected distribution (50k r0, 50k r1) + deposit return
    let caller_rew_parent_id = set
        .find(Pot::Reward, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();
    let (_, caller_arch_pol) = case::protected_tree(&alerted, &rostered).unwrap();
    let tpl_caller =
        ProtectedTemplate::new(caller_arch_pol, xo(&oracle_kp), xo(&caller_w)).unwrap();
    let mut sorted_archs: Vec<&Keypair> = archs.iter().collect();
    sorted_archs.sort_by_key(|k| xo(k));

    let sign_child = |tpl: &ProtectedTemplate,
                      pot_val: u64,
                      parent_txid: bitcoin::Txid,
                      outs: &[(u64, ScriptBuf)]| {
        let mut child = build_distribution_child(parent_txid, pot_val, outs).unwrap();
        let dig = child_sighash(tpl, &child, pot_val);
        attach_distribute_witness(
            tpl,
            &mut child,
            schnorr_sign(&oracle_kp, &dig),
            &[
                Some(schnorr_sign(sorted_archs[0], &dig)),
                Some(schnorr_sign(sorted_archs[1], &dig)),
                None,
            ],
        )
        .unwrap();
        verify_child_before_parent_release(
            tpl,
            parent_txid,
            pot_val,
            &child,
            true,
            PROTECTED_COLD_DELAY,
        )
        .unwrap();
        child
    };

    let (mut fire_parent, fire_prot) = build_parent_tx(
        fire_op,
        450_000,
        &fire_buf.script_pubkey(),
        450_000,
        &tpl_fire.script_pubkey(),
    )
    .unwrap();
    let fire_p_dig = txbuild::scriptspend_digest(
        &fire_parent,
        0,
        &[txbuild::txout(450_000, fire_buf.script_pubkey())],
        &fire_buf.scripts[buffer_leaf::DRAW],
    );
    fire_parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &fire_p_dig).to_vec(),
        schnorr_sign(&fire_sc, &fire_p_dig).to_vec(),
        fire_buf.scripts[buffer_leaf::DRAW].to_bytes(),
        fire_buf.control(buffer_leaf::DRAW).serialize(),
    ]);

    let (mut live_parent, live_prot) = build_parent_tx(
        live_op,
        150_000,
        &live_buf.script_pubkey(),
        150_000,
        &tpl_live.script_pubkey(),
    )
    .unwrap();
    let live_p_dig = txbuild::scriptspend_digest(
        &live_parent,
        0,
        &[txbuild::txout(150_000, live_buf.script_pubkey())],
        &live_buf.scripts[buffer_leaf::DRAW],
    );
    live_parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &live_p_dig).to_vec(),
        schnorr_sign(&live_sc, &live_p_dig).to_vec(),
        live_buf.scripts[buffer_leaf::DRAW].to_bytes(),
        live_buf.control(buffer_leaf::DRAW).serialize(),
    ]);

    let caller_child = sign_child(
        &tpl_caller,
        pots[1],
        caller_rew_parent_id,
        &ms.sources[0].reward,
    );
    let fire_child = sign_child(
        &tpl_fire,
        fire_prot,
        fire_parent.compute_txid(),
        &ms.sources[1].reward,
    );
    let live_child = sign_child(
        &tpl_live,
        live_prot,
        live_parent.compute_txid(),
        &ms.sources[2].reward,
    );

    let d_att = oracle_obj
        .attest(
            &event_id(&cid_bytes, Pot::Deposit),
            &set.message(Pot::Deposit, "returned").unwrap(),
        )
        .unwrap();
    let r_att = oracle_obj
        .attest(
            &event_id(&cid_bytes, Pot::Reward),
            &set.message(Pot::Reward, "protected distribution").unwrap(),
        )
        .unwrap();
    rt.rpc
        .package(&set.complete(Pot::Deposit, "returned", d_att).unwrap())
        .expect("deposit return");
    rt.rpc
        .package(
            &set.complete(Pot::Reward, "protected distribution", r_att)
                .unwrap(),
        )
        .expect("caller reward parent");
    rt.rpc.package(&fire_parent).expect("fire insurer parent");
    rt.rpc
        .package(&live_parent)
        .expect("livestock insurer parent");
    rt.mine(1);

    rt.rpc.package(&caller_child).expect("caller child");
    rt.rpc.package(&fire_child).expect("fire insurer child");
    rt.rpc
        .package(&live_child)
        .expect("livestock insurer child");
    rt.mine(1);

    let caller_ref = caller_refund_spk(
        &bitcoin::bip32::Xpub::from_str(&tmpl.refund_xpub).unwrap(),
        &cid_bytes,
    );
    let fire_cid = fire_child.compute_txid().to_string();
    let live_cid = live_child.compute_txid().to_string();
    let cal_cid = caller_child.compute_txid().to_string();

    assert_eq!(
        rt.rpc.paid_to(&cal_cid, &p2tr_spk(&r0)) + rt.rpc.paid_to(&fire_cid, &p2tr_spk(&r0)),
        500_000
    );
    assert_eq!(
        rt.rpc.paid_to(&cal_cid, &p2tr_spk(&r1)) + rt.rpc.paid_to(&live_cid, &p2tr_spk(&r1)),
        100_000
    );
    assert_eq!(
        rt.rpc.paid_to(&live_cid, &live_refund_spk),
        100_000,
        "unearned Livestock balance returns to Livestock insurer"
    );
    assert_eq!(
        rt.rpc.paid_to(&live_cid, &caller_ref),
        0,
        "insurer balance must NEVER go to caller"
    );
}
