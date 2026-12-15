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
use bitaid_core::outputs::{funding, funding_leaf, PROTECTED_COLD_DELAY};
use bitaid_core::packages::{
    disputed_bucket_draw, reserve_seats, settle_single_source, ObjectiveOutcome, PackageBallot,
    PackageCode, PackageSpec, SeatCandidate, ServiceOffer, UnitOutcome, SP1_CATALOGUE_VERSION,
};
use bitaid_core::payouts::caller_refund_spk;
use bitaid_core::presign::event_id;
use bitaid_core::protected::{
    attach_distribute_witness, build_distribution_child, child_sighash,
    verify_child_before_parent_release, ProtectedTemplate,
};
use bitaid_core::txbuild;
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::settle::exact_sp1_single_source_outputs;
use bitaid_node::wire::{self, Msg, Template};
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{ScriptBuf, Witness};
use h3o::{LatLng, Resolution};
use musig2::secp::Scalar;
use serde_json::json;
use std::collections::BTreeMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::str::FromStr;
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
    };
    std::env::remove_var("BITAID_SP1_EXPERIMENTAL");
    assert!(
        tmpl.check().unwrap_err().contains("not live yet"),
        "an SP1 template must be refused before signing outside the experimental build"
    );
    std::env::set_var("BITAID_SP1_EXPERIMENTAL", "1");
    tmpl.check().expect("SP1 Template::check passes");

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
    assert_eq!(plan.primary_matches[&PackageCode::Medical], Some(h32(&r_ids[0])));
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
        rt.rpc.package(&inc_signed).expect("confirm SP1 incident tx");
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
    rt.rpc.package(&coop_tx).expect("relay SP1 cooperative close");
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
        exact_sp1_single_source_outputs(pots, &offer, &parties_b, &[med_ballot, tr_ballot]).unwrap();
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
            &set_b.message(Pot::Reward, "protected distribution").unwrap(),
        )
        .unwrap();
    let b_att = oracle_obj
        .attest(
            &event_id(&cid_b, Pot::Bounty),
            &set_b.message(Pot::Bounty, "protected distribution").unwrap(),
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
        rt.rpc.paid_to(&dep_tx.compute_txid().to_string(), &caller_ref_b)
            + rt.rpc.paid_to(&rew_cid, &caller_ref_b),
        250_000
    );
}
