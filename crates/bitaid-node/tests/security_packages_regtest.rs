//! End-to-end Bitcoin Core regtest suite for Package 01 (67/33 capture ladder paid through the
//! `Protected` distribution route), Package 09 (`WitnessAndDeterrence`), exclusions, and insurer
//! limits (whitepaper PR #85, Spec §3.6 & §11.4.1).

use bitaid_core::endings::{EndingKind, Pot};
use bitaid_core::oracle::Oracle;
use bitaid_core::outputs::{buffer, buffer_leaf, funding, funding_leaf, PROTECTED_COLD_DELAY};
use bitaid_core::packages::{
    AggressorOutcome, AggressorState, ApprehensionBallot, ApprehensionTier, ClipSource, FundingPot,
    FundingRole, InsurerLayerSpec, LayerReservation, MonitoringInterval,
    MonitoringView, ObjectiveOutcome, PackageBallot, PackageCode, PackageSpec, ServiceOffer, SignedClip,
    UnitOutcome, DEFAULT_CAPTURE_SHARE_BPS, MAX_CAPTURE_SHARE_BPS, SP1_CATALOGUE_VERSION,
};
use bitaid_core::payouts::caller_refund_spk;
use bitaid_core::presign::event_id;
use bitaid_core::protected::{
    attach_distribute_witness, build_distribution_child, build_parent_tx, child_sighash,
    verify_child_before_parent_release, ProtectedTemplate,
};
use bitaid_core::txbuild;
use bitaid_node::arb;
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::settle::{
    self, exact_sp1_multi_source_outputs, exact_sp1_single_source_outputs, Decision,
};
use bitaid_node::wire::{self, Ballot, EvidenceClip, Msg, Template};
use bitcoin::secp256k1::{Keypair, Message, Secp256k1, SecretKey, XOnlyPublicKey};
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
        .unwrap()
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
            "bitaid-sp85-{}-{}-{}",
            tag,
            std::process::id(),
            rand::random::<u32>()
        ));
        std::fs::create_dir_all(&dir).expect("create regtest datadir");
        let rpc_port = free_port();
        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-server",
                "-listen=0",
                "-txindex=1",
                "-fallbackfee=0.0001",
                &format!("-datadir={}", dir.display()),
                &format!("-rpcport={rpc_port}"),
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
        let node = Self {
            child,
            dir,
            rpc,
            mine_addr,
        };
        node.mine(110);
        node
    }

    fn mine(&self, n: u32) -> u32 {
        self.rpc
            .call("generatetoaddress", json!([n, self.mine_addr]))
            .expect("generatetoaddress");
        self.rpc
            .call("getblockcount", json!([]))
            .unwrap()
            .as_u64()
            .unwrap() as u32
    }
}

fn kp(seed: u8) -> Keypair {
    let mut b = [0u8; 32];
    b[31] = seed.max(1);
    b[0] = 0x91;
    let sk = SecretKey::from_slice(&b).unwrap();
    Keypair::from_secret_key(&Secp256k1::new(), &sk)
}

fn xo(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn h32(k: &Keypair) -> String {
    hex::encode(xo(k).serialize())
}

fn p2tr_spk(k: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xo(k), None)
}

fn schnorr_sign(k: &Keypair, digest: &[u8; 32]) -> [u8; 64] {
    *Secp256k1::new()
        .sign_schnorr(&Message::from_digest(*digest), k)
        .as_ref()
}

fn musig_scalar(k: &Keypair) -> Scalar {
    Scalar::from_slice(&k.secret_bytes()).expect("musig scalar")
}

#[test]
fn p01_capture_67_33_paid_through_protected_distribution() {
    let rt = RegtestNode::start("p01-67-33");
    let secp = Secp256k1::new();
    let oracle_kp = kp(1);
    let attest_kp = kp(2);
    let mut oracle_obj = Oracle::new();
    let caller = kp(3);
    let caller_w = kp(4);
    let caller_sc = kp(5);
    let caller_m = kp(6);
    let r_ids: Vec<Keypair> = (10..14).map(kp).collect();
    let r_musigs: Vec<Keypair> = (20..24).map(kp).collect();
    let archs: Vec<Keypair> = (30..33).map(kp).collect();
    let mut sorted_archs: Vec<&Keypair> = archs.iter().collect();
    sorted_archs.sort_by_key(|k| xo(k));

    let pots = [50_000u64, 600_000, 100_000];
    let funding_sats: u64 = pots.iter().sum();
    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24";

    let mut offer = ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![PackageSpec {
            code: PackageCode::PersonalSecurity,
            endpoint: "safe-endpoint".into(),
            split_bps: 10_000,
        }],
        caller_bounty: pots[2],
        caller_reward: pots[1],
        intervener_pct: 100,
        good_faith_pct: 50,
        capture_share_bps: DEFAULT_CAPTURE_SHARE_BPS,
        max_seats: 4,
        frozen: false,
        insurer_layers: vec![],
    };
    let cid_a = [0xa1u8; 32];
    offer.freeze(&cid_a).unwrap();

    let tmpl = Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 100,
        good_faith_pct: 50,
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
        stepdown_if_unfilled: true,
        refund_xpub: refund_xpub.into(),
        service_offer: Some(offer.clone()),
        seat_classes: vec![],
        stall: None,
    };
    tmpl.check().unwrap();
    let cell = LatLng::new(40.4168, -3.7038)
        .unwrap()
        .to_cell(Resolution::Nine)
        .to_string();

    let run_case = |cid_bytes: [u8; 32],
                    pb: PackageBallot,
                    oracle_o: &mut Oracle,
                    expect_outs: &[(u64, ScriptBuf)]| {
        let h_now = rt.mine(0);
        let fb = h_now + 5_000;
        let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), fb);
        let fop = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();
        let h0 = rt.mine(1);

        let cid = hex::encode(cid_bytes);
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
                attest_key: hex::encode(oracle_o.pubkey().serialize_xonly()),
                preferred_key: String::new(),
                fallback_height: fb,
                template: tmpl.clone(),
                stall: None,
                wallet_sig: hex::encode(reg_sig),
            },
        );
        let oracle_id = case::pool_id(
            &h32(&oracle_kp),
            &hex::encode(oracle_o.pubkey().serialize_xonly()),
        );
        let alert_raw = wire::sign(
            &caller,
            h0,
            Msg::Alert {
                case_id: cid.clone(),
                cell: cell.clone(),
                registration: wire::b64(&reg_bytes),
                template: tmpl.clone(),
                pre_trigger: "cc".repeat(32),
                place: "Main Square".into(),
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
            accepts: vec![],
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
        rt.rpc.package(&inc_signed).expect("confirm incident tx");
        rt.mine(1);

        // Verify settle::decide routes Reward to EndingKind::Protected (never a 20% bucket vector).
        let bal = Ballot {
            acts: vec![],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![pb.clone()],
            disputed_items: vec![],
        };
        let Decision::Settled(ends) =
            settle::decide_with_seed(4, pots, &tmpl, &[bal.clone(), bal.clone(), bal.clone(), bal], None)
        else {
            panic!("expected SP1 settlement");
        };
        let rew_end = ends.iter().find(|e| e.pot == Pot::Reward).unwrap();
        assert_eq!(rew_end.kind, EndingKind::Protected);

        // Verify exact satoshi outputs.
        let parties = case::terms(&alerted, &rostered).parties;
        let exact = exact_sp1_single_source_outputs(pots, &offer, &parties, &[pb]).unwrap();
        assert_eq!(exact.reward, expect_outs);

        // Sign child FIRST and verify the oracle release gate before releasing parent.
        let parent_txid = set
            .find(Pot::Reward, "protected distribution")
            .unwrap()
            .tx
            .compute_txid();
        let (_, arch_pol) = case::protected_tree(&alerted, &rostered).unwrap();
        let tpl = ProtectedTemplate::new(arch_pol, xo(&oracle_kp), xo(&caller_w)).unwrap();
        let mut child = build_distribution_child(parent_txid, pots[1], expect_outs).unwrap();
        let cdig = child_sighash(&tpl, &child, pots[1]);
        attach_distribute_witness(
            &tpl,
            &mut child,
            schnorr_sign(&oracle_kp, &cdig),
            &[
                Some(schnorr_sign(sorted_archs[0], &cdig)),
                Some(schnorr_sign(sorted_archs[1], &cdig)),
                None,
            ],
        )
        .unwrap();
        // Gate rejects un-replicated child.
        assert!(verify_child_before_parent_release(
            &tpl, parent_txid, pots[1], &child, false, PROTECTED_COLD_DELAY
        )
        .is_err());
        // Gate passes when replicated.
        verify_child_before_parent_release(
            &tpl, parent_txid, pots[1], &child, true, PROTECTED_COLD_DELAY
        )
        .unwrap();

        // Stage 1: finalize oracle-attested REWARD_PROTECTED parent and confirm on regtest.
        let att = oracle_o
            .attest(
                &event_id(&cid_bytes, Pot::Reward),
                &set.message(Pot::Reward, "protected distribution").unwrap(),
            )
            .unwrap();
        let parent_tx = set
            .complete(Pot::Reward, "protected distribution", att)
            .expect("complete protected parent");
        assert_eq!(parent_tx.compute_txid(), parent_txid);
        rt.rpc.package(&parent_tx).expect("stage 1 protected parent");
        rt.mine(1);

        // Stage 2: confirm distribution child on regtest.
        let ctxid = rt.rpc.package(&child).expect("stage 2 protected child");
        rt.mine(1);
        for (amt, spk) in expect_outs {
            assert_eq!(rt.rpc.paid_to(&ctxid.to_string(), spk), *amt);
        }
    };

    // Sub-case A: Full 67/33 transfer (p = 1); late camera on seat 3 earns 0.
    let pb_full = PackageBallot {
        code: PackageCode::PersonalSecurity,
        intervention_weights: [(0, 2), (1, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
        apprehension: Some(ApprehensionBallot {
            aggressor: AggressorState::Proven,
            aggressors: vec![AggressorOutcome {
                tier: ApprehensionTier::Transfer,
                attempt: false,
                killed: false,
                released: false,
                signed: true,
                identifiers: BTreeMap::new(),
                apprehenders: [(1, 2)].into(),
                monitoring_intervals: vec![
                    MonitoringInterval {
                        duration_secs: 600,
                        views: [(2, MonitoringView { restrained: false, began_secs: 0 })].into(),
                        declared_system: false,
                        undeclared_system: false,
                        rollover_pause: false,
                    },
                    MonitoringInterval {
                        duration_secs: 600,
                        views: [
                            (2, MonitoringView { restrained: false, began_secs: 0 }),
                            (3, MonitoringView { restrained: false, began_secs: 600 }),
                        ]
                        .into(),
                        declared_system: false,
                        undeclared_system: false,
                        rollover_pause: false,
                    },
                ],
                monitoring_clips: vec![],
            }],
        }),
    };
    run_case(
        cid_a,
        pb_full,
        &mut oracle_obj,
        &[
            (300_000, p2tr_spk(&r_ids[0])),
            (201_000, p2tr_spk(&r_ids[1])),
            (99_000, p2tr_spk(&r_ids[2])),
        ],
    );

    // Sub-case B: Half wait covered by declared home system (p = 1/2): 49,500 returns to caller.
    let cid_b = [0xb2u8; 32];
    let xpub = bitcoin::bip32::Xpub::from_str(refund_xpub).unwrap();
    let caller_ref_b = caller_refund_spk(&xpub, &cid_b);
    let pb_half = PackageBallot {
        code: PackageCode::PersonalSecurity,
        intervention_weights: [(0, 2), (1, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
        apprehension: Some(ApprehensionBallot {
            aggressor: AggressorState::Proven,
            aggressors: vec![AggressorOutcome {
                tier: ApprehensionTier::Transfer,
                attempt: false,
                killed: false,
                released: false,
                signed: true,
                identifiers: BTreeMap::new(),
                apprehenders: [(1, 2)].into(),
                monitoring_intervals: vec![
                    MonitoringInterval {
                        duration_secs: 600,
                        views: [(2, MonitoringView { restrained: false, began_secs: 0 })].into(),
                        declared_system: true,
                        undeclared_system: false,
                        rollover_pause: false,
                    },
                    MonitoringInterval {
                        duration_secs: 600,
                        views: [(2, MonitoringView { restrained: false, began_secs: 0 })].into(),
                        declared_system: false,
                        undeclared_system: false,
                        rollover_pause: false,
                    },
                ],
                monitoring_clips: vec![],
            }],
        }),
    };
    run_case(
        cid_b,
        pb_half,
        &mut oracle_obj,
        &[
            (300_000, p2tr_spk(&r_ids[0])),
            (201_000, p2tr_spk(&r_ids[1])),
            (49_500, p2tr_spk(&r_ids[2])),
            (49_500, caller_ref_b),
        ],
    );
    let _ = attest_kp;
}

#[test]
fn p09_witness_deterrence_exclusions_and_insurer_limits() {
    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24";
    let base_tmpl = |offer: ServiceOffer| Template {
        pots: [50_000, offer.caller_reward, offer.caller_bounty],
        arb_fee: 10_000,
        intervener_pct: offer.intervener_pct,
        good_faith_pct: offer.good_faith_pct,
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
        stepdown_if_unfilled: true,
        refund_xpub: refund_xpub.into(),
        service_offer: Some(offer),
        seat_classes: vec![],
        stall: None,
    };

    // Valid: 03 Medical + 09 WitnessAndDeterrence with capture_share_bps = 0.
    let valid_09 = ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![
            PackageSpec {
                code: PackageCode::Medical,
                endpoint: "med".into(),
                split_bps: 5_000,
            },
            PackageSpec {
                code: PackageCode::WitnessAndDeterrence,
                endpoint: "safe-nonviolent".into(),
                split_bps: 5_000,
            },
        ],
        caller_bounty: 100_000,
        caller_reward: 200_000,
        intervener_pct: 70,
        good_faith_pct: 0,
        capture_share_bps: 0,
        max_seats: 2,
        frozen: false,
        insurer_layers: vec![],
    };
    valid_09.validate().unwrap();
    base_tmpl(valid_09.clone()).check().unwrap();

    // Invalid: 09 + 01.
    let mut bad_09_01 = valid_09.clone();
    bad_09_01.packages[0].code = PackageCode::PersonalSecurity;
    assert!(bad_09_01.validate().is_err());
    assert!(base_tmpl(bad_09_01).check().is_err());

    // Invalid: 09 + 02.
    let mut bad_09_02 = valid_09.clone();
    bad_09_02.packages[0].code = PackageCode::Property;
    assert!(bad_09_02.validate().is_err());
    assert!(base_tmpl(bad_09_02).check().is_err());

    // Invalid: capture_share_bps > 0 without Package 01.
    let mut bad_share = valid_09;
    bad_share.capture_share_bps = 1_000;
    assert!(bad_share.validate().is_err());
    assert!(base_tmpl(bad_share).check().is_err());

    // Insurer limits enforced.
    let spk_hex = "51201111111111111111111111111111111111111111111111111111111111111111".to_string();
    let offer_with_layer = |share_bps: u16, gf: u8, max_share: u16, max_gf: u8| ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![PackageSpec {
            code: PackageCode::PersonalSecurity,
            endpoint: "safe".into(),
            split_bps: 10_000,
        }],
        caller_bounty: 0,
        caller_reward: 300_000,
        intervener_pct: 70,
        good_faith_pct: gf,
        capture_share_bps: share_bps,
        max_seats: 2,
        frozen: true,
        insurer_layers: vec![InsurerLayerSpec {
            layer_id: "cap-limited".into(),
            catalogue_version: SP1_CATALOGUE_VERSION,
            role: FundingRole::Offer,
            covered_packages: vec![PackageCode::PersonalSecurity],
            refund_spk_hex: spk_hex.clone(),
            policy_cap_sats: 300_000,
            reservations: vec![LayerReservation {
                outpoint: "dd".repeat(32) + ":0",
                package: PackageCode::PersonalSecurity,
                pot: FundingPot::Reward,
                amount_sats: 300_000,
            }],
            max_capture_share_bps: max_share,
            max_good_faith_pct: max_gf,
        }],
    };
    assert!(offer_with_layer(2_500, 0, 2_500, 0).validate().is_ok());
    assert!(offer_with_layer(MAX_CAPTURE_SHARE_BPS, 0, 0, 100).validate().is_err());
    assert!(offer_with_layer(0, 50, MAX_CAPTURE_SHARE_BPS, 25).validate().is_err());
}

#[test]
fn p01_capture_with_insurer_source_and_clip_derived_monitoring() {
    let rt = RegtestNode::start("p01-insurer-capture");
    let secp = Secp256k1::new();
    let kp = |b: u8| Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[b; 32]).unwrap());

    let caller = kp(0x21);
    let caller_w = kp(0x22);
    let caller_sc = kp(0x23);
    let caller_m = kp(0x24);
    let oracle_kp = kp(0x25);
    let ins_w = kp(0x27);
    let ins_sc = kp(0x28);
    let ins_refund_kp = kp(0x29);
    let r_ids = [kp(0x31), kp(0x32), kp(0x33)];
    let r_ms = [kp(0x34), kp(0x35), kp(0x36)];
    let archs = [kp(0x41), kp(0x42), kp(0x43)];

    let mut oracle_obj = Oracle::new();
    let tip = rt.rpc.height();
    let bf = tip + 500;
    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24";

    let ins_refund_spk = p2tr_spk(&ins_refund_kp);
    let mut arch_xonlys: Vec<XOnlyPublicKey> = archs.iter().map(xo).collect();
    arch_xonlys.sort();
    let arch_pol = bitaid_core::scripts::KeyPolicy::of(2, arch_xonlys);
    let tpl_ins = ProtectedTemplate::new(arch_pol, xo(&oracle_kp), xo(&ins_w)).unwrap();

    // Caller funds 200k reward (+ 50k deposit), insurer funds 400k reward => 600k total (P=300k, A=300k).
    let ins_buf = buffer(&secp, &xo(&ins_sc), &xo(&ins_w), &xo(&oracle_kp), bf);
    let ins_op = rt.rpc.fund(&ins_buf.script_pubkey(), 400_000).unwrap();

    let pots = [50_000u64, 200_000, 0];
    let caller_funding_sats: u64 = pots.iter().sum();
    let caller_ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), bf);
    let caller_fop = rt
        .rpc
        .fund(&caller_ftree.script_pubkey(), caller_funding_sats)
        .unwrap();
    let h0 = rt.mine(1);

    let mut offer = ServiceOffer {
        catalogue_version: SP1_CATALOGUE_VERSION,
        packages: vec![PackageSpec {
            code: PackageCode::PersonalSecurity,
            endpoint: "safe".into(),
            split_bps: 10_000,
        }],
        caller_bounty: pots[2],
        caller_reward: pots[1],
        intervener_pct: 70,
        good_faith_pct: 50,
        capture_share_bps: DEFAULT_CAPTURE_SHARE_BPS,
        max_seats: 3,
        frozen: false,
        insurer_layers: vec![InsurerLayerSpec {
            layer_id: "security-insurer".into(),
            catalogue_version: SP1_CATALOGUE_VERSION,
            role: FundingRole::Offer,
            covered_packages: vec![PackageCode::PersonalSecurity],
            refund_spk_hex: ins_refund_spk.to_hex_string(),
            policy_cap_sats: 400_000,
            reservations: vec![LayerReservation {
                outpoint: ins_op.to_string(),
                package: PackageCode::PersonalSecurity,
                pot: FundingPot::Reward,
                amount_sats: 400_000,
            }],
            max_capture_share_bps: DEFAULT_CAPTURE_SHARE_BPS,
            max_good_faith_pct: 50,
        }],
    };
    let cid_bytes = [0xc7u8; 32];
    offer.freeze(&cid_bytes).unwrap();

    let tmpl = Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 70,
        good_faith_pct: 50,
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
        refund_xpub: refund_xpub.to_string(),
        stepdown_if_unfilled: true,
        service_offer: Some(offer.clone()),
        seat_classes: vec![],
        stall: None,
    };
    tmpl.check().expect("valid insurer-backed P01 capture template");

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
            attest_key: hex::encode(oracle_obj.pubkey().serialize_xonly()),
            preferred_key: String::new(),
            fallback_height: bf,
            template: tmpl.clone(),
            stall: None,
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let oracle_id = case::pool_id(&h32(&oracle_kp), &hex::encode(oracle_obj.pubkey().serialize_xonly()));
    let alert_raw = wire::sign(
        &caller,
        h0,
        Msg::Alert {
            case_id: cid.clone(),
            cell,
            registration: wire::b64(&reg_bytes),
            template: tmpl.clone(),
            pre_trigger: "ee".repeat(32),
            place: "Main St".into(),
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

    let nonces = Pot::ALL.map(|p| oracle_obj.announce(&event_id(&cid_bytes, p)));
    let nonce_hex: Vec<String> = nonces.iter().map(|p| hex::encode(p.serialize())).collect();
    let roster_msg = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: r_ids.iter().map(h32).collect(),
        musig_keys: r_ms.iter().map(|k| hex::encode(k.public_key().serialize())).collect(),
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
        candidates: r_ids.iter().map(h32).collect(),
        reissue: 0,
        dropped_faults: vec![],
        witness_lists: vec![],
        answered_omissions: vec![],
        accepts: vec![],
    };
    let mut rostered = Rostered::from_msg(&roster_msg).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();

    let mut set = case::build_set(&alerted, &rostered);
    let mut secrets = vec![musig_scalar(&caller_m)];
    secrets.extend(r_ms.iter().map(musig_scalar));
    set.sign_locally(&secrets);

    let mut inc_signed = inc_tx;
    let inc_d = txbuild::scriptspend_digest(
        &inc_signed,
        0,
        &[txbuild::txout(caller_funding_sats, caller_ftree.script_pubkey())],
        &caller_ftree.scripts[funding_leaf::ACCEPT],
    );
    inc_signed.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &inc_d).to_vec(),
        schnorr_sign(&caller_sc, &inc_d).to_vec(),
        caller_ftree.scripts[funding_leaf::ACCEPT].to_bytes(),
        caller_ftree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    rt.rpc.package(&inc_signed).expect("confirm insurer-capture caller incident tx");
    rt.mine(1);

    // Signed Msg::Evidence clips (no hand-typed durations on ballots).
    let ev_r2 = wire::verify(&wire::sign(
        &r_ids[2],
        h0,
        Msg::Evidence {
            case_id: cid.clone(),
            blobs: vec![],
            slice_roots: vec![],
            archivists: vec![],
            source_declaration: None,
            unit_member_note_hash: None,
            receipts: vec![],
            clips: vec![
                EvidenceClip {
                    clip_id: "clip_r2_1".into(),
                    camera: "back".into(),
                    stream_id: String::new(),
                    auto_rollover: false,
                    start_secs: 1000,
                    end_secs: 1600,
                },
                EvidenceClip {
                    clip_id: "clip_r2_2".into(),
                    camera: "back".into(),
                    stream_id: String::new(),
                    auto_rollover: false,
                    start_secs: 1600,
                    end_secs: 2200,
                },
            ],
        },
    ))
    .unwrap();
    let ev_r0_late = wire::verify(&wire::sign(
        &r_ids[0],
        h0,
        Msg::Evidence {
            case_id: cid.clone(),
            blobs: vec![],
            slice_roots: vec![],
            archivists: vec![],
            source_declaration: None,
            unit_member_note_hash: None,
            receipts: vec![],
            clips: vec![EvidenceClip {
                clip_id: "clip_r0_late".into(),
                camera: "back".into(),
                stream_id: String::new(),
                auto_rollover: false,
                start_secs: 1200,
                end_secs: 1600,
            }],
        },
    ))
    .unwrap();
    let ev_home = wire::verify(&wire::sign(
        &caller,
        h0,
        Msg::Evidence {
            case_id: cid.clone(),
            blobs: vec![],
            slice_roots: vec![],
            archivists: vec![],
            source_declaration: Some("declared_system:home-cctv".into()),
            unit_member_note_hash: None,
            receipts: vec![],
            clips: vec![EvidenceClip {
                clip_id: "clip_home".into(),
                camera: "porch".into(),
                stream_id: String::new(),
                auto_rollover: false,
                start_secs: 1600,
                end_secs: 2200,
            }],
        },
    ))
    .unwrap();
    let cat = arb::clip_catalog(&[&ev_r2, &ev_r0_late, &ev_home], &alerted, &rostered);

    let make_ballot = |refs: Vec<SignedClip>| Ballot {
        acts: vec![],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![PackageBallot {
            code: PackageCode::PersonalSecurity,
            intervention_weights: [(0, 2), (1, 2)].into(),
            documentation_grades: BTreeMap::new(),
            objectives: vec![ObjectiveOutcome::Equal {
                units: vec![UnitOutcome {
                    applicable: true,
                    achieved: true,
                    good_faith_eligible: false,
                    contributors: [(0, 2)].into(),
                }],
            }],
            apprehension: Some(ApprehensionBallot {
                aggressor: AggressorState::Proven,
                aggressors: vec![AggressorOutcome {
                    tier: ApprehensionTier::Transfer,
                    attempt: false,
                    killed: false,
                    released: false,
                    signed: true,
                    identifiers: BTreeMap::new(),
                    apprehenders: [(1, 2)].into(),
                    monitoring_intervals: vec![],
                    monitoring_clips: refs,
                }],
            }),
        }],
        disputed_items: vec![],
    };
    let r2_stream = format!("{}:back", ev_r2.sender);
    let r0_stream = format!("{}:back", ev_r0_late.sender);
    let home_stream = format!("{}:porch", ev_home.sender);
    let b1 = make_ballot(vec![
        SignedClip { clip_id: "clip_r2_2".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1600, end_secs: 2200 },
        SignedClip { clip_id: "clip_home".into(), source: ClipSource::DeclaredSystem, stream: home_stream.clone(), auto_rollover: false, start_secs: 1600, end_secs: 2200 },
        SignedClip { clip_id: "clip_r0_late".into(), source: ClipSource::Seat(0), stream: r0_stream.clone(), auto_rollover: false, start_secs: 1200, end_secs: 1600 },
        SignedClip { clip_id: "clip_r2_1".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1000, end_secs: 1600 },
    ]);
    let b2 = make_ballot(vec![
        SignedClip { clip_id: "clip_r2_1".into(), source: ClipSource::Seat(2), stream: r2_stream.clone(), auto_rollover: false, start_secs: 1000, end_secs: 1600 },
        SignedClip { clip_id: "clip_r2_2".into(), source: ClipSource::Seat(2), stream: r2_stream, auto_rollover: false, start_secs: 1600, end_secs: 2200 },
        SignedClip { clip_id: "clip_r0_late".into(), source: ClipSource::Seat(0), stream: r0_stream, auto_rollover: false, start_secs: 1200, end_secs: 1600 },
        SignedClip { clip_id: "clip_home".into(), source: ClipSource::DeclaredSystem, stream: home_stream, auto_rollover: false, start_secs: 1600, end_secs: 2200 },
    ]);
    assert_eq!(arb::pay_key(&b1), arb::pay_key(&b2));
    assert_eq!(arb::verdict_key(&b1), arb::verdict_key(&b2));

    let resolved = arb::resolve_ballot_monitoring(&b1, &cat).unwrap();
    let derived_ivs = &resolved.package_ballots[0].apprehension.as_ref().unwrap().aggressors[0].monitoring_intervals;
    assert_eq!(
        bitaid_core::packages::monitoring_shares(derived_ivs).unwrap(),
        [(2, (1, 2))].into_iter().collect(),
        "seat 2 gets half the wait; late seat 0 gets 0; declared home system returns half to sources"
    );

    let parties = case::terms(&alerted, &rostered).parties;
    let ms = exact_sp1_multi_source_outputs(
        pots[0],
        &offer,
        &parties,
        &resolved.package_ballots,
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(ms.sources.len(), 2);

    // Confirm caller's incident reward pot & insurer's buffer pot via 2-stage Protected distribution.
    let caller_rew_parent_id = set
        .find(Pot::Reward, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();
    let (_, caller_arch_pol) = case::protected_tree(&alerted, &rostered).unwrap();
    let tpl_caller = ProtectedTemplate::new(caller_arch_pol, xo(&oracle_kp), xo(&caller_w)).unwrap();
    let mut sorted_archs: Vec<&Keypair> = archs.iter().collect();
    sorted_archs.sort_by_key(|k| xo(k));

    let sign_child = |tpl: &ProtectedTemplate, pot_val: u64, parent_txid: bitcoin::Txid, outs: &[(u64, ScriptBuf)]| {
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
        verify_child_before_parent_release(tpl, parent_txid, pot_val, &child, true, PROTECTED_COLD_DELAY).unwrap();
        child
    };

    let (mut ins_parent, ins_prot) = build_parent_tx(
        ins_op,
        400_000,
        &ins_buf.script_pubkey(),
        400_000,
        &tpl_ins.script_pubkey(),
    )
    .unwrap();
    let ins_p_dig = txbuild::scriptspend_digest(
        &ins_parent,
        0,
        &[txbuild::txout(400_000, ins_buf.script_pubkey())],
        &ins_buf.scripts[buffer_leaf::DRAW],
    );
    ins_parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &ins_p_dig).to_vec(),
        schnorr_sign(&ins_sc, &ins_p_dig).to_vec(),
        ins_buf.scripts[buffer_leaf::DRAW].to_bytes(),
        ins_buf.control(buffer_leaf::DRAW).serialize(),
    ]);

    let caller_child = sign_child(&tpl_caller, pots[1], caller_rew_parent_id, &ms.sources[0].reward);
    let ins_child = sign_child(&tpl_ins, ins_prot, ins_parent.compute_txid(), &ms.sources[1].reward);

    let d_att = oracle_obj
        .attest(&event_id(&cid_bytes, Pot::Deposit), &set.message(Pot::Deposit, "returned").unwrap())
        .unwrap();
    let r_att = oracle_obj
        .attest(&event_id(&cid_bytes, Pot::Reward), &set.message(Pot::Reward, "protected distribution").unwrap())
        .unwrap();
    rt.rpc.package(&set.complete(Pot::Deposit, "returned", d_att).unwrap()).expect("deposit return");
    rt.rpc.package(&set.complete(Pot::Reward, "protected distribution", r_att).unwrap()).expect("caller reward parent");
    rt.rpc.package(&ins_parent).expect("insurer parent");
    rt.mine(1);

    rt.rpc.package(&caller_child).expect("caller child");
    rt.rpc.package(&ins_child).expect("insurer child");
    rt.mine(1);

    let caller_ref = caller_refund_spk(&bitcoin::bip32::Xpub::from_str(refund_xpub).unwrap(), &cid_bytes);
    let cal_cid = caller_child.compute_txid().to_string();
    let ins_cid = ins_child.compute_txid().to_string();

    // Caller-first priority draw (§3.6): earned = 550,500 (300k P + 201k 67% + 49.5k 33%*1/2).
    // Caller sits first-loss (draws full 200k); insurer draws 350.5k and keeps all 49.5k unearned.
    let cal_r0 = rt.rpc.paid_to(&cal_cid, &p2tr_spk(&r_ids[0]));
    let ins_r0 = rt.rpc.paid_to(&ins_cid, &p2tr_spk(&r_ids[0]));
    let cal_r1 = rt.rpc.paid_to(&cal_cid, &p2tr_spk(&r_ids[1]));
    let ins_r1 = rt.rpc.paid_to(&ins_cid, &p2tr_spk(&r_ids[1]));
    let cal_r2 = rt.rpc.paid_to(&cal_cid, &p2tr_spk(&r_ids[2]));
    let ins_r2 = rt.rpc.paid_to(&ins_cid, &p2tr_spk(&r_ids[2]));

    assert_eq!(cal_r0, 108_992);
    assert_eq!(cal_r1, 73_024);
    assert_eq!(cal_r2, 17_984);
    assert_eq!(rt.rpc.paid_to(&cal_cid, &caller_ref), 0);

    assert_eq!(ins_r0, 191_008);
    assert_eq!(ins_r1, 127_976);
    assert_eq!(ins_r2, 31_516);
    assert_eq!(rt.rpc.paid_to(&ins_cid, &ins_refund_spk), 49_500);
    assert_eq!(rt.rpc.paid_to(&ins_cid, &caller_ref), 0, "insurer capture refund must NEVER go to caller");

    assert_eq!(cal_r0 + ins_r0, 300_000);
    assert_eq!(cal_r1 + ins_r1, 201_000);
    assert_eq!(cal_r2 + ins_r2, 49_500);

    // Sub-case 2: Failed capture attempt with insurer source (gf = 50% -> 25% of A = 75k; total earned = 375k).
    // Caller-first: caller draws 200k (160k + 40k), insurer draws 175k (140k + 35k) and keeps 225k.
    let attempt_pb = PackageBallot {
        code: PackageCode::PersonalSecurity,
        intervention_weights: [(0, 2), (1, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: true,
                good_faith_eligible: false,
                contributors: [(0, 2)].into(),
            }],
        }],
        apprehension: Some(ApprehensionBallot {
            aggressor: AggressorState::Proven,
            aggressors: vec![AggressorOutcome {
                tier: ApprehensionTier::None,
                attempt: true,
                killed: false,
                released: false,
                signed: true,
                identifiers: BTreeMap::new(),
                apprehenders: [(1, 2)].into(),
                monitoring_intervals: vec![],
                monitoring_clips: vec![],
            }],
        }),
    };
    let ms_att = exact_sp1_multi_source_outputs(
        pots[0],
        &offer,
        &parties,
        &[attempt_pb],
        &[],
        &[],
    )
    .unwrap();
    let sum_to = |outs: &[(u64, ScriptBuf)], target: &ScriptBuf| -> u64 {
        outs.iter().filter(|(_, s)| s == target).map(|(v, _)| *v).sum()
    };
    assert_eq!(sum_to(&ms_att.sources[0].reward, &p2tr_spk(&r_ids[0])), 160_000);
    assert_eq!(sum_to(&ms_att.sources[0].reward, &p2tr_spk(&r_ids[1])), 40_000);
    assert_eq!(sum_to(&ms_att.sources[0].reward, &caller_ref), 0);
    assert_eq!(sum_to(&ms_att.sources[1].reward, &p2tr_spk(&r_ids[0])), 140_000);
    assert_eq!(sum_to(&ms_att.sources[1].reward, &p2tr_spk(&r_ids[1])), 35_000);
    assert_eq!(sum_to(&ms_att.sources[1].reward, &ins_refund_spk), 225_000);
    assert_eq!(sum_to(&ms_att.sources[1].reward, &caller_ref), 0);
    assert_eq!(
        sum_to(&ms_att.sources[0].reward, &p2tr_spk(&r_ids[0]))
            + sum_to(&ms_att.sources[1].reward, &p2tr_spk(&r_ids[0])),
        300_000
    );
    assert_eq!(
        sum_to(&ms_att.sources[0].reward, &p2tr_spk(&r_ids[1]))
            + sum_to(&ms_att.sources[1].reward, &p2tr_spk(&r_ids[1])),
        75_000
    );

    // Sub-case 3: Protection failed, Identification only (10% of 300k = 30k to Seat 2 < caller's 200k).
    // Caller-first: caller pays 30k and keeps 170k; insurer is untouched and keeps all 400k.
    let id_only_pb = PackageBallot {
        code: PackageCode::PersonalSecurity,
        intervention_weights: [(2, 2)].into(),
        documentation_grades: BTreeMap::new(),
        objectives: vec![ObjectiveOutcome::Equal {
            units: vec![UnitOutcome {
                applicable: true,
                achieved: false,
                good_faith_eligible: false,
                contributors: BTreeMap::new(),
            }],
        }],
        apprehension: Some(ApprehensionBallot {
            aggressor: AggressorState::Proven,
            aggressors: vec![AggressorOutcome {
                tier: ApprehensionTier::Identification,
                attempt: false,
                killed: false,
                released: false,
                signed: true,
                identifiers: [(2, 2)].into(),
                apprehenders: BTreeMap::new(),
                monitoring_intervals: vec![],
                monitoring_clips: vec![],
            }],
        }),
    };
    let ms_id = exact_sp1_multi_source_outputs(
        pots[0],
        &offer,
        &parties,
        &[id_only_pb],
        &[],
        &[],
    )
    .unwrap();
    assert_eq!(sum_to(&ms_id.sources[0].reward, &p2tr_spk(&r_ids[2])), 30_000);
    assert_eq!(sum_to(&ms_id.sources[0].reward, &caller_ref), 170_000);
    assert_eq!(sum_to(&ms_id.sources[1].reward, &ins_refund_spk), 400_000);
    assert_eq!(sum_to(&ms_id.sources[1].reward, &caller_ref), 0);
}
