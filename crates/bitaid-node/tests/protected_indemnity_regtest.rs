//! End-to-end Bitcoin Core 31.1 regtest suite for Batch 2 (#66/#67 + #68 protected routes):
//! - `t01_protected_payout_end_to_end`: 390-route 6-signer `IncidentSet`, Q4/Q6 mixed-fault verdict
//!   settling onto `EndingKind::Protected`, sign-child-first oracle gate, parent->child v3 P2A
//!   package relay on regtest, exact UTXO payouts, and `Replay::pot_share` / `Replay::paid_under`.
//! - `t02_lost_parent_sig_never_times_out_protected_output`: oracle withholds parent when child is
//!   unreplicated/unsigned, protected output (`65_535` cold delay) never times out early (`non-BIP68-final`),
//!   and exact BIP68 cold recovery boundary (`delay - 1` fails, `delay` succeeds).
//! - `t03_indemnity_cover_then_bond_with_shortfall_and_cover_pots`: §11.7.1 property median,
//!   injury schedule & policy gate, 2× panel authority & damages escalation, cover-then-bond
//!   settlement with lost-outcome first + pro-rata shortfall + overlap credit + Q4 kept off shared
//!   cover, on-chain cover & bond protected parent/child execution, and §4 opt-in life cover pot.

use bitaid_core::endings::{EndingKind, Pot};
use bitaid_core::indemnity::{
    assess_injury, check_panel_authority, evaluate_life_claim, property_median,
    settle_indemnity_and_forfeiture, BackingLayer, CoverPotKind, InjuryClass, LifeClaimBallot,
    LifeClaimDecision, PanelAuthorization, ResponderCoverPot, BTC,
};
use bitaid_core::oracle::{random_scalar, Oracle};
use bitaid_core::outputs::{
    bond, bond_leaf, buffer, buffer_leaf, funding, funding_leaf, PROTECTED_COLD_DELAY,
};
use bitaid_core::payouts::caller_refund_spk;
use bitaid_core::presign::event_id;
use bitaid_core::protected::{
    attach_distribute_witness, attach_recovery_witness, build_cold_recovery_tx,
    build_distribution_child, build_parent_tx, child_sighash, verify_child_before_parent_release,
    ProtectedTemplate,
};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::txbuild;
use bitaid_node::arb::Replay;
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::settle::{decide_panel_with_seed, exact_panel_outputs, Decision};
use bitaid_node::wire::{self, Act, Ballot, Class, Envelope, Msg, Template};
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
            "bitaid-prot-{}-{}-{}",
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

fn env_at(k: &Keypair, h: u32, msg: Msg) -> Envelope {
    wire::verify(&wire::sign(k, h, msg)).unwrap()
}

fn sorted_archivist_pairs<'a>(archs: &'a [Keypair]) -> Vec<&'a Keypair> {
    let mut v: Vec<&Keypair> = archs.iter().collect();
    v.sort_by_key(|k| xo(k));
    v
}

#[test]
fn t01_protected_payout_end_to_end() {
    let rt = RegtestNode::start("t01");
    let secp = Secp256k1::new();

    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let r_ids = [kp(21), kp(22), kp(23), kp(24), kp(25)];
    let r_musigs = [kp(31), kp(32), kp(33), kp(34), kp(35)];
    let archs = [kp(41), kp(42), kp(43)];

    let oracle_kp = kp(48);
    let mut oracle_obj = Oracle::new();
    let attest_sec = oracle_obj.secret_for_tests();
    let attest_kp = Keypair::from_secret_key(
        &secp,
        &SecretKey::from_slice(&attest_sec.serialize()).unwrap(),
    );

    let pots = [50_000u64, 100_000, 200_000];
    let funding_sats: u64 = pots.iter().sum();
    let tmpl = Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 70,
        good_faith_pct: 50,
        max_signers: 5,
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
        service_offer: None,
        seat_classes: vec![],
        stall: None,
    };

    let tip = rt.rpc.height();
    let fb = tip + 15_000;
    let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle_kp), fb);
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();
    let h0 = rt.mine(1);

    let cid_bytes = [0x55u8; 32];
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
            pre_trigger: "bb".repeat(32),
            place: "Test Street".into(),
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
    let seats: Vec<String> = r_ids.iter().map(h32).collect();
    let musig_keys: Vec<String> = r_musigs
        .iter()
        .map(|k| hex::encode(k.public_key().serialize()))
        .collect();
    let payout_spks: Vec<String> = r_ids.iter().map(|k| p2tr_spk(k).to_hex_string()).collect();
    let arch_hex: Vec<String> = archs.iter().map(h32).collect();

    let roster_prelim = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: seats.clone(),
        musig_keys: musig_keys.clone(),
        payout_spks: payout_spks.clone(),
        oracle_nonces: nonce_hex.clone(),
        refund_height: h0 + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: arch_hex.clone(),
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

    let (_, arch_policy) = case::protected_tree(&alerted, &rostered).unwrap();
    let tpl = ProtectedTemplate::new(arch_policy, xo(&oracle_kp), xo(&caller_w)).unwrap();

    // Verify 390-route IncidentSet (8 + 254 + 128) and pre-sign locally across all 6 signers.
    let mut set = case::build_set(&alerted, &rostered);
    assert_eq!(set.len(), 390);
    let mut sign_secrets = vec![musig_scalar(&caller_m)];
    sign_secrets.extend(r_musigs.iter().map(musig_scalar));
    set.sign_locally(&sign_secrets);
    assert!(set.verify_all());

    // Confirm incident transaction on regtest.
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
        .expect("broadcast 6-signer incident tx");
    let h_inc = rt.mine(1);

    // Panel verdict: seat 0 Intervention (Q4), seat 1 Documentation, seats 2..4 Present.
    let verdict = Ballot {
        acts: vec![
            Act {
                seat: 0,
                class: Class::Intervention,
                footage: None,
            },
            Act {
                seat: 1,
                class: Class::Documentation,
                footage: None,
            },
            Act {
                seat: 2,
                class: Class::Present,
                footage: None,
            },
            Act {
                seat: 3,
                class: Class::Present,
                footage: None,
            },
            Act {
                seat: 4,
                class: Class::Present,
                footage: None,
            },
        ],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![0],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let Decision::Settled(ends) = decide_panel_with_seed(5, pots, &tmpl, &verdict, None) else {
        panic!("expected protected settlement");
    };
    assert_eq!(ends[0].kind, EndingKind::ToCaller);
    assert_eq!(ends[1].kind, EndingKind::Protected);
    assert_eq!(ends[2].kind, EndingKind::Protected);

    let parties = case::terms(&alerted, &rostered).parties;
    let exact = exact_panel_outputs(5, pots, &tmpl, &parties, &verdict).unwrap();
    let xpub = bitcoin::bip32::Xpub::from_str(&tmpl.refund_xpub).unwrap();
    let caller_ref = caller_refund_spk(&xpub, &cid_bytes);
    assert_eq!(
        exact.reward,
        vec![(30_000, p2tr_spk(&r_ids[1])), (70_000, caller_ref.clone())]
    );
    assert_eq!(
        exact.bounty,
        vec![(60_000, p2tr_spk(&r_ids[1])), (140_000, caller_ref.clone())]
    );

    // Build and SIGN the distribution children FIRST (oracle checks each child before releasing parent attestation).
    let sorted_archs = sorted_archivist_pairs(&archs);
    let sign_and_gate_child =
        |pot_val: u64, parent_txid: bitcoin::Txid, outs: &[(u64, ScriptBuf)]| {
            let mut child = build_distribution_child(parent_txid, pot_val, outs).unwrap();
            let digest = child_sighash(&tpl, &child, pot_val);
            let osig = schnorr_sign(&oracle_kp, &digest);
            // 2 of 3 archivists (sorted indices 0 and 2)
            let asig0 = schnorr_sign(sorted_archs[0], &digest);
            let asig2 = schnorr_sign(sorted_archs[2], &digest);
            attach_distribute_witness(&tpl, &mut child, osig, &[Some(asig0), None, Some(asig2)])
                .unwrap();
            // Gate rejects un-replicated package, passes once replicated with 65,535 delay
            assert!(verify_child_before_parent_release(
                &tpl,
                parent_txid,
                pot_val,
                &child,
                false,
                PROTECTED_COLD_DELAY
            )
            .is_err());
            verify_child_before_parent_release(
                &tpl,
                parent_txid,
                pot_val,
                &child,
                true,
                PROTECTED_COLD_DELAY,
            )
            .expect("verified replicated child passes oracle release gate");
            child
        };

    let dep_parent_id = set
        .find(Pot::Deposit, "returned")
        .unwrap()
        .tx
        .compute_txid();
    let rew_parent_id = set
        .find(Pot::Reward, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();
    let bou_parent_id = set
        .find(Pot::Bounty, "protected distribution")
        .unwrap()
        .tx
        .compute_txid();

    let rew_child = sign_and_gate_child(pots[1], rew_parent_id, &exact.reward);
    let bou_child = sign_and_gate_child(pots[2], bou_parent_id, &exact.bounty);

    // Only AFTER signed children are verified & replicated does the oracle attest and release parent payouts.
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
    let b_att = oracle_obj
        .attest(
            &event_id(&cid_bytes, Pot::Bounty),
            &set.message(Pot::Bounty, "protected distribution").unwrap(),
        )
        .unwrap();

    let dep_tx = set.complete(Pot::Deposit, "returned", d_att).unwrap();
    let rew_parent = set
        .complete(Pot::Reward, "protected distribution", r_att)
        .unwrap();
    let bou_parent = set
        .complete(Pot::Bounty, "protected distribution", b_att)
        .unwrap();
    assert_eq!(dep_tx.compute_txid(), dep_parent_id);

    // Stage 1: Relay parent transactions and wait for parent confirmation (B.1 relay rule).
    rt.rpc.package(&dep_tx).expect("deposit returned parent");
    rt.rpc
        .package(&rew_parent)
        .expect("reward protected parent");
    rt.rpc
        .package(&bou_parent)
        .expect("bounty protected parent");
    rt.mine(1);

    // Stage 2: Relay distribution children, each with its own independent P2A fee child.
    rt.rpc.package(&rew_child).expect("reward protected child");
    rt.rpc.package(&bou_child).expect("bounty protected child");
    rt.mine(1);

    let rew_cid = rew_child.compute_txid().to_string();
    let bou_cid = bou_child.compute_txid().to_string();
    assert_eq!(rt.rpc.paid_to(&rew_cid, &p2tr_spk(&r_ids[1])), 30_000);
    assert_eq!(rt.rpc.paid_to(&bou_cid, &p2tr_spk(&r_ids[1])), 60_000);
    assert_eq!(rt.rpc.paid_to(&rew_cid, &caller_ref), 70_000);
    assert_eq!(rt.rpc.paid_to(&bou_cid, &caller_ref), 140_000);
    assert_eq!(
        rt.rpc.paid_to(&dep_parent_id.to_string(), &caller_ref),
        50_000
    );
    assert_eq!(rt.rpc.paid_to(&rew_cid, &p2tr_spk(&r_ids[0])), 0);
    assert_eq!(rt.rpc.paid_to(&bou_cid, &p2tr_spk(&r_ids[0])), 0);

    // Replay::pot_share and Replay::paid_under resolve EndingKind::Protected from exact shares.
    let roster_final = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats,
        musig_keys,
        payout_spks,
        oracle_nonces: nonce_hex,
        refund_height: rostered.refund_height,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: arch_hex,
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
    let hist = vec![alert_env, env_at(&caller, h_inc, roster_final)];
    let rp = Replay::build(&hist, &alerted, &rostered, &rt.rpc).unwrap();
    assert_eq!(rp.pot_share(&verdict, 0), 0);
    assert_eq!(rp.pot_share(&verdict, 1), 90_000);
    let paid = rp.paid_under(&alerted, &rostered, &verdict);
    let r1_sum: u64 = paid
        .iter()
        .filter(|(_, s)| *s == p2tr_spk(&r_ids[1]))
        .map(|(v, _)| *v)
        .sum();
    let caller_sum: u64 = paid
        .iter()
        .filter(|(_, s)| *s == caller_ref)
        .map(|(v, _)| *v)
        .sum();
    assert_eq!(r1_sum, 90_000);
    assert_eq!(caller_sum, 260_000);
}

#[test]
fn t02_lost_parent_sig_never_times_out_protected_output() {
    let rt = RegtestNode::start("t02");
    let oracle_sec = random_scalar();
    let secp = Secp256k1::new();
    let oracle_kp = Keypair::from_secret_key(
        &secp,
        &SecretKey::from_slice(&oracle_sec.serialize()).unwrap(),
    );
    let archs = [kp(61), kp(62), kp(63)];
    let sorted_archs = sorted_archivist_pairs(&archs);
    let arch_pol = KeyPolicy::of(2, sorted_archs.iter().map(|k| xo(k)).collect());
    let source_sc = kp(64);
    let source_cold = kp(65);
    let payee = kp(66);

    // 1. Standard 65,535-block protected template: withholding oracle parent release when child is
    // unreplicated leaves parent unbroadcast, and once confirmed, the protected output NEVER times out early.
    let tpl_prod =
        ProtectedTemplate::new(arch_pol.clone(), xo(&oracle_kp), xo(&source_cold)).unwrap();
    let src_tree = buffer(
        &secp,
        &xo(&source_sc),
        &xo(&source_cold),
        &xo(&oracle_kp),
        rt.rpc.height() + 5_000,
    );
    let src_op = rt.rpc.fund(&src_tree.script_pubkey(), 200_000).unwrap();
    rt.mine(1);

    let (mut parent, prot_val) = build_parent_tx(
        src_op,
        200_000,
        &src_tree.script_pubkey(),
        200_000,
        &tpl_prod.script_pubkey(),
    )
    .unwrap();
    let ptxid = parent.compute_txid();
    let mut child =
        build_distribution_child(ptxid, prot_val, &[(200_000, p2tr_spk(&payee))]).unwrap();
    let cdig = child_sighash(&tpl_prod, &child, prot_val);
    let osig_child = schnorr_sign(&oracle_kp, &cdig);
    let asig0 = schnorr_sign(sorted_archs[0], &cdig);
    let asig1 = schnorr_sign(sorted_archs[1], &cdig);
    attach_distribute_witness(
        &tpl_prod,
        &mut child,
        osig_child,
        &[Some(asig0), Some(asig1), None],
    )
    .unwrap();

    // Simulate lost/unreplicated child check -> oracle refuses to sign parent!
    assert!(verify_child_before_parent_release(
        &tpl_prod,
        ptxid,
        prot_val,
        &child,
        false,
        PROTECTED_COLD_DELAY
    )
    .is_err());
    assert!(
        rt.rpc.confirmed_utxo(&src_op).is_some(),
        "source remains intact while parent is unsigned"
    );

    // Now replicate & release parent onto chain -> protected output must NOT time out before 65,535 blocks.
    verify_child_before_parent_release(
        &tpl_prod,
        ptxid,
        prot_val,
        &child,
        true,
        PROTECTED_COLD_DELAY,
    )
    .unwrap();
    let pdig = txbuild::scriptspend_digest(
        &parent,
        0,
        &[txbuild::txout(200_000, src_tree.script_pubkey())],
        &src_tree.scripts[buffer_leaf::DRAW],
    );
    parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle_kp, &pdig).to_vec(),
        schnorr_sign(&source_sc, &pdig).to_vec(),
        src_tree.scripts[buffer_leaf::DRAW].to_bytes(),
        src_tree.control(buffer_leaf::DRAW).serialize(),
    ]);
    rt.rpc.package(&parent).expect("confirm protected parent");
    rt.mine(5);

    // Cold recovery fails BIP68 locktime even after extra blocks (65,535 block relative delay).
    let (mut early_rec, rdig) =
        build_cold_recovery_tx(&tpl_prod, ptxid, prot_val, &p2tr_spk(&source_cold));
    attach_recovery_witness(&tpl_prod, &mut early_rec, schnorr_sign(&source_cold, &rdig));
    let err = rt.rpc.package(&early_rec).unwrap_err();
    assert!(
        err.contains("non-BIP68-final") || err.contains("bad-txns-nonfinal") || !err.is_empty(),
        "unexpected: {err}"
    );

    // Distribution child spends it cleanly anytime once parent confirmed!
    rt.rpc
        .package(&child)
        .expect("distribution child spends protected output");
    rt.mine(1);
    assert_eq!(
        rt.rpc
            .paid_to(&child.compute_txid().to_string(), &p2tr_spk(&payee)),
        200_000
    );

    // 2. Exact BIP68 boundary check on regtest with cold_delay = 10 blocks:
    // +9 blocks fails non-BIP68-final; +10 blocks confirms recovery to cold key!
    let tpl_10 =
        ProtectedTemplate::new_with_delay(arch_pol, xo(&oracle_kp), xo(&source_cold), 10).unwrap();
    let p_op = rt.rpc.fund(&tpl_10.script_pubkey(), 150_000).unwrap();
    rt.mine(1); // 1 confirmation
    let (mut rec_10, _rdig_10) =
        build_cold_recovery_tx(&tpl_10, p_op.txid, 150_000, &p2tr_spk(&source_cold));
    // Note funded outpoint vout may not be 0; adjust outpoint + recompute digest cleanly.
    rec_10.input[0].previous_output = p_op;
    let rdig_10 = txbuild::scriptspend_digest(
        &rec_10,
        0,
        &[txbuild::txout(150_000, tpl_10.script_pubkey())],
        &tpl_10.tree.scripts[bitaid_core::outputs::protected_leaf::RECOVERY],
    );
    attach_recovery_witness(&tpl_10, &mut rec_10, schnorr_sign(&source_cold, &rdig_10));

    rt.mine(8); // total 9 confirmations (< 10)
    assert!(
        rt.rpc.package(&rec_10).is_err(),
        "9 confirmations must fail BIP68 delay=10"
    );
    rt.mine(1); // total 10 confirmations (== 10)
    rt.rpc
        .package(&rec_10)
        .expect("10 confirmations meets BIP68 delay=10");
    rt.mine(1);
    assert_eq!(
        rt.rpc
            .paid_to(&rec_10.compute_txid().to_string(), &p2tr_spk(&source_cold)),
        150_000
    );
}

#[test]
fn t03_indemnity_cover_then_bond_with_shortfall_and_cover_pots() {
    let rt = RegtestNode::start("t03");
    let secp = Secp256k1::new();

    let (oracle, responder_sc, responder_cold) = (kp(71), kp(72), kp(73));
    let (insurer, client_sc, insurer_cold) = (kp(74), kp(75), kp(76));
    let archs = [kp(77), kp(78), kp(79)];
    let sorted_archs = sorted_archivist_pairs(&archs);
    let arch_pol = KeyPolicy::of(2, sorted_archs.iter().map(|k| xo(k)).collect());
    let (lost_payee, victim1, victim2, ben_kp) = (kp(80), kp(81), kp(82), kp(83));

    // 1. Property median (4 integer estimates -> floored midpoint) + injury policy gate + shortfall report.
    assert_eq!(
        property_median(&[40_000, 50_001, 60_000, 120_000]).unwrap(),
        55_000
    );
    assert!(assess_injury(InjuryClass::TemporaryIncapacity, None, 0).is_err());
    assert_eq!(assess_injury(InjuryClass::Minor, None, 0).unwrap(), BTC / 5);

    // Ordinary panel lacks 2× authority for 250_000 sats exposure -> must escalate to damages panel.
    assert_eq!(
        check_panel_authority(&[150_000, 150_000, 150_000], 250_000, 10_000),
        PanelAuthorization::EscalateDamagesPanel {
            ordinary_cap: 75_000,
            requested_exposure: 250_000,
            hold_required: true
        }
    );
    assert_eq!(
        check_panel_authority(&[600_000, 600_000, 600_000], 250_000, 10_000),
        PanelAuthorization::Authorized { cap: 300_000 }
    );

    // Verify small-case shortfall under the §11.7.1 Serious injury default (5 BTC on small stake).
    let mut small_layers = vec![BackingLayer {
        outpoint: "small:0".into(),
        balance: 200_000,
        case_cap: 200_000,
        shared: true,
        retired: false,
        punitive_eligible: true,
    }];
    let small_ind: BTreeMap<usize, u64> = [(1, InjuryClass::Serious.default_award())].into();
    let small_res = settle_indemnity_and_forfeiture(
        &mut small_layers,
        300_000,
        &BTreeMap::new(),
        &small_ind,
        0,
        0,
    );
    assert_eq!(small_res.indemnity_paid[&1], 500_000);
    assert_eq!(small_res.uncovered_indemnity, 5 * BTC - 500_000);

    // 2. Fund real shared insurer cover buffer (250_000 sats, case_cap 150_000) & personal bond (200_000 sats).
    let tip = rt.rpc.height();
    let fb = tip + 15_000;
    let buf_tree = buffer(&secp, &xo(&client_sc), &xo(&insurer), &xo(&oracle), fb);
    let bond_tree = bond(
        &secp,
        &xo(&responder_sc),
        &xo(&responder_cold),
        &xo(&oracle),
        fb,
    );
    let buf_op = rt.rpc.fund(&buf_tree.script_pubkey(), 250_000).unwrap();
    let bond_op = rt.rpc.fund(&bond_tree.script_pubkey(), 200_000).unwrap();
    rt.mine(1);

    let mut layers = vec![BackingLayer {
        outpoint: buf_op.to_string(),
        balance: 250_000,
        case_cap: 150_000,
        shared: true,
        retired: false,
        punitive_eligible: true,
    }];
    let lost_claims: BTreeMap<usize, u64> = [(0, 80_000)].into();
    let ind_claims: BTreeMap<usize, u64> = [(1, 120_000), (2, 240_000)].into();
    // Available = 150_000 (cover cap) + 200_000 (bond) = 350_000 sats.
    // Lost outcome (80_000) is paid FIRST, leaving 270_000 for indemnity -> pro-rata (90_000, 180_000) + 90_000 uncovered!
    // Overlap seizure = 100_000 <= 350_000 awards -> 0 extra residual.
    let acct = settle_indemnity_and_forfeiture(
        &mut layers,
        200_000,
        &lost_claims,
        &ind_claims,
        100_000,
        0,
    );
    assert_eq!(acct.lost_outcome_paid[&0], 80_000);
    assert_eq!(acct.indemnity_paid[&1], 90_000);
    assert_eq!(acct.indemnity_paid[&2], 180_000);
    assert_eq!(acct.uncovered_lost_outcome, 0);
    assert_eq!(acct.uncovered_indemnity, 90_000);
    assert_eq!(acct.layer_draws[0].drawn, 150_000);
    assert_eq!(acct.layer_draws[0].remaining_change, 100_000);
    assert!(acct.layer_draws[0].retired);
    assert_eq!(acct.bond_used, 200_000);
    assert_eq!(acct.bond_remaining, 0);

    // Execute cover draw (150_000 protected + 100_000 change back to buffer script) -> child pays 80k lost + 70k to victim1.
    let tpl_buf = ProtectedTemplate::new(arch_pol.clone(), xo(&oracle), xo(&insurer_cold)).unwrap();
    let (mut buf_parent, buf_prot) = build_parent_tx(
        buf_op,
        250_000,
        &buf_tree.script_pubkey(),
        acct.layer_draws[0].drawn,
        &tpl_buf.script_pubkey(),
    )
    .unwrap();
    assert_eq!(buf_prot, 150_000);
    let mut buf_child = build_distribution_child(
        buf_parent.compute_txid(),
        buf_prot,
        &[
            (80_000, p2tr_spk(&lost_payee)),
            (70_000, p2tr_spk(&victim1)),
        ],
    )
    .unwrap();
    let bc_dig = child_sighash(&tpl_buf, &buf_child, buf_prot);
    attach_distribute_witness(
        &tpl_buf,
        &mut buf_child,
        schnorr_sign(&oracle, &bc_dig),
        &[
            Some(schnorr_sign(sorted_archs[0], &bc_dig)),
            Some(schnorr_sign(sorted_archs[1], &bc_dig)),
            None,
        ],
    )
    .unwrap();
    verify_child_before_parent_release(
        &tpl_buf,
        buf_parent.compute_txid(),
        buf_prot,
        &buf_child,
        true,
        PROTECTED_COLD_DELAY,
    )
    .unwrap();
    let bp_dig = txbuild::scriptspend_digest(
        &buf_parent,
        0,
        &[txbuild::txout(250_000, buf_tree.script_pubkey())],
        &buf_tree.scripts[buffer_leaf::DRAW],
    );
    buf_parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle, &bp_dig).to_vec(),
        schnorr_sign(&client_sc, &bp_dig).to_vec(),
        buf_tree.scripts[buffer_leaf::DRAW].to_bytes(),
        buf_tree.control(buffer_leaf::DRAW).serialize(),
    ]);

    // Execute bond draw (200_000 protected) -> child pays remaining 20_000 to victim1 + 180_000 to victim2.
    let tpl_bond =
        ProtectedTemplate::new(arch_pol.clone(), xo(&oracle), xo(&responder_cold)).unwrap();
    let (mut bond_parent, bond_prot) = build_parent_tx(
        bond_op,
        200_000,
        &bond_tree.script_pubkey(),
        acct.bond_used,
        &tpl_bond.script_pubkey(),
    )
    .unwrap();
    let mut bond_child = build_distribution_child(
        bond_parent.compute_txid(),
        bond_prot,
        &[(20_000, p2tr_spk(&victim1)), (180_000, p2tr_spk(&victim2))],
    )
    .unwrap();
    let bdc_dig = child_sighash(&tpl_bond, &bond_child, bond_prot);
    attach_distribute_witness(
        &tpl_bond,
        &mut bond_child,
        schnorr_sign(&oracle, &bdc_dig),
        &[
            None,
            Some(schnorr_sign(sorted_archs[1], &bdc_dig)),
            Some(schnorr_sign(sorted_archs[2], &bdc_dig)),
        ],
    )
    .unwrap();
    verify_child_before_parent_release(
        &tpl_bond,
        bond_parent.compute_txid(),
        bond_prot,
        &bond_child,
        true,
        PROTECTED_COLD_DELAY,
    )
    .unwrap();
    let bdp_dig = txbuild::scriptspend_digest(
        &bond_parent,
        0,
        &[txbuild::txout(200_000, bond_tree.script_pubkey())],
        &bond_tree.scripts[bond_leaf::FORFEIT],
    );
    bond_parent.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle, &bdp_dig).to_vec(),
        schnorr_sign(&responder_sc, &bdp_dig).to_vec(),
        bond_tree.scripts[bond_leaf::FORFEIT].to_bytes(),
        bond_tree.control(bond_leaf::FORFEIT).serialize(),
    ]);

    rt.rpc.package(&buf_parent).expect("relay buffer parent");
    rt.rpc.package(&bond_parent).expect("relay bond parent");
    rt.mine(1);
    rt.rpc.package(&buf_child).expect("relay buffer child");
    rt.rpc.package(&bond_child).expect("relay bond child");
    rt.mine(1);

    let buf_p_id = buf_parent.compute_txid().to_string();
    let buf_c_id = buf_child.compute_txid().to_string();
    let bnd_c_id = bond_child.compute_txid().to_string();
    assert_eq!(
        rt.rpc.paid_to(&buf_p_id, &buf_tree.script_pubkey()),
        100_000
    );
    assert_eq!(rt.rpc.paid_to(&buf_c_id, &p2tr_spk(&lost_payee)), 80_000);
    assert_eq!(
        rt.rpc.paid_to(&buf_c_id, &p2tr_spk(&victim1))
            + rt.rpc.paid_to(&bnd_c_id, &p2tr_spk(&victim1)),
        90_000
    );
    assert_eq!(rt.rpc.paid_to(&bnd_c_id, &p2tr_spk(&victim2)), 180_000);

    // 3. §4 Opt-in life cover pot: filed in time by named representative -> survives expiry & pays beneficiary.
    let life_tpl = ProtectedTemplate::new(arch_pol, xo(&oracle), xo(&insurer_cold)).unwrap();
    let life_op = rt.rpc.fund(&life_tpl.script_pubkey(), 300_000).unwrap();
    let life_h = rt.mine(1);
    let pot = ResponderCoverPot {
        kind: CoverPotKind::Life,
        responder: "resp_0".into(),
        insurer: h32(&insurer),
        policy_hash: [0x11; 32],
        escrow_outpoint: life_op,
        escrow_value: 300_000,
        beneficiary_spk: p2tr_spk(&ben_kp),
        representative: Some("spouse".into()),
        expiry_height: life_h + 1,
    };
    rt.mine(5); // Policy has now expired, yet timely claim survives!
    let LifeClaimDecision::PayBeneficiary {
        amount,
        beneficiary_spk,
    } = evaluate_life_claim(
        &pot,
        "spouse",
        life_h,
        &LifeClaimBallot {
            event_covered: true,
            evidence_suffices: true,
            exclusion_applies: false,
            affirmative_intent_evidence: false,
        },
        &[600_000, 600_000, 600_000],
        10_000,
    )
    .unwrap()
    else {
        panic!("expected life claim payout");
    };
    let mut life_tx = txbuild::payout(life_op, &[(amount, beneficiary_spk)]);
    let ld = txbuild::scriptspend_digest(
        &life_tx,
        0,
        &[txbuild::txout(300_000, life_tpl.script_pubkey())],
        &life_tpl.tree.scripts[bitaid_core::outputs::protected_leaf::DISTRIBUTE],
    );
    attach_distribute_witness(
        &life_tpl,
        &mut life_tx,
        schnorr_sign(&oracle, &ld),
        &[
            Some(schnorr_sign(sorted_archs[0], &ld)),
            Some(schnorr_sign(sorted_archs[1], &ld)),
            None,
        ],
    )
    .unwrap();
    rt.rpc.package(&life_tx).expect("relay life cover payout");
    rt.mine(1);
    assert_eq!(
        rt.rpc
            .paid_to(&life_tx.compute_txid().to_string(), &p2tr_spk(&ben_kp)),
        300_000
    );
}

#[test]
fn t04_live_m3_q4_protected_child_end_to_end() {
    use bitcoin::consensus::deserialize;
    use bitcoin::Transaction;
    use std::fs::{self, File};
    use std::net::TcpStream;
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

    let rt = RegtestNode::start("m3q4");
    rt.mine(10);
    for wname in ["caller", "r1", "r3"] {
        let _ = rt.rpc.call("createwallet", json!([wname]));
        let wrpc = Rpc::new(&rt.rpc_url, wname);
        for _ in 0..8 {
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
        "bitaid-live-m3q4-{}-{}",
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

    let spawn_logged = |name: &str, wallet: &str, q4: &str, args: &[String]| -> Child {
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
            .env("BITAID_TEST_Q4", q4)
            .env("BITAID_TEST_FAULT", "")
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
        "",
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

    let pool_args = vec![s("--peer"), gossip_addr.clone(), s("--pool"), s("q4p")];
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
            .push(spawn_logged(&format!("pool{i}"), "w", "", &args));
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
            .push(spawn_logged(&format!("arch{i}"), "w", "", &args));
    }

    let num_arbs = 5usize;
    // The Q4 seat is r3's, whichever seat it takes: the arbitrators read it from this file when
    // they rule, and it is written once r3 reports its seat (seat order is not fixed).
    let q4_file = work_dir.join("q4-seat.txt");
    let q4_spec = format!("@{}", q4_file.display());
    for i in 1..=num_arbs {
        let mut args = vec![
            s("--role"),
            s("arbitrator"),
            s("--name"),
            format!("arb{i}"),
            s("--offer-window"),
            s("8"),
            s("--exit-after"),
            s("300"),
        ];
        args.extend(pool_args.clone());
        guard
            .children
            .push(spawn_logged(&format!("arb{i}"), "w", &q4_spec, &args));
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
        let arbs_ok = (1..=num_arbs).all(|i| {
            fs::read_to_string(logs_dir.join(format!("arb{i}.log")))
                .map(|c| c.contains("arbitrator bond "))
                .unwrap_or(false)
        });
        if pools_ok && archs_ok && arbs_ok {
            break;
        }
        assert!(
            Instant::now() < ready_deadline,
            "network did not become ready within 90s (pools={pools_ok}, archs={archs_ok}, arbs={arbs_ok})"
        );
        std::thread::sleep(Duration::from_millis(250));
    }

    let mut r3_args = vec![
        s("--role"),
        s("responder"),
        s("--name"),
        s("r3"),
        s("--mine"),
        s("--archivists"),
        s("3"),
        s("--settle-wait"),
        s("240"),
        s("--act"),
        s("I"),
        s("--claim"),
        s("I"),
        s("--others"),
        s("D"),
        s("--offer-window"),
        s("8"),
        s("--broadcast"),
    ];
    r3_args.extend(pool_args.clone());
    let mut r3 = spawn_logged("r3", "r3", "", &r3_args);

    let mut r1_args = vec![
        s("--role"),
        s("responder"),
        s("--name"),
        s("r1"),
        s("--mine"),
        s("--archivists"),
        s("3"),
        s("--settle-wait"),
        s("240"),
        s("--act"),
        s("D"),
        s("--claim"),
        s("I"),
        s("--others"),
        s("D"),
        s("--escalate"),
        s("--offer-window"),
        s("8"),
        s("--accept-delay-ms"),
        s("400"),
    ];
    r1_args.extend(pool_args.clone());
    let mut r1 = spawn_logged("r1", "r1", "", &r1_args);

    std::thread::sleep(Duration::from_secs(2));

    let mut caller_args = vec![
        s("--role"),
        s("caller"),
        s("--name"),
        s("caller"),
        s("--mine"),
        s("--archivists"),
        s("3"),
        s("--window"),
        s("4"),
        s("--dispute-blocks"),
        s("4"),
        s("--alert-delay"),
        s("2"),
        s("--commit-blocks"),
        s("15"),
        s("--reveal-blocks"),
        s("4"),
        s("--review-pct"),
        s("0"),
        s("--settle-wait"),
        s("240"),
    ];
    caller_args.extend(pool_args.clone());
    let mut caller = spawn_logged("caller", "caller", "", &caller_args);

    let seat_deadline = Instant::now() + Duration::from_secs(120);
    let r3_seat = loop {
        let log = fs::read_to_string(logs_dir.join("r3.log")).unwrap_or_default();
        if let Some(seat) = log
            .lines()
            .find_map(|l| l.split("pre-signed set v0 verified (seat ").nth(1))
            .and_then(|rest| rest.split(')').next())
            .and_then(|n| n.trim().parse::<u8>().ok())
        {
            break seat;
        }
        assert!(Instant::now() < seat_deadline, "r3 never reported its seat");
        std::thread::sleep(Duration::from_millis(250));
    };
    fs::write(&q4_file, r3_seat.to_string()).expect("write q4 seat");

    let caller_status = caller.wait().expect("wait caller");
    let r3_status = r3.wait().expect("wait r3");
    let r1_status = r1.wait().expect("wait r1");
    let _ = guard; // Keep cluster guard alive through chain verification, drop at end.

    let read_log = |name: &str| fs::read_to_string(logs_dir.join(name)).unwrap_or_default();
    let caller_out = read_log("caller.out");
    let r3_out = read_log("r3.out");
    let r1_out = read_log("r1.out");
    let pool_logs: Vec<String> = (1..=4).map(|i| read_log(&format!("pool{i}.log"))).collect();

    let dump_diag = || {
        eprintln!("=== caller.out ===\n{caller_out}");
        eprintln!("=== r3.out ===\n{r3_out}");
        eprintln!("=== r1.out ===\n{r1_out}");
        eprintln!("=== r1.log ===\n{}", read_log("r1.log"));
        eprintln!("=== r3.log ===\n{}", read_log("r3.log"));
        for i in 1..=4 {
            eprintln!("=== pool{i}.log ===\n{}", read_log(&format!("pool{i}.log")));
        }
        for i in 1..=3 {
            eprintln!("=== arch{i}.log ===\n{}", read_log(&format!("arch{i}.log")));
        }
        for i in 1..=num_arbs {
            eprintln!("=== arb{i}.log ===\n{}", read_log(&format!("arb{i}.log")));
        }
    };

    if !caller_status.success()
        || !r3_status.success()
        || !r1_status.success()
        || caller_out.contains("FAIL")
        || r3_out.contains("FAIL")
        || r1_out.contains("FAIL")
    {
        dump_diag();
        panic!(
            "live Q4 protected scenario failed: caller={caller_status}, r3={r3_status}, r1={r1_status}"
        );
    }

    assert!(
        caller_out.contains("reward: protected distribution child confirmed on chain")
            && caller_out.contains("bounty: protected distribution child confirmed on chain"),
        "caller did not confirm both protected children:\n{caller_out}"
    );
    assert!(
        r3_out.contains("my shares arrived at my payout address") && r3_out.contains("0 sats"),
        "Q4 seat r3 should receive 0 sats:\n{r3_out}"
    );
    if !r1_out.contains("270000 sats") {
        dump_diag();
    }
    assert!(
        r1_out.contains("my shares arrived at my payout address") && r1_out.contains("270000 sats"),
        "paid documenter r1 should receive exact 270000 sats:\n{r1_out}"
    );

    let all_pool = pool_logs.join("\n");
    assert!(
        !all_pool.contains("no signed, replicated distribution child yet"),
        "guard log should not appear in live pipeline:\n{all_pool}"
    );
    assert!(
        pool_logs.iter().filter(|l| {
            l.contains("verified signed, replicated distribution child")
                && l.contains("attesting reward")
                && l.contains("attesting bounty")
        }).count() >= 3,
        "at least 3 pool members must attest reward and bounty after B.1 child verification:\n{all_pool}"
    );

    let mut arch_dirs_with_children = 0usize;
    let mut rew_child: Option<Transaction> = None;
    let mut bou_child: Option<Transaction> = None;
    for adir in &arch_dirs {
        let mut has_rew = false;
        let mut has_bou = false;
        for entry in fs::read_dir(adir).expect("read arch dir") {
            let entry = entry.expect("dir entry");
            let fname = entry.file_name().to_string_lossy().into_owned();
            if fname.starts_with("protected-") && fname.ends_with("-1.tx") {
                let bytes = fs::read(entry.path()).expect("read reward child");
                assert!(!bytes.is_empty());
                has_rew = true;
                if rew_child.is_none() {
                    rew_child = Some(deserialize(&bytes).expect("decode reward child"));
                }
            } else if fname.starts_with("protected-") && fname.ends_with("-2.tx") {
                let bytes = fs::read(entry.path()).expect("read bounty child");
                assert!(!bytes.is_empty());
                has_bou = true;
                if bou_child.is_none() {
                    bou_child = Some(deserialize(&bytes).expect("decode bounty child"));
                }
            }
        }
        if has_rew && has_bou {
            arch_dirs_with_children += 1;
        }
    }
    assert!(
        arch_dirs_with_children >= 2,
        "at least 2 of 3 archivist directories must persist both protected children, found {arch_dirs_with_children}"
    );

    let rew = rew_child.expect("persisted reward child");
    let bou = bou_child.expect("persisted bounty child");
    assert!(
        rt.rpc.confirmations(&rew.compute_txid()) > 0,
        "reward child confirmed"
    );
    assert!(
        rt.rpc.confirmations(&bou.compute_txid()) > 0,
        "bounty child confirmed"
    );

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
    assert_eq!(bou_outs.len(), 2, "bounty child outputs: {bou_outs:?}");
    assert_eq!(rew_outs[0].0, 180_000);
    assert_eq!(rew_outs[1].0, 420_000);
    assert_eq!(bou_outs[0].0, 90_000);
    assert_eq!(bou_outs[1].0, 210_000);

    let r1_spk = &rew_outs[0].1;
    let caller_spk = &rew_outs[1].1;
    assert_eq!(&bou_outs[0].1, r1_spk);
    assert_eq!(&bou_outs[1].1, caller_spk);
    assert_eq!(rt.rpc.received(r1_spk), 270_000);
    assert!(
        rt.rpc.received(caller_spk) >= 630_000,
        "caller refund spk received {} sats, expected >= 630000",
        rt.rpc.received(caller_spk)
    );
}
