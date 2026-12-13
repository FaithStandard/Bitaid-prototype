//! End-to-end Bitcoin Core 31.1 regtest suite for PR #63–#65 protocol & settlement fixes:
//! - `p01`: C2.1 Q4 recording/upload fault (`bounty / (2 * signing_seats)` fine from bond to
//!   evidence retention, solo responder keeps 100% bounty, post-fine bond below floor refused by
//!   `case::check_roster`).
//! - `p02`: Cooperative close spends all three pots (`Deposit`, `Reward`, `Bounty`) in one TRUC v3
//!   transaction at exact integer sat shares (1 Intervener + 2 Documenters at 70% -> 7/10, 3/20, 3/20),
//!   bypassing the 10% fallback rounding grid.
//! - `p03`: Default sliced pots (`choose_layout` at Bitcoin/Liquid thresholds, 185 / 355 routes at
//!   5 seats, `SlicedPotSet` fan-out into 10 equal slices + adaptor-completed slice payouts on regtest).
//! - `p04`: Two-key staged review (`fault_key` vs `pay_key`): pay-only overturn re-splits pay without
//!   `review_strong` / expulsion even for repeat offenders; unpaid sampled review duty removes 3×
//!   per-reviewer premium while flagger collects `4 * paid`; 80%+ fault overturn triggers
//!   `entry_seizures` + `holding_move` confirmed on regtest.

use bitaid_core::endings::Pot;
use bitaid_core::outputs::{bond, funding, funding_leaf};
use bitaid_core::payouts::Parties;
use bitaid_core::presign::{IncidentSet, IncidentTerms};
use bitaid_core::sliced::{choose_layout, sliced_total_routes, PotLayout, SlicedPotSet};
use bitaid_core::{musig, txbuild};
use bitaid_node::arb::{
    self, evaluate_staged_review, q4_fault_fine, Bond, Replay, ReviewSchedule, StageVotes, Tier,
    REVIEW_BASE,
};
use bitaid_node::case::{self, AcceptInfo, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::settle::{
    decide_with_seed, exact_cooperative_outputs, exact_weight_ratios, Decision,
};
use bitaid_node::wire::{self, Act, Ballot, Class, Envelope, Fault, Msg, Severity, Template};
use bitcoin::hashes::Hash;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{OutPoint, ScriptBuf, Witness};
use h3o::{LatLng, Resolution};
use musig2::secp::{Point, Scalar};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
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
    let l = TcpListener::bind("127.0.0.1:0").expect("bind ephemeral port");
    l.local_addr().unwrap().port()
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
            "bitaid-pr63-{}-{}-{}",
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
            assert!(start.elapsed() < Duration::from_secs(20), "bitcoind did not start in 20s");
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

fn musig_point(k: &Keypair) -> Point {
    Point::from_slice(&k.public_key().serialize()).unwrap()
}

fn musig_scalar(k: &Keypair) -> Scalar {
    Scalar::from_slice(&k.secret_key().secret_bytes()).unwrap()
}

fn env_at(k: &Keypair, h: u32, msg: Msg) -> Envelope {
    wire::verify(&wire::sign(k, h, msg)).unwrap()
}

fn base_template(pots: [u64; 3], max_signers: u8) -> Template {
    Template {
        pots,
        arb_fee: 10_000,
        intervener_pct: 70,
        good_faith_pct: 50,
        max_signers,
        joining_window: 10,
        dispute_blocks: 6,
        commit_blocks: 6,
        reveal_blocks: 6,
        endpoint_blocks: 6,
        refund_delay: 200,
        review_delay: 2,
        review_pct: Some(0),
        min_labor_score: 0,
        refund_xpub: "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string(),
        stepdown_if_unfilled: false,
    }
}

#[test]
fn p01_solo_responder_q4_fault_gets_full_bounty_and_fine_confirms_to_retention() {
    let rt = RegtestNode::start("p01");
    let secp = Secp256k1::new();
    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let (resp, resp_scoped, resp_cold, resp_musig) = (kp(21), kp(22), kp(23), kp(24));
    let (oracle, attest, arch) = (kp(31), kp(32), kp(33));

    let pots = [100_000u64, 200_000, 100_000];
    let tmpl = base_template(pots, 1);
    let funding_sats: u64 = pots.iter().sum();
    let tip = rt.rpc.height();
    let fb = tip + 15_000;

    let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle), fb);
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    // Responder starts with 220,000 sats vs 200,000 min_bond floor.
    // Q4 fault fine on 100,000 bounty / (2 * 1) = 50,000 -> post-fine balance = 170,000 < 200,000.
    let bond_val = 220_000u64;
    let bf = tip + 15_000;
    let bond_tree = bond(&secp, &xo(&resp_scoped), &xo(&resp_cold), &xo(&oracle), bf);
    let bond_op = rt.rpc.fund(&bond_tree.script_pubkey(), bond_val).unwrap();
    let h0 = rt.mine(1);

    let cell = LatLng::new(13.6929, -89.2182).unwrap().to_cell(Resolution::Eight).to_string();
    let cid = hex::encode([0x41u8; 32]);
    let pre = "aa".repeat(32);
    let reg_sig = schnorr_sign(&caller_w, &case::registration_digest(&h32(&caller_sc), &tmpl, &funding_op.to_string()));
    let reg_bytes = wire::sign(
        &caller,
        h0,
        Msg::Registration {
            funding: funding_op.to_string(),
            funding_value: funding_sats,
            wallet_key: h32(&caller_w),
            scoped_key: h32(&caller_sc),
            oracle_key: h32(&oracle),
            attest_key: h32(&attest),
            fallback_height: fb,
            template: tmpl.clone(),
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let oracle_id = case::pool_id(&h32(&oracle), &h32(&attest));
    let alert_msg = Msg::Alert {
        case_id: cid.clone(),
        cell,
        registration: wire::b64(&reg_bytes),
        template: tmpl.clone(),
        pre_trigger: pre,
        place: "San Salvador".into(),
        sent_ms: 1,
    };
    let alert_raw = wire::sign(&caller, h0, alert_msg);
    let alert_env = wire::verify(&alert_raw).unwrap();
    let alerted = Alerted::check(&alert_env.sender, &alert_env.msg, |op| rt.rpc.output(op), &oracle_id).unwrap();

    let resp_payout = p2tr_spk(&resp);
    let resp_musig_hex = hex::encode(resp_musig.public_key().serialize());
    let caller_musig_hex = hex::encode(caller_m.public_key().serialize());
    let accept_info = AcceptInfo {
        musig_key: resp_musig_hex.clone(),
        payout_spk: resp_payout.to_hex_string(),
        bond: bond_op.to_string(),
        bond_scoped: h32(&resp_scoped),
        bond_scoped_keys: vec![h32(&resp_scoped)],
        bond_scoped_threshold: Some(1),
        bond_cold: h32(&resp_cold),
        bond_fallback: bf,
        twofa_digest: None,
        twofa_sig: None,
    };
    let accept_msg = Msg::Accept {
        case_id: cid.clone(),
        musig_key: resp_musig_hex.clone(),
        bond: bond_op.to_string(),
        bond_scoped: h32(&resp_scoped),
        bond_cold: h32(&resp_cold),
        bond_fallback: bf,
        bond_scoped_keys: vec![],
        bond_scoped_threshold: None,
        payout_spk: resp_payout.to_hex_string(),
        mode: "walk".into(),
        claimed_eta_secs: 60,
        lat: None,
        lon: None,
        accuracy_m: None,
        twofa_sig: None,
    };

    let nonces = vec![
        hex::encode(kp(140).public_key().serialize()),
        hex::encode(kp(141).public_key().serialize()),
        hex::encode(kp(142).public_key().serialize()),
    ];
    let roster_prelim = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: vec![h32(&resp)],
        musig_keys: vec![resp_musig_hex.clone()],
        payout_spks: vec![resp_payout.to_hex_string()],
        oracle_nonces: nonces.clone(),
        refund_height: h0 + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
        caller_musig: caller_musig_hex.clone(),
        dropped_releases: vec![],
    };
    let mut rostered = Rostered::from_msg(&roster_prelim).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();
    let roster_msg = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: vec![h32(&resp)],
        musig_keys: vec![resp_musig_hex],
        payout_spks: vec![resp_payout.to_hex_string()],
        oracle_nonces: nonces,
        refund_height: rostered.refund_height,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
        caller_musig: caller_musig_hex,
        dropped_releases: vec![],
    };
    let roster_env = env_at(&caller, h0, roster_msg);

    // Broadcast incident tx on regtest
    let mut inc_signed = inc_tx;
    let inc_d = txbuild::scriptspend_digest(
        &inc_signed,
        0,
        &[txbuild::txout(funding_sats, ftree.script_pubkey())],
        &ftree.scripts[funding_leaf::ACCEPT],
    );
    inc_signed.input[0].witness = Witness::from_slice(&[
        schnorr_sign(&oracle, &inc_d).to_vec(),
        schnorr_sign(&caller_sc, &inc_d).to_vec(),
        ftree.scripts[funding_leaf::ACCEPT].to_bytes(),
        ftree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    rt.rpc.package(&inc_signed).expect("broadcast incident tx");
    let h_inc = rt.mine(1);

    let (seizure_tree, _) = arb::seizure_tree(
        &rostered.archivists,
        &xo(&oracle),
        &case::parties_key(&alerted, &rostered),
        &case::party_keys(&alerted, &rostered),
    )
    .unwrap();
    let seizure_spk = seizure_tree.script_pubkey();

    // Sign extended attendee forfeits including Q4 fault fine digest!
    let r_bond = Bond::single(bond_op, bond_val, xo(&resp_scoped), xo(&resp_cold), bf, resp_payout.clone());
    let ds = arb::attendee_forfeit_digests_for_roster(&alerted, 1, &r_bond, &xo(&oracle), arb::loser_fee(&alerted), &seizure_spk);
    assert_eq!(ds.len(), 5, "extended attendee forfeits include Q4 fine digest at index 4");
    let sigs: Vec<String> = ds.iter().map(|d| hex::encode(schnorr_sign(&resp_scoped, d))).collect();

    // Attending ballot records C2.1 Q4 fault on seat 0, with Q1+Q3 Intervention + outcome_achieved
    let q4_ballot = Ballot {
        acts: vec![Act { seat: 0, class: Class::Intervention, footage: None }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![0],
    };

    // 1. Verify Q4 fault does NOT halve solo responder's bounty!
    let bh_hex = "99".repeat(32);
    assert!(matches!(
        decide_with_seed(1, pots, &tmpl, &[q4_ballot.clone()], Some((&bh_hex, "case-p01"))),
        Decision::Settled(_)
    ));
    let parties = Parties {
        caller: p2tr_spk(&caller),
        responders: vec![resp_payout.clone()],
        merit: vec![1],
        good_faith_pct: tmpl.good_faith_pct as u64,
    };
    let exact = exact_cooperative_outputs(1, pots, &tmpl, &parties, &[q4_ballot.clone()], &[])
        .expect("exact solo Q4 settlement");
    assert_eq!(exact.deposit, vec![(100_000, p2tr_spk(&caller))]);
    assert_eq!(exact.reward, vec![(200_000, resp_payout.clone())]);
    assert_eq!(exact.bounty, vec![(100_000, resp_payout.clone())]);

    // 2. Build replay, extract Q4 fine penalty (100_000 / 2 = 50_000), confirm on regtest + distribute to archivist retention!
    let salt_q4 = [0x22u8; 32];
    let q4_commit = hex::encode(q4_ballot.commitment(&salt_q4, &h32(&resp)));
    let history = vec![
        env_at(&arch, h0, Msg::Announce { role: "archivist".into(), key: h32(&arch), url: "http://127.0.0.1:7481".into() }),
        alert_env,
        env_at(&resp, h0, accept_msg),
        roster_env,
        env_at(&resp, h_inc, Msg::Forfeits { case_id: cid.clone(), tier: 0, stake: bond_op.to_string(), value: bond_val, sigs, holders: vec![] }),
        env_at(&resp, h_inc, Msg::BallotCommit { case_id: cid.clone(), commitment: q4_commit }),
        env_at(&resp, h_inc + 1, Msg::BallotReveal { case_id: cid.clone(), ballot: q4_ballot, salt: "22".repeat(32) }),
    ];
    let rp = Replay::build(&history, &alerted, &rostered, &rt.rpc).unwrap();
    let pens = rp.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].amount, q4_fault_fine(100_000, 1));
    assert_eq!(pens[0].amount, 50_000);

    let mut pen_tx = pens[0].tx.clone();
    let osig = schnorr_sign(&oracle, &pens[0].digest);
    assert!(pens[0].bond.witness_from_pre(&xo(&oracle), &mut pen_tx, &pens[0].pre, &osig));
    let pen_txid = rt.rpc.package(&pen_tx).expect("broadcast Q4 fault fine tx");
    rt.mine(1);

    let (mut dist_tx, prev) = rp.distribution(&pens).expect("Q4 fine distribution to retention");
    let dist_d = rp.distribution_digest(&dist_tx, &prev, 0).unwrap();
    let dist_osig = schnorr_sign(&oracle, &dist_d);
    let arch_sig = schnorr_sign(&arch, &dist_d).to_vec();
    let sig_map: HashMap<XOnlyPublicKey, Vec<u8>> = [(xo(&arch), arch_sig)].into_iter().collect();
    assert!(rp.distribution_witness(&mut dist_tx, 0, &dist_osig, &sig_map).is_some());
    let dist_txid = rt.rpc.package(&dist_tx).expect("broadcast retention distribution tx");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&dist_txid.to_string()).is_some());
    assert_eq!(rt.rpc.received(&p2tr_spk(&arch)), 50_000, "full Q4 fine must go to archivist retention");

    // 3. Post-fine bond UTXO (pen_txid:1 = 170,000 sats) is below min_bond (200,000) -> check_roster refuses!
    let post_fine_op = OutPoint { txid: pen_txid, vout: 1 };
    let (utxo_val, _) = rt.rpc.output(&post_fine_op).unwrap();
    assert_eq!(utxo_val, 170_000);
    let mut new_accept = accept_info;
    new_accept.bond = post_fine_op.to_string();
    let accepts: HashMap<String, AcceptInfo> = [(h32(&resp), new_accept)].into_iter().collect();
    let twofa_empty = HashMap::new();
    let mut r_for_new = Rostered {
        refund_height: rt.rpc.height() + tmpl.refund_delay,
        ..rostered.clone()
    };
    r_for_new.incident_txid = case::incident_tx(&alerted, &r_for_new).compute_txid();
    let utxo_txout = |op: &OutPoint| {
        rt.rpc.output(op).map(|(value, script_pubkey)| bitcoin::TxOut {
            value: bitcoin::Amount::from_sat(value),
            script_pubkey,
        })
    };
    let err = case::check_roster(&alerted, &r_for_new, &accepts, utxo_txout, rt.rpc.height(), 200_000, 100, &twofa_empty).unwrap_err();
    assert!(err.contains("at least 200000"), "unexpected error: {err}");
}

#[test]
fn p02_cooperative_close_pays_exact_shares_all_three_pots_one_tx() {
    let rt = RegtestNode::start("p02");
    let (caller, r0, r1, r2) = (kp(41), kp(42), kp(43), kp(44));
    let ctx = musig::taproot_ctx(&[musig_point(&caller), musig_point(&r0), musig_point(&r1), musig_point(&r2)]);
    let pot_spk = musig::pot_script_pubkey(&ctx);

    let pots = [50_000u64, 100_000, 30_000];
    let op_dep = rt.rpc.fund(&pot_spk, pots[0]).unwrap();
    let op_rew = rt.rpc.fund(&pot_spk, pots[1]).unwrap();
    let op_bou = rt.rpc.fund(&pot_spk, pots[2]).unwrap();
    rt.mine(1);

    let tmpl = base_template(pots, 3);
    // 1 Intervener + 2 Documenters at 70%:
    // - Intervener r0: 70% of 100,000 + 30,000 bounty = 100,000
    // - Documenter r1: 15% of 100,000 = 15,000 (off 10% bucket grid!)
    // - Documenter r2: 15% of 100,000 = 15,000
    // - Deposit: 50,000 back to caller
    let classes = [Class::Intervention, Class::Documentation, Class::Documentation];
    let ballot = Ballot {
        acts: vec![
            Act { seat: 0, class: Class::Intervention, footage: None },
            Act { seat: 1, class: Class::Documentation, footage: None },
            Act { seat: 2, class: Class::Documentation, footage: None },
        ],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
    };
    let (nums, den) = exact_weight_ratios(&classes, &[], tmpl.intervener_pct);
    assert_eq!(nums, vec![140, 30, 30]);
    assert_eq!(den, 200);

    let parties = Parties {
        caller: p2tr_spk(&caller),
        responders: vec![p2tr_spk(&r0), p2tr_spk(&r1), p2tr_spk(&r2)],
        merit: vec![1, 1, 1],
        good_faith_pct: tmpl.good_faith_pct as u64,
    };
    let ballots = [ballot.clone(), ballot.clone(), ballot];
    let exact = exact_cooperative_outputs(3, pots, &tmpl, &parties, &ballots, &[])
        .expect("exact_cooperative_outputs");
    assert_eq!(exact.merged.iter().map(|(v, _)| *v).sum::<u64>(), 180_000);

    let oracle_dummy = musig_point(&kp(99));
    let terms = IncidentTerms {
        case_id: [0x22; 32],
        set_version: 0,
        pots,
        parties,
        signers: vec![
            musig_point(&caller),
            musig_point(&r0),
            musig_point(&r1),
            musig_point(&r2),
        ],
        oracle: oracle_dummy,
        oracle_nonces: [oracle_dummy; 3],
        refund_height: rt.rpc.height() + tmpl.refund_delay,
    };
    let inc = IncidentSet {
        bound: [0x22; 32],
        terms,
        ctx,
        pot_spk: pot_spk.clone(),
        incident_txid: bitcoin::Txid::all_zeros(),
        pot_outpoints: [Some(op_dep), Some(op_rew), Some(op_bou)],
        payouts: vec![],
        refunds: vec![],
    };
    let secrets = [musig_scalar(&caller), musig_scalar(&r0), musig_scalar(&r1), musig_scalar(&r2)];
    let coop_tx = inc.sign_cooperative_close_locally(&exact.merged, &secrets);
    assert_eq!(coop_tx.version, bitcoin::transaction::Version(3));
    assert_eq!(coop_tx.input.len(), 3, "spends all three pots in a single tx");

    let txid = rt.rpc.package(&coop_tx).expect("broadcast TRUC v3 cooperative close");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&txid.to_string()).is_some());
    assert_eq!(rt.rpc.received(&p2tr_spk(&caller)), 50_000);
    assert_eq!(rt.rpc.received(&p2tr_spk(&r0)), 91_000); // 70,000 (70% reward) + 21,000 (70% bounty)
    assert_eq!(rt.rpc.received(&p2tr_spk(&r1)), 19_500); // 15,000 (15% reward) + 4,500 (15% bounty)
    assert_eq!(rt.rpc.received(&p2tr_spk(&r2)), 19_500); // 15,000 (15% reward) + 4,500 (15% bounty)
}

#[test]
fn p03_sliced_pots_fanout_and_slice_payouts_confirm_on_regtest() {
    // 1. Default layout thresholds & route counts (Spec §11.11 / PR #67)
    assert_eq!(sliced_total_routes(5, 10), 185);
    assert_eq!(sliced_total_routes(5, 20), 355);
    assert_eq!(choose_layout(10_000_000, 1, true), PotLayout::Sliced(20));
    assert_eq!(choose_layout(150_000, 10, true), PotLayout::Vector);
    assert!(matches!(choose_layout(200_000, 5, false), PotLayout::Sliced(_)));

    // 2. Real Bitcoin Core regtest fan-out + adaptor slice payouts for Bounty (10 slices) & Reward (10 slices)
    let rt = RegtestNode::start("p03");
    let (caller, r0, r1, oracle_kp) = (kp(51), kp(52), kp(53), kp(54));
    let ctx = musig::taproot_ctx(&[musig_point(&caller), musig_point(&r0), musig_point(&r1)]);
    let pot_spk = musig::pot_script_pubkey(&ctx);

    let bounty_val = 200_000u64;
    let reward_val = 400_000u64;
    let op_bou = rt.rpc.fund(&pot_spk, bounty_val).unwrap();
    let op_rew = rt.rpc.fund(&pot_spk, reward_val).unwrap();
    rt.mine(1);

    // One distinct oracle nonce per slice so multiple slices of the SAME pot confirm safely.
    let mut oracle = bitaid_core::oracle::Oracle::from_secret(musig_scalar(&oracle_kp));
    let oracle_pt = oracle.pubkey();
    let bou_nonces: Vec<Point> = (0..10).map(|i| oracle.announce(&format!("bou-{i}"))).collect();
    let rew_nonces: Vec<Point> = (0..10).map(|i| oracle.announce(&format!("rew-{i}"))).collect();
    let secrets = [musig_scalar(&caller), musig_scalar(&r0), musig_scalar(&r1)];
    let bound = [0x33u8; 32];
    let caller_spk = p2tr_spk(&caller);
    let responders = [p2tr_spk(&r0), p2tr_spk(&r1)];

    let mut bou_set = SlicedPotSet::build(
        bound, 0, Pot::Bounty, op_bou, bounty_val, 10, ctx.clone(),
        &caller_spk, &responders, 50, oracle_pt, &bou_nonces,
    );
    let mut rew_set = SlicedPotSet::build(
        bound, 0, Pot::Reward, op_rew, reward_val, 10, ctx,
        &caller_spk, &responders, 50, oracle_pt, &rew_nonces,
    );
    bou_set.sign_locally(&secrets, bounty_val);
    rew_set.sign_locally(&secrets, reward_val);

    // Broadcast both 10-slice fan-out transactions and confirm
    assert_eq!(bou_set.fanout_tx.output.len(), 11); // 10 slices + P2A anchor
    assert_eq!(rew_set.fanout_tx.output.len(), 11);
    rt.rpc.package(&bou_set.fanout_tx).expect("broadcast bounty fanout");
    rt.rpc.package(&rew_set.fanout_tx).expect("broadcast reward fanout");
    rt.mine(1);

    let msg_b0 = bitaid_core::sliced::slice_outcome_msg(&bound, 0, Pot::Bounty, 0, Some((0, false)));
    let msg_b2 = bitaid_core::sliced::slice_outcome_msg(&bound, 0, Pot::Bounty, 2, None);
    let msg_r1 = bitaid_core::sliced::slice_outcome_msg(&bound, 0, Pot::Reward, 1, Some((1, true)));

    let tx_b0 = bou_set.finalize_slice(0, Some((0, false)), oracle.attest("bou-0", &msg_b0).unwrap()).unwrap();
    let tx_b2 = bou_set.finalize_slice(2, None, oracle.attest("bou-2", &msg_b2).unwrap()).unwrap();
    let tx_r1 = rew_set.finalize_slice(1, Some((1, true)), oracle.attest("rew-1", &msg_r1).unwrap()).unwrap();

    rt.rpc.package(&tx_b0).expect("confirm bounty slice 0 -> r0");
    rt.rpc.package(&tx_b2).expect("confirm bounty slice 2 -> caller return");
    rt.rpc.package(&tx_r1).expect("confirm reward slice 1 -> r1 good-faith");
    rt.mine(1);

    assert_eq!(rt.rpc.received(&p2tr_spk(&r0)), 20_000);
    assert_eq!(rt.rpc.received(&p2tr_spk(&r1)), 20_000);
    assert_eq!(rt.rpc.received(&caller_spk), 40_000);
}

#[test]
fn p04_two_key_staged_review_fault_vs_pay_overturn_and_no_sampled_premium() {
    let rt = RegtestNode::start("p04");
    let secp = Secp256k1::new();
    let (caller, caller_w, caller_sc, caller_m) = (kp(61), kp(62), kp(63), kp(64));
    let (r0, r0_sc, r0_c, r0_m) = (kp(71), kp(72), kp(73), kp(74));
    let (r1, r1_sc, r1_c, r1_m) = (kp(81), kp(82), kp(83), kp(84));
    let (oracle, attest, arch) = (kp(91), kp(93), kp(92));
    let (arb1, arb1_sc, arb1_c) = (kp(101), kp(102), kp(103));
    let flagger = kp(111);

    let pots = [100_000u64, 400_000, 100_000];
    let tmpl = base_template(pots, 2);
    let funding_sats: u64 = pots.iter().sum();
    let tip = rt.rpc.height();
    let fb = tip + 15_000;

    let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle), fb);
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    // Real regtest entry bond for arb1 + case-unit bond for arb1
    let entry_val = bitaid_node::sats(arb::ENTRY_BOND);
    let entry_tree = bond(&secp, &xo(&arb1_sc), &xo(&arb1_c), &xo(&oracle), tip + 20_000);
    let entry_op = rt.rpc.fund(&entry_tree.script_pubkey(), entry_val).unwrap();
    let unit_val = 1_200_000u64;
    let unit_tree = bond(&secp, &xo(&arb1_sc), &xo(&arb1_c), &xo(&oracle), tip + 15_000);
    let unit_op = rt.rpc.fund(&unit_tree.script_pubkey(), unit_val).unwrap();
    let h0 = rt.mine(1);

    let cell = LatLng::new(13.6929, -89.2182).unwrap().to_cell(Resolution::Eight).to_string();
    let cid = hex::encode([0x64u8; 32]);
    let pre = "bb".repeat(32);
    let reg_sig = schnorr_sign(&caller_w, &case::registration_digest(&h32(&caller_sc), &tmpl, &funding_op.to_string()));
    let reg_bytes = wire::sign(
        &caller,
        h0,
        Msg::Registration {
            funding: funding_op.to_string(),
            funding_value: funding_sats,
            wallet_key: h32(&caller_w),
            scoped_key: h32(&caller_sc),
            oracle_key: h32(&oracle),
            attest_key: h32(&attest),
            fallback_height: fb,
            template: tmpl.clone(),
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let oracle_id = case::pool_id(&h32(&oracle), &h32(&attest));
    let alert_env = env_at(
        &caller,
        h0,
        Msg::Alert {
            case_id: cid.clone(),
            cell,
            registration: wire::b64(&reg_bytes),
            template: tmpl.clone(),
            pre_trigger: pre,
            place: String::new(),
            sent_ms: 1,
        },
    );
    let alerted = Alerted::check(&alert_env.sender, &alert_env.msg, |op| rt.rpc.output(op), &oracle_id).unwrap();

    let nonces = vec![
        hex::encode(kp(150).public_key().serialize()),
        hex::encode(kp(151).public_key().serialize()),
        hex::encode(kp(152).public_key().serialize()),
    ];
    let roster_prelim = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: vec![h32(&r0), h32(&r1)],
        musig_keys: vec![
            hex::encode(r0_m.public_key().serialize()),
            hex::encode(r1_m.public_key().serialize()),
        ],
        payout_spks: vec![p2tr_spk(&r0).to_hex_string(), p2tr_spk(&r1).to_hex_string()],
        oracle_nonces: nonces,
        refund_height: h0 + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
        caller_musig: hex::encode(caller_m.public_key().serialize()),
        dropped_releases: vec![],
    };
    let mut rostered = Rostered::from_msg(&roster_prelim).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();
    let r0_bond = Bond::single(unit_op, unit_val, xo(&r0_sc), xo(&r0_c), tip + 15_000, p2tr_spk(&r0));
    let r1_bond = Bond::single(unit_op, unit_val, xo(&r1_sc), xo(&r1_c), tip + 15_000, p2tr_spk(&r1));
    let _ = (r0_bond, r1_bond, r0_sc, r0_c, r1_sc, r1_c);

    // Original panel ruling: both Documentation -> [200_000, 200_000] from Reward;
    // Pay-only overturn: r0 Intervention, r1 Documentation -> [280_000 + 100_000 = 380_000, 120_000].
    let fv_orig = Ballot {
        acts: vec![
            Act { seat: 0, class: Class::Documentation, footage: None },
            Act { seat: 1, class: Class::Documentation, footage: None },
        ],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
    };
    let pay_over = Ballot {
        acts: vec![
            Act { seat: 0, class: Class::Intervention, footage: None },
            Act { seat: 1, class: Class::Documentation, footage: None },
        ],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
    };
    let fault_over = Ballot {
        acts: pay_over.acts.clone(),
        outcome_achieved: true,
        misuse: false,
        faults: vec![Fault { seat: 1, severity: Severity::Misconduct, harmed: None }],
        q4_faults: vec![],
    };

    let (seizure_tree, _) = arb::seizure_tree(
        &rostered.archivists,
        &xo(&oracle),
        &case::parties_key(&alerted, &rostered),
        &case::party_keys(&alerted, &rostered),
    )
    .unwrap();
    let seizure_spk = seizure_tree.script_pubkey();

    let arb1_entry_bond = Bond::single(entry_op, entry_val, xo(&arb1_sc), xo(&arb1_c), tip + 20_000, p2tr_spk(&arb1));
    let arb1_unit_bond = Bond::single(unit_op, unit_val, xo(&arb1_sc), xo(&arb1_c), tip + 15_000, p2tr_spk(&arb1));
    let arb1_unit_forfeits: Vec<String> = arb1_unit_bond
        .forfeit_digests(&xo(&oracle), 10_000, &seizure_spk, &seizure_spk, arb::max_step(0.0))
        .iter()
        .map(|d| hex::encode(schnorr_sign(&arb1_sc, d)))
        .collect();
    let (es_tx, es_d) = arb1_entry_bond.entry_seizure(&xo(&oracle), &[xo(&arch)]).unwrap();
    let _ = es_tx;
    let entry_pre = hex::encode(schnorr_sign(&arb1_sc, &es_d));

    let mut t1 = Tier::default();
    t1.committed = true;
    t1.seats = vec![h32(&arb1)];
    t1.reveals = vec![(h32(&arb1), fv_orig.clone())];
    t1.forfeits.insert(h32(&arb1), (arb1_unit_bond.clone(), arb1_unit_forfeits));

    let make_rev_tier = |reveals: Vec<(String, Ballot)>| {
        let mut t = Tier::default();
        t.review = true;
        t.fee_paid = true;
        t.committed = true;
        t.seats = reveals.iter().map(|x| x.0.clone()).collect();
        for (i, w) in t.seats.iter().enumerate() {
            t.offers.insert(w.clone(), Bond::single(entry_op, entry_val, xo(&arb1_sc), xo(&arb1_c), tip + 20_000, p2tr_spk(&kp((120 + i) as u8))));
        }
        t.reveals = reveals;
        t
    };

    let sched = ReviewSchedule { prelim: 0, stage1_full: 5, stage2: 5, stage3: 5 };
    let votes = |p: &str, n: usize, b: &Ballot| -> Vec<(String, Ballot)> {
        (0..n).map(|i| (format!("{p}-{i}"), b.clone())).collect()
    };
    // 1. Pay-only confirmed overturn: 12/15 change pay (0/15 change fault).
    let mut s1_r = votes("s1o", 4, &pay_over);
    s1_r.push(("s1k-0".into(), fv_orig.clone()));
    let mut s2_r = votes("s2o", 4, &pay_over);
    s2_r.push(("s2k-0".into(), fv_orig.clone()));
    let mut s3_r = votes("s3o", 4, &pay_over);
    s3_r.push(("s3k-0".into(), fv_orig.clone()));

    let t101 = make_rev_tier(s1_r);
    let t102 = make_rev_tier(s2_r);
    let t103 = make_rev_tier(s3_r);
    let pay_outcome = evaluate_staged_review(
        &fv_orig,
        sched,
        None,
        [
            &Some(StageVotes { fee_paid: true, committed: true, reveals: t101.reveals.clone() }),
            &Some(StageVotes { fee_paid: true, committed: true, reveals: t102.reveals.clone() }),
            &Some(StageVotes { fee_paid: true, committed: true, reveals: t103.reveals.clone() }),
        ],
        true,
        20,
    );

    let mut rp = Replay {
        case: cid,
        base_fee: 10_000,
        oracle: xo(&oracle),
        archivists: vec![h32(&arch)],
        parties_key: case::parties_key(&alerted, &rostered),
        party_keys: case::party_keys(&alerted, &rostered),
        parties: vec![
            (h32(&caller), None),
            (h32(&r0), Some(p2tr_spk(&r0))),
            (h32(&r1), Some(p2tr_spk(&r1))),
        ],
        tiers: BTreeMap::from([(1, t1)]),
        reviews: BTreeMap::from([(REVIEW_BASE + 1, t101), (REVIEW_BASE + 2, t102), (REVIEW_BASE + 3, t103)]),
        convener: None,
        review: pay_outcome.state.clone(),
        review_outcome: Some(pay_outcome),
        entries: HashMap::from([(h32(&arb1), (arb1_entry_bond.clone(), entry_pre.clone(), vec![xo(&arch)]))]),
        prior_overturns: HashMap::from([(h32(&arb1), 1)]), // repeat offender!
        flagger: Some(h32(&flagger)),
        loser_pays: HashMap::new(),
        caller_spk: Some(p2tr_spk(&caller)),
        seat_accepts: HashMap::new(),
        seat_releases: HashMap::new(),
        roster_height: Some(h0),
        pots,
        template: tmpl,
        loser_fee: 10_000,
        seats_n: 2,
        attending_settled: false,
        ballots: HashMap::new(),
        released: vec![],
        review_pool: 20,
        bond_oracles: HashMap::new(),
        loser_pays_alts: HashMap::new(),
        entry_alts: HashMap::new(),
    };
    rp.reviews.get_mut(&(REVIEW_BASE + 1)).unwrap().offers.insert(h32(&flagger), Bond::single(entry_op, entry_val, xo(&arb1_sc), xo(&arb1_c), tip + 20_000, p2tr_spk(&flagger)));

    // Check pay-only invariants:
    // - review_strong() MUST be false, even with prior_overturns == 1 -> NO entry_seizures!
    assert!(!rp.review_strong(), "pay-only overturn must not trigger review_strong");
    assert!(rp.entry_seizures(&alerted, &rostered).is_empty(), "pay-only overturn must not expel repeat offender");
    // - Unpaid sampled duty: zero 3x per-reviewer bonus; flagger gets 4 * paid = 4 * 150,000 = 600,000!
    assert_eq!(rp.flagger_due(), 4 * 15 * 10_000);
    let rev_pens = rp.review_inputs(&alerted, &rostered);
    let (rdist, _) = rp.review_distribution(&alerted, &rostered, &rev_pens).expect("review_distribution");
    let flagger_paid: u64 = rdist.output.iter().filter(|o| o.script_pubkey == p2tr_spk(&flagger)).map(|o| o.value.to_sat()).sum();
    let r0_restitution: u64 = rdist.output.iter().filter(|o| o.script_pubkey == p2tr_spk(&r0)).map(|o| o.value.to_sat()).sum();
    // Original panel (decide_panel 10-bucket grid for k=2):
    //   fv_orig (both Documentation -> no Intervener): r0 gets 50% Bounty = 50,000, Reward = 0 -> 50,000.
    //   pay_over (r0 Intervention 70%): r0 gets 70% * 400,000 + 70% * 100,000 = 350,000 -> diff = 300,000.
    // + flagger_due (600,000) + RETENTION_SATS (200,000) = 1,100,000 <= 1,200,000 unit bond!
    assert_eq!(r0_restitution, 300_000, "r0 gets exact restitution difference from pay-only overturn");
    assert_eq!(flagger_paid, 600_000, "flagger receives paid + 3x paid on confirmed flagged review");
    // Reviewers in t102/t103 get 0 bonus (unpaid duty)!
    assert!(!rdist.output.iter().any(|o| o.script_pubkey == p2tr_spk(&kp(120))), "sampled reviewers earn no 3x bonus");

    // 2. Fault overturn at >= 80% (12/15) -> review_strong == true & entry_seizures seizes + moves on regtest!
    let f_s1 = StageVotes { fee_paid: true, committed: true, reveals: votes("f1", 4, &fault_over) };
    let f_s2 = StageVotes { fee_paid: true, committed: true, reveals: votes("f2", 4, &fault_over) };
    let f_s3 = StageVotes { fee_paid: true, committed: true, reveals: votes("f3", 4, &fault_over) };
    let fault_outcome = evaluate_staged_review(&fv_orig, sched, None, [&Some(f_s1), &Some(f_s2), &Some(f_s3)], true, 20);
    assert!(fault_outcome.fault_strong);
    rp.review = fault_outcome.state.clone();
    rp.review_outcome = Some(fault_outcome);
    assert!(rp.review_strong());

    let es = rp.entry_seizures(&alerted, &rostered);
    assert_eq!(es.len(), 1, "80%+ fault overturn must expel repeat offender");
    let (_, bond_s, pre_s, mut seizure_tx, d1, mut mv_tx, d2, _, _) = es.into_iter().next().unwrap();
    let osig1 = schnorr_sign(&oracle, &d1);
    assert!(bond_s.witness_from_pre(&xo(&oracle), &mut seizure_tx, &pre_s, &osig1));
    rt.rpc.package(&seizure_tx).expect("broadcast entry bond seizure");
    rt.mine(1);

    // Move seized entry bond from holding_tree into case seizure_spk on regtest
    let osig2 = schnorr_sign(&oracle, &d2);
    let arch_sig2 = schnorr_sign(&arch, &d2).to_vec();
    arb::holding_witness(
        &xo(&oracle),
        &[xo(&arch)],
        &xo(&arb1_c),
        &mut mv_tx,
        &osig2,
        &[(xo(&arch), arch_sig2)].into_iter().collect(),
    )
    .expect("holding_witness");
    let mv_txid = rt.rpc.package(&mv_tx).expect("broadcast holding_move tx");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&mv_txid.to_string()).is_some());
    assert_eq!(rt.rpc.received(&seizure_spk), entry_val, "full seized entry bond moved to case seizure");
    let _ = &entry_pre;
}
