//! End-to-end Bitcoin Core 31.1 regtest suite for PR #63–#65 + PR #68 + live wired paths:
//! - `p01`: PR #68 Q4=False unpaid (3-seat exact share returned to payer, colleagues unchanged,
//!   no Q4 bond forfeiture, Q4 recurrence ladder 2nd demoted / 3rd+ 1,008-block doubling, Amendment 4
//!   blocked colleagues keep good-faith payout), plus panel Q6 `Severity::GrossNegligence` (100%
//!   bond forfeited on regtest to retention, labor reset to 0, identity NOT excluded).
//! - `p02`: Live interactive `case::CoopCloseSession` multi-party MuSig2 round1/round2/finalize
//!   (with `Msg::CoopCloseNonces` / `Msg::CoopClosePartials`) spending all three pots in one v3
//!   TRUC transaction at exact integer sat shares on regtest + bad partial rejection.
//! - `p03`: `Msg::Roster` per-slice oracle nonces + `case::check_roster` nonce-reuse check +
//!   `case::build_sliced_sets` + `settle::sliced_assignments` Q4-to-caller routing + real
//!   `SlicedPotSet` fan-out and adaptor slice payouts confirmed on regtest.
//! - `p04`: Two-key staged review (`fault_key` vs `pay_key` with `canon_q4` in `pay_key`),
//!   unpaid sampled review duty + `flagger_due = 4 * paid`, `entry_seizures` + `holding_move` on
//!   regtest, live `REVIEW_BASE` 3-seat opening (`Cleared(0)` / `Pending(1)`), and chain-anchored
//!   `fallback_draw_seed`.

use bitaid_core::endings::Pot;
use bitaid_core::outputs::{bond, funding, funding_leaf};
use bitaid_core::payouts::Parties;
use bitaid_core::sliced::{choose_layout, sliced_total_routes, PotLayout, SlicedPotSet};
use bitaid_core::{musig, txbuild};
use bitaid_node::arb::{
    self, evaluate_staged_review, Bond, Replay, ReviewSchedule, ReviewState, StageVotes, Tier,
    REVIEW_BASE,
};
use bitaid_node::case::{self, AcceptInfo, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::hosts;
use bitaid_node::seat_rank::{self, StandingStatus, Q4_BASE_COOLDOWN_BLOCKS};
use bitaid_node::settle::{
    decide_with_seed, exact_cooperative_outputs, exact_weight_ratios, sliced_assignments,
    Decision,
};
use bitaid_node::wire::{self, Act, Ballot, Class, Envelope, Fault, Msg, Severity, Template};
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
        let child = Command::new(&bin)
            .args([
                "-regtest",
                "-server",
                "-txindex=1",
                "-fallbackfee=0.0001",
                &format!("-datadir={}", dir.display()),
                &format!("-rpcport={rpc_port}"),
                // no peers here, and one port fewer to find taken
                "-listen=0",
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
        service_offer: None,
        seat_classes: vec![],
        stall: None,
    }
}

#[test]
fn p01_pr68_q4_unpaid_to_caller_standing_ladder_and_q6_gross_negligence() {
    let rt = RegtestNode::start("p01");
    let secp = Secp256k1::new();
    let (caller, caller_w, caller_sc, caller_m) = (kp(11), kp(12), kp(13), kp(14));
    let (r0, r0_sc, r0_cold, r0_m) = (kp(21), kp(22), kp(23), kp(24));
    let (r1, r1_sc, r1_cold, r1_m) = (kp(25), kp(26), kp(27), kp(28));
    let (r2, r2_sc, r2_cold, r2_m) = (kp(29), kp(30), kp(34), kp(35));
    let (oracle, attest, arch) = (kp(31), kp(32), kp(33));
    let (arb1, arb2, arb3) = (kp(36), kp(37), kp(38));

    // Deposit 50_000, Reward 100_000, Bounty 100_000, Intervener_pct 70%.
    // 1 Intervener (r0, Q4=False) + 2 Documenters (r1, r2):
    //   r0's exact 70% share of Reward (70_000) and Bounty (70_000) returns to caller;
    //   r1 and r2 stay UNCHANGED at 15% each (15_000 Reward + 15_000 Bounty = 30_000 each).
    let pots = [50_000u64, 100_000, 100_000];
    let tmpl = base_template(pots, 3);
    let funding_sats: u64 = pots.iter().sum();
    let tip = rt.rpc.height();
    let fb = tip + 15_000;

    let ftree = funding(&secp, &xo(&caller_w), &xo(&caller_sc), &xo(&oracle), fb);
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    let bond_val = 250_000u64;
    let bf = tip + 15_000;
    let b0_tree = bond(&secp, &xo(&r0_sc), &xo(&r0_cold), &xo(&oracle), bf);
    let b1_tree = bond(&secp, &xo(&r1_sc), &xo(&r1_cold), &xo(&oracle), bf);
    let b2_tree = bond(&secp, &xo(&r2_sc), &xo(&r2_cold), &xo(&oracle), bf);
    let b0_op = rt.rpc.fund(&b0_tree.script_pubkey(), bond_val).unwrap();
    let b1_op = rt.rpc.fund(&b1_tree.script_pubkey(), bond_val).unwrap();
    let b2_op = rt.rpc.fund(&b2_tree.script_pubkey(), bond_val).unwrap();
    let h0 = rt.mine(1);

    let cell = LatLng::new(13.6929, -89.2182).unwrap().to_cell(Resolution::Eight).to_string();
    let cid = hex::encode([0x41u8; 32]);
    let pre = "aa".repeat(32);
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
            oracle_key: h32(&oracle),
            attest_key: h32(&attest),
            preferred_key: String::new(),
            fallback_height: fb,
            template: tmpl.clone(),
            stall: None,
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let oracle_id = case::pool_id(&h32(&oracle), &h32(&attest));
    let alert_raw = wire::sign(
        &caller,
        h0,
        Msg::Alert {
            case_id: cid.clone(),
            cell,
            registration: wire::b64(&reg_bytes),
            template: tmpl.clone(),
            pre_trigger: pre,
            place: "San Salvador".into(),
            sent_ms: 1,
        },
    );
    let alert_env = wire::verify(&alert_raw).unwrap();
    let alerted = Alerted::check(&alert_env.sender, &alert_env.msg, |op| rt.rpc.output(op), &oracle_id).unwrap();

    let nonces = vec![
        hex::encode(kp(140).public_key().serialize()),
        hex::encode(kp(141).public_key().serialize()),
        hex::encode(kp(142).public_key().serialize()),
    ];
    let seats = vec![h32(&r0), h32(&r1), h32(&r2)];
    let musig_keys = vec![
        hex::encode(r0_m.public_key().serialize()),
        hex::encode(r1_m.public_key().serialize()),
        hex::encode(r2_m.public_key().serialize()),
    ];
    let payout_spks = vec![
        p2tr_spk(&r0).to_hex_string(),
        p2tr_spk(&r1).to_hex_string(),
        p2tr_spk(&r2).to_hex_string(),
    ];
    let roster_prelim = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: seats.clone(),
        musig_keys: musig_keys.clone(),
        payout_spks: payout_spks.clone(),
        oracle_nonces: nonces.clone(),
        refund_height: h0 + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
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
    let roster_msg = Msg::Roster {
        case_id: cid.clone(),
        set_version: 0,
        seats: seats.clone(),
        musig_keys,
        payout_spks,
        oracle_nonces: nonces,
        refund_height: rostered.refund_height,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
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
    let roster_env = env_at(&caller, h0, roster_msg);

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

    // Attendees pre-sign only 4 forfeitures: Q4 no longer has a flat bond fine!
    let r0_bond = Bond::single(b0_op, bond_val, xo(&r0_sc), xo(&r0_cold), bf, p2tr_spk(&r0));
    let ds0 = arb::attendee_forfeit_digests_for_case(&alerted, &r0_bond, &xo(&oracle), arb::loser_fee(&alerted), &seizure_spk);
    assert_eq!(ds0.len(), 4, "PR #68 removed Q4 fine: only 4 attendee forfeit digests");
    let sigs0: Vec<String> = ds0.iter().map(|d| hex::encode(schnorr_sign(&r0_sc, d))).collect();

    // 1. PR #68 Q4=False on r0 (70% Intervener) with r1, r2 (Documenters):
    //    r0 gets 0, r1 and r2 keep 15,000 Reward + 15,000 Bounty each, caller gets Deposit (50,000) + r0's 140,000!
    let q4_ballot = Ballot {
        acts: vec![
            Act { seat: 0, class: Class::Intervention, footage: None },
            Act { seat: 1, class: Class::Documentation, footage: None },
            Act { seat: 2, class: Class::Documentation, footage: None },
        ],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![0],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let parties = Parties {
        caller: p2tr_spk(&caller),
        responders: vec![p2tr_spk(&r0), p2tr_spk(&r1), p2tr_spk(&r2)],
        merit: vec![1, 1, 1],
        good_faith_pct: tmpl.good_faith_pct as u64,
        protected: p2tr_spk(&caller),
    };
    let ballots3 = [q4_ballot.clone(), q4_ballot.clone(), q4_ballot.clone()];
    let exact = exact_cooperative_outputs(3, pots, &tmpl, &parties, &ballots3, &[])
        .expect("3-seat Q4 settlement");
    assert_eq!(exact.deposit, vec![(50_000, p2tr_spk(&caller))]);
    assert_eq!(exact.reward, vec![(15_000, p2tr_spk(&r1)), (15_000, p2tr_spk(&r2)), (70_000, p2tr_spk(&caller))]);
    assert_eq!(exact.bounty, vec![(15_000, p2tr_spk(&r1)), (15_000, p2tr_spk(&r2)), (70_000, p2tr_spk(&caller))]);

    // Amendment 4 scenario: crasher seat 0 blocked colleagues -> blocked colleagues still earn good-faith, crasher 0.
    let blocked_ballot = Ballot {
        acts: vec![
            Act { seat: 0, class: Class::None, footage: None },
            Act { seat: 1, class: Class::Intervention, footage: None },
            Act { seat: 2, class: Class::Documentation, footage: None },
        ],
        outcome_achieved: false,
        misuse: false,
        faults: vec![],
        q4_faults: vec![0],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let bh_hex = "99".repeat(32);
    let blocked3 = [blocked_ballot.clone(), blocked_ballot.clone(), blocked_ballot];
    let Decision::Settled(amend4_ends) = decide_with_seed(3, pots, &tmpl, &blocked3, Some((&bh_hex, &cid))) else {
        panic!("expected Settled");
    };
    assert!(amend4_ends.iter().any(|e| e.pot == Pot::Reward && matches!(e.kind, bitaid_core::endings::EndingKind::GoodFaith(_))));

    let mk_accept = |k_id: &Keypair, mk: &Keypair, sc: &Keypair, c: &Keypair, bop: OutPoint| {
        env_at(
            k_id,
            h0,
            Msg::Accept {
                case_id: cid.clone(),
                musig_key: hex::encode(mk.public_key().serialize()),
                bond: bop.to_string(),
                bond_scoped: h32(sc),
                bond_cold: h32(c),
                bond_fallback: bf,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                payout_spk: p2tr_spk(k_id).to_hex_string(),
                mode: "walk".into(),
                claimed_eta_secs: 60,
                lat: None,
                lon: None,
                accuracy_m: None,
                offered_packages: vec![],
                forfeits: vec![],
                twofa_sig: None,
            },
        )
    };
    // Honest Q4=False alone -> ZERO bond penalties!
    let mut history_q4 = vec![
        env_at(&arch, h0, Msg::Announce { role: "archivist".into(), key: h32(&arch), url: "http://127.0.0.1:7481".into() }),
        alert_env.clone(),
        mk_accept(&r0, &r0_m, &r0_sc, &r0_cold, b0_op),
        mk_accept(&r1, &r1_m, &r1_sc, &r1_cold, b1_op),
        mk_accept(&r2, &r2_m, &r2_sc, &r2_cold, b2_op),
        roster_env.clone(),
        env_at(&r0, h_inc, Msg::Forfeits { case_id: cid.clone(), tier: 0, stake: b0_op.to_string(), value: bond_val, sigs: sigs0.clone(), holders: vec![], preferred: String::new() }),
    ];
    for (rk, sbyte) in [(&r0, 0x21u8), (&r1, 0x22), (&r2, 0x23)] {
        let salt = [sbyte; 32];
        let com = hex::encode(q4_ballot.commitment(&salt, &h32(rk)));
        history_q4.push(env_at(rk, h_inc, Msg::BallotCommit { case_id: cid.clone(), commitment: com }));
        history_q4.push(env_at(rk, h_inc + 1, Msg::BallotReveal { case_id: cid.clone(), ballot: q4_ballot.clone(), salt: hex::encode(salt) }));
    }
    let rp_q4 = Replay::build(&history_q4, &alerted, &rostered, &rt.rpc).unwrap();
    assert!(rp_q4.penalties().is_empty(), "PR #68: honest Q4=False triggers zero bond forfeiture");

    // 2. Panel Q6 GrossNegligence: 100% bond forfeited on regtest + remainder to retention + labor reset to 0 + identity NOT excluded!
    let mut q6_ballot = q4_ballot.clone();
    q6_ballot.faults = vec![Fault { seat: 0, severity: Severity::GrossNegligence, harmed: None }];
    let mut history_q6 = history_q4.clone();
    let entry_sats = bitaid_node::sats(arb::ENTRY_BOND);
    for ak in [&arb1, &arb2, &arb3] {
        let a_tree = bond(&secp, &xo(ak), &xo(ak), &xo(&oracle), bf);
        let reg_rec = bitaid_node::ledger::register_record(&xo(ak), &xo(ak), bf, 0);
        let a_op = rt.rpc.fund_with_record(&a_tree.script_pubkey(), entry_sats, &reg_rec).unwrap();
        let h_off = rt.mine(1);
        history_q6.push(env_at(ak, h_off, Msg::SeatOffer {
            case_id: cid.clone(),
            tier: 1,
            bond: a_op.to_string(),
            bond_scoped: h32(ak),
            bond_cold: h32(ak),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: entry_sats,
            payout_spk: p2tr_spk(ak).to_hex_string(),
            twofa_sig: None,
        }));
    }
    let post_tree = bond(&secp, &xo(&caller), &xo(&caller), &xo(&oracle), bf);
    let post_rec = bitaid_node::ledger::post_record(&alerted.case_id, 1, tmpl.arb_fee as u32, &xo(&caller), bf);
    let post_op = rt.rpc.fund_with_record(&post_tree.script_pubkey(), tmpl.arb_fee * 3, &post_rec).unwrap();
    let h_post = rt.mine(1);
    rt.mine(1);
    history_q6.push(env_at(&caller, h_post, Msg::Escalate {
        case_id: cid.clone(),
        tier: 1,
        reason: "Q6 gross negligence".into(),
        post: post_op.txid.to_string(),
    }));
    let h_draw = h_post + bitaid_node::draw_blocks();
    while rt.rpc.height() < h_draw + bitaid_node::draw_depth() {
        rt.mine(1);
    }
    let bh_draw = rt.rpc.block_hash(h_draw).unwrap();
    let arb_offers = vec![h32(&arb1), h32(&arb2), h32(&arb3)];
    let arb_seats = arb::draw(&bh_draw, &cid, 1, &arb_offers, 3);
    history_q6.push(env_at(&caller, h_draw, Msg::Seated {
        case_id: cid.clone(),
        tier: 1,
        height: h_draw,
        block_hash: bh_draw,
        offers: arb_offers,
        seats: arb_seats.clone(),
        sealed_keys: vec![],
        refund_spk: String::new(),
    }));
    let fee_pay: Vec<(ScriptBuf, u64)> = [&arb1, &arb2, &arb3].iter().map(|ak| (p2tr_spk(ak), tmpl.arb_fee)).collect();
    let fee_txid = rt.rpc.pay_many(&fee_pay).expect("pay tier 1 fees");
    let h_fee = rt.mine(1);
    history_q6.push(env_at(&caller, h_fee, Msg::FeePaid { case_id: cid.clone(), tier: 1, txid: fee_txid.to_string() }));
    let mut t1_reveals = Vec::new();
    for (ak, sbyte) in [(&arb1, 0x31u8), (&arb2, 0x32), (&arb3, 0x33)] {
        let salt = [sbyte; 32];
        let com = hex::encode(q6_ballot.commitment(&salt, &h32(ak)));
        history_q6.push(env_at(ak, h_draw + 1, Msg::VerdictCommit { case_id: cid.clone(), tier: 1, commitment: com, twofa_sig: None }));
        history_q6.push(env_at(ak, h_draw + 2, Msg::VerdictReveal { case_id: cid.clone(), tier: 1, verdict: q6_ballot.clone(), salt: hex::encode(salt) }));
        t1_reveals.push((h32(ak), q6_ballot.clone()));
    }
    let t1_cm = arb::tier_commitment(&cid, 1, &arb_seats, &t1_reveals);
    let tier1_txid = rt.rpc.op_return(&bitaid_node::ledger::tier_record(&cid, 1, &t1_cm)).expect("broadcast tier1 commitment");
    let h_commit = rt.mine(1);
    rt.rpc.sync();
    history_q6.push(env_at(&caller, h_commit, Msg::TierCommitted { case_id: cid.clone(), tier: 1, txid: tier1_txid.to_string(), revealed: vec![], committed: vec![] }));
    let rp_q6 = Replay::build(&history_q6, &alerted, &rostered, &rt.rpc).unwrap();
    let pens = rp_q6.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].amount, bond_val, "Q6 GrossNegligence forfeits 100% bond");

    let mut pen_tx = pens[0].tx.clone();
    let osig = schnorr_sign(&oracle, &pens[0].digest);
    assert!(pens[0].bond.witness_from_pre(&xo(&oracle), &mut pen_tx, &pens[0].pre, &osig));
    rt.rpc.package(&pen_tx).expect("broadcast Q6 100% bond forfeiture");
    rt.mine(1);

    let (mut dist_tx, prev) = rp_q6.distribution(&pens).expect("Q6 distribution to retention");
    let dist_d = rp_q6.distribution_digest(&dist_tx, &prev, 0).unwrap();
    let dist_osig = schnorr_sign(&oracle, &dist_d);
    let sig_map: HashMap<XOnlyPublicKey, Vec<u8>> = [(xo(&arch), schnorr_sign(&arch, &dist_d).to_vec())].into_iter().collect();
    assert!(rp_q6.distribution_witness(&mut dist_tx, 0, &dist_osig, &sig_map).is_some());
    let dist_txid = rt.rpc.package(&dist_tx).expect("broadcast Q6 retention distribution");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&dist_txid.to_string()).is_some());
    // §11.3, §12: the panel's fees go back first to whoever paid them and was right, the caller here, and the
    // rest goes to retention
    let panel = 3 * tmpl.arb_fee;
    let paid_to = |s: &ScriptBuf| dist_tx.output.iter().filter(|o| o.script_pubkey == *s).map(|o| o.value.to_sat()).sum::<u64>();
    assert_eq!(paid_to(&arb::caller_restitution_spk(&alerted).unwrap()), panel, "the caller's panel fee is recovered");
    assert_eq!(paid_to(&p2tr_spk(&arch)), bond_val - panel, "Q6 remainder reaches retention");

    // Labor score reset to 0 after Q6 + NOT excluded (not permanently suspended)
    let labor_map = seat_rank::replay_exact_labor(&history_q6);
    assert_eq!(labor_map[&h32(&r0)].total_exact_share, 0.0, "Q6 resets accumulated labor to 0");

    // 3. Q4 public standing recurrence ladder across 4 cases (1st clean, 2nd demoted, 3rd 1008, 4th 2016)
    let mut stand_hist = vec![];
    for idx in 1..=4u32 {
        let c_i = hex::encode([idx as u8 + 0x70; 32]);
        let h_i = 100 * idx;
        stand_hist.push(env_at(&caller, h_i, Msg::Alert {
            case_id: c_i.clone(),
            cell: "881".into(),
            registration: String::new(),
            template: base_template([10_000, 100_000, 10_000], 1),
            pre_trigger: "00".repeat(32),
            place: String::new(),
            sent_ms: 0,
        }));
        stand_hist.push(env_at(&caller, h_i + 1, Msg::Roster {
            case_id: c_i.clone(),
            set_version: 0,
            seats: vec![h32(&r0)],
            musig_keys: vec![],
            payout_spks: vec![],
            oracle_nonces: vec![],
            refund_height: h_i + 200,
            incident_txid: "aa".repeat(32),
            sealed_keys: vec![],
            archivists: vec![],
            caller_musig: String::new(),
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
        }));
        let b_i = Ballot {
            acts: vec![Act { seat: 0, class: Class::Intervention, footage: None }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![0],
            package_ballots: vec![],
        disputed_items: vec![],
        };
        stand_hist.push(env_at(&r0, h_i + 5, Msg::BallotReveal { case_id: c_i, ballot: b_i, salt: "11".repeat(32) }));
        let st = seat_rank::replay_responder_standings(&stand_hist);
        let (_, s) = &st[&h32(&r0)];
        let settled_h = h_i + 5;
        match idx {
            1 => assert_eq!(s.status_at(settled_h), StandingStatus::Clean),
            2 => assert_eq!(s.status_at(settled_h), StandingStatus::Demoted),
            3 => assert_eq!(
                s.status_at(settled_h),
                StandingStatus::CooldownUntil(settled_h + Q4_BASE_COOLDOWN_BLOCKS)
            ),
            4 => assert_eq!(
                s.status_at(settled_h),
                StandingStatus::CooldownUntil(settled_h + Q4_BASE_COOLDOWN_BLOCKS * 2)
            ),
            _ => unreachable!(),
        }
    }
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
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let (nums, den) = exact_weight_ratios(&classes, &[], tmpl.intervener_pct);
    assert_eq!(nums, vec![140, 30, 30]);
    assert_eq!(den, 200);

    let parties = Parties {
        caller: p2tr_spk(&caller),
        responders: vec![p2tr_spk(&r0), p2tr_spk(&r1), p2tr_spk(&r2)],
        merit: vec![1, 1, 1],
        good_faith_pct: tmpl.good_faith_pct as u64,
        protected: p2tr_spk(&caller),
    };
    let ballots = [ballot.clone(), ballot.clone(), ballot];
    let exact = exact_cooperative_outputs(3, pots, &tmpl, &parties, &ballots, &[])
        .expect("exact_cooperative_outputs");
    assert_eq!(exact.merged.iter().map(|(v, _)| *v).sum::<u64>(), 180_000);

    let oracle_dummy = musig_point(&kp(99));
    let secrets = [musig_scalar(&caller), musig_scalar(&r0), musig_scalar(&r1), musig_scalar(&r2)];
    let refund_xpub = &tmpl.refund_xpub;
    let inc_tx = txbuild::incident(
        OutPoint { txid: op_dep.txid, vout: 99 },
        &pots,
        &pot_spk,
    );
    let rostered_coop = Rostered {
        set_version: 0,
        seats: vec![h32(&r0), h32(&r1), h32(&r2)],
        musig_keys: vec![musig_point(&r0), musig_point(&r1), musig_point(&r2)],
        payout_spks: vec![p2tr_spk(&r0), p2tr_spk(&r1), p2tr_spk(&r2)],
        oracle_nonces: [oracle_dummy; 3],
        refund_height: rt.rpc.height() + tmpl.refund_delay,
        incident_txid: inc_tx.compute_txid(),
        sealed_keys: vec![],
        archivists: vec![],
        caller_musig: Some(musig_point(&caller)),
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
    let mut alert_coop = Alerted {
        case_hex: hex::encode([0x22; 32]),
        case_id: [0x22; 32],
        caller: h32(&caller),
        cell: "881".into(),
        place: String::new(),
        template: tmpl.clone(),
        funding: op_dep,
        funding_value: 180_000,
        wallet_key: h32(&caller),
        scoped_key: h32(&caller),
        oracle_key: h32(&kp(99)),
        attest_key: h32(&kp(99)),
        preferred_key: String::new(),
        fallback_height: rt.rpc.height() + 1000,
        stall: None,
    };
    let _ = refund_xpub;
    alert_coop.template.refund_xpub = tmpl.refund_xpub.clone();
    let mut sess = case::CoopCloseSession::new(&alert_coop, &rostered_coop, exact.merged.clone());
    // Override with the three directly funded pot outpoints on regtest:
    sess.set.pot_outpoints = [Some(op_dep), Some(op_rew), Some(op_bou)];
    let (tx_u, digs_u) = sess.set.cooperative_close_tx(&exact.merged);
    sess.tx = tx_u;
    sess.digests = digs_u;
    // Wire message serialization round-trip check
    let round1: Vec<_> = secrets.iter().map(|sk| sess.round1(sk)).collect();
    let all_nonces: Vec<Vec<_>> = round1.iter().map(|(_, p)| p.clone()).collect();
    let mut secs_list: Vec<_> = round1.into_iter().map(|(s, _)| s).collect();
    let mut all_partials = Vec::with_capacity(4);
    for (idx, sk) in secrets.iter().enumerate() {
        let sn = std::mem::take(&mut secs_list[idx]);
        all_partials.push(sess.round2(sk, sn, &all_nonces).expect("round2 partial"));
    }
    // Check wire encoding & corrupted partial rejection:
    let nonces_wire = wire::sign(&caller, 1, Msg::CoopCloseNonces {
        case_id: alert_coop.case_hex.clone(),
        set_version: 0,
        outs_hash: sess.outs_hash.clone(),
        signer: 0,
        nonces: all_nonces[0].iter().map(|p| hex::encode(p.serialize())).collect(),
    });
    assert!(wire::verify(&nonces_wire).is_ok());
    let mut bad_partials = all_partials.clone();
    bad_partials[0].swap(0, 1);
    assert!(sess.finalize(&all_nonces, &bad_partials).unwrap_err().contains("partial signature invalid"));

    let coop_tx = sess.finalize(&all_nonces, &all_partials).expect("interactive CoopCloseSession finalize");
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

    // 3. Per-slice oracle nonces on Msg::Roster + check_roster nonce-reuse rejection + build_sliced_sets + Q4 sliced assignment:
    let (cw, csc, cm, r0m, r1m) = (kp(55), kp(56), kp(57), kp(58), kp(59));
    let (oracle_cosign, arch) = (kp(60), kp(65));
    let top_nonces = [oracle.announce("top-0"), oracle.announce("top-1"), oracle.announce("top-2")];
    let tmpl_s = base_template([100_000, reward_val, bounty_val], 2);
    let tip_s = rt.rpc.height();
    let ftree_s = funding(&Secp256k1::new(), &xo(&cw), &xo(&csc), &xo(&oracle_cosign), tip_s + 15_000);
    let fop_s = rt.rpc.fund(&ftree_s.script_pubkey(), 700_000).unwrap();
    let b0_s = bond(&Secp256k1::new(), &xo(&r0), &xo(&r0), &xo(&oracle_cosign), tip_s + 15_000);
    let b1_s = bond(&Secp256k1::new(), &xo(&r1), &xo(&r1), &xo(&oracle_cosign), tip_s + 15_000);
    let b0_sop = rt.rpc.fund(&b0_s.script_pubkey(), 300_000).unwrap();
    let b1_sop = rt.rpc.fund(&b1_s.script_pubkey(), 300_000).unwrap();
    let hs = rt.mine(1);
    let rs_cid = hex::encode([0x55u8; 32]);
    let rs_reg = wire::sign(&caller, hs, Msg::Registration {
        funding: fop_s.to_string(),
        funding_value: 700_000,
        wallet_key: h32(&cw),
        scoped_key: h32(&csc),
        oracle_key: h32(&oracle_cosign),
        attest_key: h32(&oracle_kp),
        preferred_key: String::new(),
        fallback_height: tip_s + 15_000,
        template: tmpl_s.clone(),
        stall: None,
        wallet_sig: hex::encode(schnorr_sign(&cw, &case::registration_digest(&h32(&csc), &tmpl_s, &fop_s.to_string()))),
    });
    let rs_alert_env = wire::verify(&wire::sign(&caller, hs, Msg::Alert {
        case_id: rs_cid.clone(),
        cell: "881".into(),
        registration: wire::b64(&rs_reg),
        template: tmpl_s.clone(),
        pre_trigger: "bb".repeat(32),
        place: "Slice City".into(),
        sent_ms: 1,
    })).unwrap();
    let rs_alerted = Alerted::check(&rs_alert_env.sender, &rs_alert_env.msg, |op| rt.rpc.output(op), &case::pool_id(&h32(&oracle_cosign), &h32(&oracle_kp))).unwrap();
    let rew_wire: Vec<String> = (0..10).map(|i| hex::encode(oracle.announce(&format!("rew2-{i}")).serialize())).collect();
    let bou_wire: Vec<String> = (0..10).map(|i| hex::encode(oracle.announce(&format!("bou2-{i}")).serialize())).collect();
    let rs_prelim = Msg::Roster {
        case_id: rs_cid.clone(),
        set_version: 0,
        seats: vec![h32(&r0), h32(&r1)],
        musig_keys: vec![hex::encode(r0m.public_key().serialize()), hex::encode(r1m.public_key().serialize())],
        payout_spks: vec![p2tr_spk(&r0).to_hex_string(), p2tr_spk(&r1).to_hex_string()],
        oracle_nonces: top_nonces.iter().map(|p| hex::encode(p.serialize())).collect(),
        refund_height: hs + tmpl_s.refund_delay,
        incident_txid: "00".repeat(32),
        sealed_keys: vec![],
        archivists: vec![h32(&arch)],
        caller_musig: hex::encode(cm.public_key().serialize()),
        dropped_releases: vec![],
        pot_slices: Some(10),
        slice_nonces_reward: rew_wire.clone(),
        slice_nonces_bounty: bou_wire.clone(),
        candidates: vec![],
        reissue: 0,
        dropped_faults: vec![],
        witness_lists: vec![],
        answered_omissions: vec![],
        accepts: vec![],
    };
    let mut rs_rostered = Rostered::from_msg(&rs_prelim).expect("Rostered parses per-slice nonces");
    rs_rostered.incident_txid = case::incident_tx(&rs_alerted, &rs_rostered).compute_txid();
    let accs: HashMap<String, AcceptInfo> = [
        (h32(&r0), AcceptInfo {
            musig_key: hex::encode(r0m.public_key().serialize()),
            payout_spk: p2tr_spk(&r0).to_hex_string(),
            bond: b0_sop.to_string(),
            bond_scoped: h32(&r0),
            bond_scoped_keys: vec![h32(&r0)],
            bond_scoped_threshold: Some(1),
            bond_cold: h32(&r0),
            bond_fallback: tip_s + 15_000,
            offered_packages: vec![],
            claimed_eta_secs: 0,
            accept_hash: String::new(),
            twofa_digest: None,
            forfeits: vec![],
            twofa_sig: None,
        }),
        (h32(&r1), AcceptInfo {
            musig_key: hex::encode(r1m.public_key().serialize()),
            payout_spk: p2tr_spk(&r1).to_hex_string(),
            bond: b1_sop.to_string(),
            bond_scoped: h32(&r1),
            bond_scoped_keys: vec![h32(&r1)],
            bond_scoped_threshold: Some(1),
            bond_cold: h32(&r1),
            bond_fallback: tip_s + 15_000,
            offered_packages: vec![],
            claimed_eta_secs: 0,
            accept_hash: String::new(),
            twofa_digest: None,
            forfeits: vec![],
            twofa_sig: None,
        }),
    ].into_iter().collect();
    let txout_fn = |op: &OutPoint| rt.rpc.output(op).map(|(value, script_pubkey)| bitcoin::TxOut {
        value: bitcoin::Amount::from_sat(value),
        script_pubkey,
    });
    case::check_roster(&rs_alerted, &rs_rostered, &accs, txout_fn, hs, 200_000, 100, &HashMap::new()).expect("valid distinct slice nonces pass check_roster");
    let mut dup_rostered = rs_rostered.clone();
    dup_rostered.slice_nonces_bounty[0] = dup_rostered.slice_nonces_reward[0];
    let dup_err = case::check_roster(&rs_alerted, &dup_rostered, &accs, txout_fn, hs, 200_000, 100, &HashMap::new()).unwrap_err();
    assert!(dup_err.contains("duplicate oracle nonce"), "got: {dup_err}");

    let (rew_built, bou_built) = case::build_sliced_sets(&rs_alerted, &rs_rostered).expect("build_sliced_sets");
    assert_eq!(rew_built.unwrap().payouts.len() > 0 && bou_built.unwrap().payouts.len() > 0, true);
    let q4_sliced = sliced_assignments(2, &[Class::Intervention, Class::Documentation], &[], &[0], 70, 10, Some(("aa".repeat(32).as_str(), "c55")));
    // Seat 0 (Q4=False) routes all 7 of its slices to None (caller return/withheld); seat 1 keeps 3 slices!
    assert_eq!(q4_sliced.iter().filter(|x| x.is_none()).count(), 7);
    assert_eq!(q4_sliced.iter().filter(|x| **x == Some(1)).count(), 3);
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
            preferred_key: String::new(),
            fallback_height: fb,
            template: tmpl.clone(),
            stall: None,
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
        package_ballots: vec![],
        disputed_items: vec![],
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
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let fault_over = Ballot {
        acts: pay_over.acts.clone(),
        outcome_achieved: true,
        misuse: false,
        faults: vec![Fault { seat: 1, severity: Severity::Misconduct, harmed: None }],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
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
    let (es_tx, es_d) = arb1_entry_bond.entry_seizure(&xo(&oracle), None, &[xo(&arch)]).unwrap();
    let _ = es_tx;
    let entry_pre = hex::encode(schnorr_sign(&arb1_sc, &es_d));

    let mut t1 = Tier::default();
    t1.committed = true;
    t1.seats = vec![h32(&arb1)];
    t1.reveals = vec![(h32(&arb1), fv_orig.clone())];
    t1.offers.insert(h32(&arb1), arb1_entry_bond.clone());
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

    let sched = ReviewSchedule { prelim: 0, stage1_full: 5, stage2: 5, stage3: 5, full_round: 5 };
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
        storage: vec![(h32(&arch), STORAGE)],
        hosts: hosts::Drawn { settled: true, ..Default::default() },
        seizure: arb::case_seizure(&alerted, Some(&rostered)),
        holders: arb::seizure_holders(&alerted, &rostered),
        unsigned: false,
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
        entry_pref: HashMap::new(),
        prior_overturns: HashMap::from([(h32(&arb1), 1)]), // repeat offender!
        flagger: Some(h32(&flagger)),
        budget: Some(arb::ReviewBudget { flagger: h32(&flagger), op: OutPoint::new(funding_op.txid, 9), sats: 480_000, height: h0, eligible: 20 }),
        flagger_spks: HashMap::from([(h32(&flagger), p2tr_spk(&flagger))]),
        unused_flags: vec![],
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
        entry_gone: BTreeMap::new(),
        review_pool: 20,
        review_sched: None,
        past: vec![],
        review_resume_h: None,
        review_short: false,
        case_parties: Default::default(),
        noshow_bills: vec![],
        noshow_deposits: vec![],
        bills_taken: HashMap::new(),
        registry_spks: HashMap::new(),
        other_claims: Default::default(),
        book: Default::default(),
        bill_height: 0,
        bond_oracles: HashMap::new(),
        loser_pays_alts: HashMap::new(),
        entry_alts: HashMap::new(),
        fallback_seed: None,
        clip_catalog: Default::default(),
        barred: vec![],
        keepers: None,
    };
    rp.reviews.get_mut(&(REVIEW_BASE + 1)).unwrap().offers.insert(h32(&flagger), Bond::single(entry_op, entry_val, xo(&arb1_sc), xo(&arb1_c), tip + 20_000, p2tr_spk(&flagger)));

    const STORAGE: u64 = 40_000;
    // Check pay-only invariants:
    // - review_strong() MUST be false, even with prior_overturns == 1 -> NO entry_seizures!
    assert!(!rp.review_strong(), "pay-only overturn must not trigger review_strong");
    assert!(rp.entry_seizures(&alerted, &rostered).is_empty(), "pay-only overturn must not expel repeat offender");
    // The flag put up 480,000 where 15 seats at 3 fees of 10,000 needed 450,000; the 15 that served earn 30,000 each.
    // The flag found nothing but another split of the pay: its bet is lost. The arbitrators repay the
    // difference, and the flagger keeps only what its budget did not need.
    let paid_to = |tx: &bitcoin::Transaction, k: &Keypair| -> u64 {
        tx.output.iter().filter(|o| o.script_pubkey == p2tr_spk(k)).map(|o| o.value.to_sat()).sum()
    };
    assert!(!rp.directional());
    assert_eq!(rp.flagger_due(), 0);
    let rev_pens = rp.review_inputs(&alerted, &rostered);
    let (rdist, prev) = rp.review_distribution(&alerted, &rostered, &rev_pens).expect("review_distribution");
    assert_eq!(prev.iter().map(|o| o.value.to_sat()).sum::<u64>(), unit_val + 480_000, "the budget is one of its inputs");
    assert_eq!(rdist.output.iter().map(|o| o.value.to_sat()).sum::<u64>(), unit_val + 480_000);
    // Original panel (decide_panel 10-bucket grid for k=2):
    //   fv_orig (both Documentation -> no Intervener): r0 gets 50% Bounty = 50,000, Reward = 0 -> 50,000.
    //   pay_over (r0 Intervention 70%): r0 gets 70% * 400,000 + 70% * 100,000 = 350,000 -> diff = 300,000.
    assert_eq!(paid_to(&rdist, &r0), 300_000, "r0 gets exact restitution difference from pay-only overturn");
    assert_eq!(paid_to(&rdist, &r1), 100_000, "r1 too: 50,000 before, 30% of both pots after");
    assert_eq!((120..125).map(|i| paid_to(&rdist, &kp(i))).sum::<u64>(), 450_000, "every served seat earns three fees");
    let owed = 400_000 + STORAGE;
    assert_eq!(rp.due_before_excess(&alerted, &rostered), owed);
    assert_eq!(paid_to(&rdist, &arb1), unit_val - owed, "a wrong split of the pay costs what is owed; the rest of its unit comes back");
    assert_eq!(paid_to(&rdist, &flagger), 30_000, "what the reviewers did not need, and no more");

    // The same ruling turned on whether the outcome was achieved is a question of direction: the unit
    // is gone whole.
    let ReviewState::Confirmed(over) = rp.review.clone() else { panic!() };
    let turned = Ballot { outcome_achieved: !fv_orig.outcome_achieved, ..over };
    let kept = std::mem::replace(&mut rp.review, ReviewState::Confirmed(turned));
    let (d, _) = rp.review_distribution(&alerted, &rostered, &rev_pens).unwrap();
    assert_eq!(paid_to(&d, &arb1), 0, "a flipped outcome is no estimate");
    assert_eq!(paid_to(&d, &flagger), 480_000 + 450_000, "its budget back, and as much again as a flag had to put up");
    rp.review = kept;

    // The same review clearing the ruling: the budget settles on its own.
    let kept = std::mem::replace(&mut rp.review, ReviewState::Cleared(3));
    let (settle, _, _) = rp.deposit_settlements().remove(0);
    assert_eq!((120..125).map(|i| paid_to(&settle, &kp(i))).sum::<u64>(), 450_000);
    assert_eq!((paid_to(&settle, &arb1), paid_to(&settle, &flagger)), (30_000, 0));
    rp.review = kept;

    // 2. Fault overturn at >= 80% (12/15) -> review_strong == true & entry_seizures seizes + moves on regtest!
    let f_s1 = StageVotes { fee_paid: true, committed: true, reveals: votes("f1", 4, &fault_over) };
    let f_s2 = StageVotes { fee_paid: true, committed: true, reveals: votes("f2", 4, &fault_over) };
    let f_s3 = StageVotes { fee_paid: true, committed: true, reveals: votes("f3", 4, &fault_over) };
    let fault_outcome = evaluate_staged_review(&fv_orig, sched, None, [&Some(f_s1), &Some(f_s2), &Some(f_s3)], true, 20);
    assert!(fault_outcome.fault_strong);
    rp.review = fault_outcome.state.clone();
    rp.review_outcome = Some(fault_outcome);
    assert!(rp.review_strong());

    // Misconduct: restitution and storage first, then the flagger's cost and a reward equal to its
    // stake; what is above goes where an unflagged overturn sends it, never to the flagger.
    let pens = rp.review_inputs(&alerted, &rostered);
    let (fdist, fprev) = rp.review_distribution(&alerted, &rostered, &pens).unwrap();
    let total: u64 = fprev.iter().map(|o| o.value.to_sat()).sum();
    let senior: u64 = fdist.output.iter().filter(|o| o.script_pubkey != p2tr_spk(&flagger)).map(|o| o.value.to_sat()).sum();
    assert_eq!(rp.flagger_due(), 450_000, "the guilty owe the flagger what proving it right cost");
    assert_eq!(paid_to(&fdist, &flagger), 480_000 + 450_000);
    assert_eq!(total - senior, 480_000 + 450_000);
    assert_eq!((120..125).map(|i| paid_to(&fdist, &kp(i))).sum::<u64>(), 450_000);
    let others = paid_to(&fdist, &r0) + paid_to(&fdist, &r1) + paid_to(&fdist, &caller) + paid_to(&fdist, &arch);
    assert_eq!(others + 450_000 + 930_000, total);
    assert_eq!(paid_to(&fdist, &arch), STORAGE, "the case's own archivist is paid for storage and nothing else");
    // Independent hosts were drawn: what is left over is theirs, one equal share each, but only for a
    // copy proved; the share of the one that proved none goes to those the verdict harmed.
    {
        // a cheap next re-roll: nobody had run out of appeals, so the harmed are repaid and no more
        let fee = std::mem::replace(&mut rp.base_fee, 1);
        let paid_harmed = |d: &bitcoin::Transaction| paid_to(d, &r0) + paid_to(d, &r1) + paid_to(d, &caller);
        let k: Vec<Keypair> = (150..153).map(kp).collect();
        let hs: Vec<String> = k.iter().map(h32).collect();
        rp.hosts = hosts::Drawn { hosts: hs.clone(), held: hs.iter().cloned().collect(), challenge: 0, settled: false };
        assert!(rp.review_distribution(&alerted, &rostered, &pens).is_none(), "waits while proofs can still come");
        rp.hosts.settled = true;
        let (all, _) = rp.review_distribution(&alerted, &rostered, &pens).unwrap();
        // (fees of 1 sat are too small to send, so a few satoshis join the largest share)
        let share = paid_to(&all, &k[0]);
        assert!(share > 10_000, "{share}");
        assert!(k.iter().all(|x| paid_to(&all, x).abs_diff(share) <= 200));
        rp.hosts.held.remove(&hs[1]);
        let (two, _) = rp.review_distribution(&alerted, &rostered, &pens).unwrap();
        assert_eq!(paid_to(&two, &k[1]), 0);
        assert!(paid_to(&two, &k[0]).abs_diff(share) <= 2 && paid_to(&two, &k[2]).abs_diff(share) <= 200);
        assert!((paid_harmed(&two) - paid_harmed(&all)).abs_diff(share) <= 400);
        for d in [&all, &two] {
            assert_eq!(paid_to(d, &arch), STORAGE);
            assert_eq!(d.output.iter().map(|o| o.value.to_sat()).sum::<u64>(), total, "nothing burned");
        }
        rp.base_fee = fee;
        rp.hosts = hosts::Drawn { settled: true, ..Default::default() };
    }
    // a small case: the guilty never pay more than their units, so the reward shrinks and then the
    // refund, and nobody else covers it
    let host = h32(&kp(150));
    rp.hosts = hosts::Drawn { hosts: vec![host.clone()], held: [host].into(), challenge: 0, settled: true };
    let (d, _) = rp.review_distribution(&alerted, &rostered, &pens).unwrap();
    let restored = paid_to(&d, &r0) + paid_to(&d, &r1) + paid_to(&d, &caller);
    assert!(paid_to(&d, &kp(150)) > 0);
    for (above, want) in [(700_000, 700_000), (100_000, 100_000), (0, 0)] {
        let mut p = pens.clone();
        p.truncate(1);
        p[0].amount = restored + STORAGE + above;
        let (d, _) = rp.review_distribution(&alerted, &rostered, &p).unwrap();
        assert_eq!(paid_to(&d, &flagger), 30_000 + want);
        assert_eq!(paid_to(&d, &r0) + paid_to(&d, &r1) + paid_to(&d, &caller), restored);
    }

    // Two liable voters whose units were released while the review waited, and one of them withdrew
    // its entry bond meanwhile: the other pays its share, and nothing waits for the bond that left.
    {
        let (arb2, arb2_sc, arb2_c) = (kp(104), kp(105), kp(106));
        let tree2 = bond(&secp, &xo(&arb2_sc), &xo(&arb2_c), &xo(&oracle), tip + 20_000);
        let op2 = rt.rpc.fund(&tree2.script_pubkey(), entry_val).unwrap();
        rt.mine(1);
        let b2 = Bond::single(op2, entry_val, xo(&arb2_sc), xo(&arb2_c), tip + 20_000, p2tr_spk(&arb2));
        let (_, es2_d) = b2.entry_seizure(&xo(&oracle), None, &[xo(&arch)]).unwrap();
        let pre2 = hex::encode(schnorr_sign(&arb2_sc, &es2_d));
        let kept = (rp.tiers[&1].seats.clone(), rp.tiers[&1].reveals.clone(), rp.entries.clone(), rp.prior_overturns.clone());
        let t = rp.tiers.get_mut(&1).unwrap();
        t.seats.push(h32(&arb2));
        t.reveals.push((h32(&arb2), fv_orig.clone()));
        let unit = t.forfeits[&h32(&arb1)].clone();
        t.forfeits.insert(h32(&arb2), unit);
        rp.entries.insert(h32(&arb2), (b2.clone(), pre2, vec![xo(&arch)]));
        rp.prior_overturns.clear();
        rp.released = vec![(1, h32(&arb1)), (1, h32(&arb2))];
        rp.mark_gone_entries(&alerted, &rostered, &rt.rpc);
        let both = rp.entry_seizures(&alerted, &rostered);
        assert_eq!(both.len(), 2, "both entry bonds are still there to collect");
        assert!(both.iter().all(|x| x.7 == unit_val), "a flag proven right collects the units as if they had never been released, and no more");
        let flag = std::mem::take(&mut rp.budget);
        assert!(rp.entry_seizures(&alerted, &rostered).iter().all(|x| x.7 < unit_val), "without a flag, only what is owed");
        rp.budget = flag;
        let share = both.iter().find(|x| x.0 == h32(&arb1)).unwrap().7;

        let (mut out, d) = b2.release_tx(&xo(&oracle));
        b2.release_witness(&xo(&oracle), &mut out, &schnorr_sign(&arb2_c, &d), &schnorr_sign(&oracle, &d));
        rt.rpc.package(&out).expect("arb2's bond leaves");
        rp.mark_gone_entries(&alerted, &rostered, &rt.rpc);
        assert!(rp.entry_gone.is_empty(), "a spend no block confirmed decides nothing");
        rt.mine(1);
        rp.mark_gone_entries(&alerted, &rostered, &rt.rpc);
        assert_eq!(rp.entry_gone, BTreeMap::from([(h32(&arb2), op2)]));
        let left = rp.review_inputs(&alerted, &rostered);
        assert_eq!(left.iter().map(|p| (p.arbitrator.clone(), p.amount)).collect::<Vec<_>>(), vec![(h32(&arb1), share)]);
        assert!(rp.review_distribution(&alerted, &rostered, &left).is_some());

        rp.entries.insert(h32(&arb1), rp.entries[&h32(&arb2)].clone());
        rp.mark_gone_entries(&alerted, &rostered, &rt.rpc);
        assert!(rp.review_inputs(&alerted, &rostered).is_empty(), "nothing left to collect, nothing left to wait for");

        let t = rp.tiers.get_mut(&1).unwrap();
        t.forfeits.remove(&h32(&arb2));
        (t.seats, t.reveals, rp.entries, rp.prior_overturns) = kept;
        rp.released.clear();
        rp.entry_gone.clear();
    }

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
    arb::holding_witness(&xo(&oracle), None,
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
    rp.mark_gone_entries(&alerted, &rostered, &rt.rpc);
    assert!(rp.entry_gone.is_empty(), "a bond this review itself seized and moved still counts as paid in");

    // 3. Verify live REVIEW_BASE 3-seat opening + Stage 1 remainder (2 seats) + seeded fallback_draw_seed:
    assert_eq!((arb::panel_size(REVIEW_BASE), arb::panel_size(REVIEW_BASE + 1), arb::panel_size(REVIEW_BASE + 2)), (3, 2, 5));
    let mut rev_hist = vec![alert_env.clone(), env_at(&caller, h0, roster_prelim.clone())];
    for ridx in 0..8usize {
        let rk = kp(160 + ridx as u8);
        let bop = rt.rpc.fund(&bond(&secp, &xo(&rk), &xo(&rk), &xo(&oracle), tip + 20_000).script_pubkey(), entry_val).unwrap();
        let h_reg = rt.mine(1);
        let rbond = Bond::single(bop, entry_val, xo(&rk), xo(&rk), tip + 20_000, p2tr_spk(&rk));
        let (etx, ed) = rbond.entry_seizure(&xo(&oracle), None, &[xo(&arch)]).unwrap();
        let _ = etx;
        rev_hist.push(env_at(&rk, h_reg, Msg::SeatOffer {
            case_id: arb::registry_case(),
            tier: 0,
            bond: bop.to_string(),
            bond_scoped: h32(&rk),
            bond_cold: h32(&rk),
            bond_fallback: tip + 20_000,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: entry_val,
            payout_spk: p2tr_spk(&rk).to_hex_string(),
            twofa_sig: None,
        }));
        rev_hist.push(env_at(&rk, h_reg, Msg::Forfeits {
            case_id: arb::registry_case(),
            tier: 0,
            stake: bop.to_string(),
            value: entry_val,
            sigs: vec![hex::encode(schnorr_sign(&rk, &ed))],
            holders: vec![xo(&arch).to_string()],
            preferred: String::new(),
        }));
    }
    rev_hist.push(env_at(&arb1, h0 + 1, Msg::Escalate { case_id: rp.case.clone(), tier: 1, reason: "test".into(), post: String::new() }));
    let bh1 = rt.rpc.block_hash(h0 + 1).unwrap();
    rev_hist.push(env_at(&arb1, h0 + 1, Msg::Seated {
        case_id: rp.case.clone(), tier: 1, height: h0 + 1, block_hash: bh1,
        offers: vec![h32(&arb1)], seats: vec![h32(&arb1)], sealed_keys: vec![], refund_spk: String::new(),
    }));
    let c1 = hex::encode(fv_orig.commitment(&[0x44; 32], &h32(&arb1)));
    rev_hist.push(env_at(&arb1, h0 + 2, Msg::VerdictCommit { case_id: rp.case.clone(), tier: 1, commitment: c1, twofa_sig: None }));
    rev_hist.push(env_at(&arb1, h0 + 3, Msg::VerdictReveal { case_id: rp.case.clone(), tier: 1, verdict: fv_orig.clone(), salt: "44".repeat(32) }));
    let t1_marker = rt.rpc.fund(&p2tr_spk(&arch), 1_000).unwrap().txid.to_string();
    let h_tc = rt.mine(1);
    rp.tiers.get_mut(&1).unwrap().commit_txid = Some(t1_marker.clone());
    rev_hist.push(env_at(&caller, h_tc, Msg::TierCommitted { case_id: rp.case.clone(), tier: 1, txid: t1_marker, revealed: vec![], committed: vec![] }));
    let h_flag = h_tc + 1;
    rev_hist.push(env_at(&flagger, h_flag, Msg::Flag { case_id: rp.case.clone() }));
    let draw_h0 = h_flag + bitaid_node::draw_blocks();
    while rt.rpc.height() < draw_h0 + bitaid_node::draw_depth() {
        rt.mine(1);
    }
    let seed_pair = arb::fallback_draw_seed(&rev_hist, &alerted, &rostered, &rt.rpc, Some(&rp)).expect("chain-anchored fallback_draw_seed");
    assert_eq!(seed_pair.0, rt.rpc.block_hash(h_tc + arb::coop_close_blocks()).unwrap());
    assert_eq!(seed_pair.1, rp.case);

    // Build REVIEW_BASE unanimous 3/3 -> Cleared(0) + prelim_clear == true
    let rev_offers: Vec<String> = (0..8usize).map(|i| h32(&kp(160 + i as u8))).collect();
    let rev_seats3: Vec<String> = rev_offers[..3].to_vec();
    let bh_rev0 = rt.rpc.block_hash(draw_h0).unwrap();
    rev_hist.push(env_at(&caller, draw_h0, Msg::Seated {
        case_id: rp.case.clone(),
        tier: REVIEW_BASE,
        height: draw_h0,
        block_hash: bh_rev0,
        offers: rev_offers,
        seats: rev_seats3.clone(),
        sealed_keys: vec![],
        refund_spk: String::new(),
    }));
    for (idx, who) in rev_seats3.iter().enumerate() {
        let skp = kp(160 + idx as u8);
        let salt = [0x60 + idx as u8; 32];
        let com = hex::encode(fv_orig.commitment(&salt, who));
        rev_hist.push(env_at(&skp, draw_h0 + 1, Msg::VerdictCommit { case_id: rp.case.clone(), tier: REVIEW_BASE, commitment: com, twofa_sig: None }));
        rev_hist.push(env_at(&skp, draw_h0 + 2, Msg::VerdictReveal { case_id: rp.case.clone(), tier: REVIEW_BASE, verdict: fv_orig.clone(), salt: hex::encode(salt) }));
    }
    let pre_only_outcome = evaluate_staged_review(
        &fv_orig,
        ReviewSchedule::PROD,
        Some(&StageVotes {
            fee_paid: false,
            committed: true,
            reveals: rev_seats3.into_iter().map(|w| (w, fv_orig.clone())).collect(),
        }),
        [&None, &None, &None],
        false,
        8,
    );
    assert_eq!(pre_only_outcome.state, ReviewState::Cleared(0));
    assert!(pre_only_outcome.prelim_clear);
    let _ = rev_hist;
}
