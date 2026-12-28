//! End-to-end Bitcoin Core 31.1 regtest suite for Spec PR #60 (re-lock inside the hold + 6 tightenings).
//!
//! Exercises real Taproot bond outputs (`bond_with`), real Schnorr signatures, real v3 TRUC + 0-sat
//! P2A packages (`Rpc::package` / `submitpackage`), real block confirmations, and chain-anchored
//! log resolution across all 10 scenarios required by PR #60.

use bitaid_core::outputs::{bond_leaf, funding, funding_leaf};
use bitaid_core::txbuild;
use bitaid_node::arb::{self, Bond, Replay};
use bitaid_node::case::{self, AcceptInfo, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::external_bond::{build_relock_tx, ExternalBondDescriptor};
use bitaid_node::relock::{
    attach_oracle_sig_to_relock_psbt, build_relock_psbt, complete_relock_witness,
    extract_cold_sig_from_relock_psbt, finalize_relock_psbt, prepare_relock_request,
    prepare_relock_request_with_preferred, sign_forfeit_leaf_digest, verify_relock_cosign,
    verify_relock_cosign_with_preferred, RelockChain,
};
use bitaid_node::wire::{
    self, Act, Ballot, Class, Envelope, Fault, Msg, RelockBondDesc, Severity, Template,
    WithdrawKind,
};
use bitaid_node::withdraw::{
    build_withdrawal_tx, psbt_from_base64, psbt_to_base64, verify_withdrawal_cosign,
};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{
    Amount, Network, OutPoint, PrivateKey, ScriptBuf, Sequence, Transaction, TxIn, Witness,
};
use serde_json::json;
use std::collections::HashMap;
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::time::{Duration, Instant};

struct RegtestNode {
    child: Child,
    dir: PathBuf,
    url: String,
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
            "bitaid-relock-{}-{}-{}",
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
            url,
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

    fn create_cold_wallet(&self, name: &str, desc_str: &str, cold_sk: &Keypair) -> Rpc {
        self.rpc
            .call("createwallet", json!([name, false, true]))
            .expect("create blank descriptor wallet");
        let wrpc = Rpc::new(&self.url, name);
        let cold_x = hex::encode(xo(cold_sk).serialize());
        let wif = PrivateKey::new(cold_sk.secret_key(), Network::Regtest).to_wif();
        let priv_desc = desc_str.replace(&format!("pk({cold_x})"), &format!("pk({wif})"));
        let info = wrpc
            .call("getdescriptorinfo", json!([priv_desc]))
            .expect("getdescriptorinfo");
        let checksum = info["checksum"]
            .as_str()
            .expect("descriptor checksum");
        let checked = format!("{priv_desc}#{checksum}");
        let imp = wrpc
            .wcall(
                "importdescriptors",
                json!([[{
                    "desc": checked,
                    "timestamp": 0,
                    "active": false,
                    "watchonly": false
                }]]),
            )
            .expect("importdescriptors");
        assert_eq!(imp[0]["success"], json!(true), "importdescriptors failed: {imp}");
        wrpc
    }
}

fn kp(seed: u8) -> Keypair {
    let secp = Secp256k1::new();
    let sk = SecretKey::from_slice(&[seed; 32]).unwrap();
    Keypair::from_secret_key(&secp, &sk)
}

fn xo(k: &Keypair) -> XOnlyPublicKey {
    k.x_only_public_key().0
}

fn h32(k: &Keypair) -> String {
    hex::encode(xo(k).serialize())
}

fn schnorr_sign(k: &Keypair, d: &[u8; 32]) -> [u8; 64] {
    sign_forfeit_leaf_digest(k, d)
}

fn p2tr_spk(k: &Keypair) -> ScriptBuf {
    let secp = Secp256k1::verification_only();
    ScriptBuf::new_p2tr(&secp, xo(k), None)
}

fn env_at(k: &Keypair, h: u32, msg: Msg) -> Envelope {
    let raw = wire::sign(k, h, msg);
    wire::verify(&raw).unwrap()
}

thread_local! {
    /// Set by a test (each runs on its own thread) to have every case drawn for review.
    static FORCE_REVIEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

fn test_template(refund_xpub: String) -> Template {
    Template {
        pots: [100_000, 100_000, 50_000],
        arb_fee: 10_000,
        intervener_pct: 70,
        good_faith_pct: 50,
        max_signers: 2,
        joining_window: 10,
        dispute_blocks: 6,
        commit_blocks: 6,
        reveal_blocks: 6,
        endpoint_blocks: 6,
        refund_delay: 200,
        review_delay: 2,
        review_pct: Some(if FORCE_REVIEW.with(|f| f.get()) { 100 } else { 0 }),
        min_labor_score: 0,
        stepdown_if_unfilled: true,
        refund_xpub,
        service_offer: None,
        seat_classes: vec![],
        stall: None,
    }
}

struct CaseFixture {
    case_id: String,
    alerted: Alerted,
    rostered: Rostered,
    seizure_spk: ScriptBuf,
    responder_bond_op: OutPoint,
    responder_bond: Bond,
    responder_desc: ExternalBondDescriptor,
    close_height: u32,
    history: Vec<Envelope>,
}

#[allow(clippy::too_many_arguments)]
fn setup_closed_responder_case(
    rt: &RegtestNode,
    case_seed: u8,
    caller_kp: &Keypair,
    resp_id_kp: &Keypair,
    resp_scoped_kp: &Keypair,
    resp_cold_kp: &Keypair,
    oracle_kp: &Keypair,
    attest_kp: &Keypair,
    arch_kp: &Keypair,
    existing_bond: Option<(OutPoint, ExternalBondDescriptor, u64)>,
    settle_loser_pays: bool,
    leave_open: bool,
) -> CaseFixture {
    let secp = Secp256k1::new();
    let case_id = hex::encode([case_seed; 32]);
    let caller_wallet_kp = kp(case_seed.wrapping_add(50));
    let caller_scoped_kp = kp(case_seed.wrapping_add(51));
    let caller_musig_kp = kp(case_seed.wrapping_add(52));
    let resp_musig_kp = kp(case_seed.wrapping_add(53));

    // Derive valid tpub for refund_xpub
    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string();
    let tmpl = test_template(refund_xpub);
    let funding_sats: u64 = tmpl.pots.iter().sum();
    let tip = rt.rpc.height();
    let fb = tip + 1_000;

    let ftree = funding(
        &secp,
        &xo(&caller_wallet_kp),
        &xo(&caller_scoped_kp),
        &xo(oracle_kp),
        fb,
    );
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    // Fund or reuse responder Taproot bond
    let bond_sats = 1_000_000u64;
    let (bond_op, bond_desc, val) = if let Some((op, desc, v)) = existing_bond {
        (op, desc, v)
    } else {
        let bf = tip + 800;
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![h32(resp_scoped_kp)],
            scoped_threshold: 1,
            cold_key: h32(resp_cold_kp),
            oracle_key: h32(oracle_kp),
            fallback_height: bf,
            sats: bond_sats,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), bond_sats).unwrap();
        (op, desc, bond_sats)
    };
    let h_funded = rt.mine(1);

    let reg_sig = schnorr_sign(
        &caller_wallet_kp,
        &case::registration_digest(&h32(&caller_scoped_kp), &tmpl, &funding_op.to_string()),
    );
    let reg_bytes = wire::sign(
        caller_kp,
        h_funded,
        Msg::Registration {
            funding: funding_op.to_string(),
            funding_value: funding_sats,
            wallet_key: h32(&caller_wallet_kp),
            scoped_key: h32(&caller_scoped_kp),
            oracle_key: h32(oracle_kp),
            attest_key: h32(attest_kp),
            preferred_key: String::new(),
            fallback_height: fb,
            template: tmpl.clone(),
            stall: None,
            wallet_sig: hex::encode(reg_sig),
        },
    );
    let alert_msg = Msg::Alert {
        case_id: case_id.clone(),
        cell: "881f1d4881fffff".into(),
        registration: wire::b64(&reg_bytes),
        template: tmpl.clone(),
        pre_trigger: hex::encode([0xabu8; 32]),
        place: String::new(),
        sent_ms: 0,
    };
    let oracle_id = case::pool_id(&h32(oracle_kp), &h32(attest_kp));
    let alerted = Alerted::check(&h32(caller_kp), &alert_msg, |op| rt.rpc.output(op), &oracle_id).unwrap();

    let resp_musig_hex = hex::encode(resp_musig_kp.public_key().serialize());
    let caller_musig_hex = hex::encode(caller_musig_kp.public_key().serialize());
    let payout_spk = p2tr_spk(resp_id_kp);
    let accept_msg = Msg::Accept {
        case_id: case_id.clone(),
        musig_key: resp_musig_hex.clone(),
        bond: bond_op.to_string(),
        bond_scoped: bond_desc.scoped_keys[0].clone(),
        bond_cold: bond_desc.cold_key.clone(),
        bond_fallback: bond_desc.fallback_height,
        bond_scoped_keys: vec![],
        bond_scoped_threshold: None,
        payout_spk: payout_spk.to_hex_string(),
        mode: "walk".into(),
        claimed_eta_secs: 60,
        lat: None,
        lon: None,
        accuracy_m: None,
        offered_packages: vec![],
        forfeits: vec![],
        twofa_sig: None,
    };

    let nonces = vec![
        hex::encode(kp(140).public_key().serialize()),
        hex::encode(kp(141).public_key().serialize()),
        hex::encode(kp(142).public_key().serialize()),
    ];
    let roster_msg_prelim = Msg::Roster {
        case_id: case_id.clone(),
        set_version: 0,
        seats: vec![h32(resp_id_kp)],
        musig_keys: vec![resp_musig_hex.clone()],
        payout_spks: vec![payout_spk.to_hex_string()],
        oracle_nonces: nonces.clone(),
        refund_height: h_funded + tmpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: vec![h32(arch_kp)],
        caller_musig: caller_musig_hex.clone(),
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
    let mut rostered = Rostered::from_msg(&roster_msg_prelim).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();
    let roster_msg = Msg::Roster {
        case_id: case_id.clone(),
        set_version: 0,
        seats: vec![h32(resp_id_kp)],
        musig_keys: vec![resp_musig_hex.clone()],
        payout_spks: vec![payout_spk.to_hex_string()],
        oracle_nonces: nonces,
        refund_height: h_funded + tmpl.refund_delay,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: vec![h32(arch_kp)],
        caller_musig: caller_musig_hex.clone(),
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

    // Spend funding into incident tx on regtest!
    let mut inc_signed = inc_tx.clone();
    let inc_d = txbuild::scriptspend_digest(
        &inc_signed,
        0,
        &[txbuild::txout(funding_sats, ftree.script_pubkey())],
        &ftree.scripts[funding_leaf::ACCEPT],
    );
    let cs = schnorr_sign(&caller_scoped_kp, &inc_d);
    let os = schnorr_sign(oracle_kp, &inc_d);
    inc_signed.input[0].witness = Witness::from_slice(&[
        os.to_vec(),
        cs.to_vec(),
        ftree.scripts[funding_leaf::ACCEPT].to_bytes(),
        ftree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    rt.rpc.package(&inc_signed).expect("broadcast incident tx");
    let h_inc = rt.mine(1);

    let seizure_spk = arb::seizure_tree(
        &rostered.archivists,
        &xo(oracle_kp),
        &case::parties_key(&alerted, &rostered),
        &case::party_keys(&alerted, &rostered),
    )
    .unwrap()
    .0
    .script_pubkey();

    let resp_bond = Bond::single(
        bond_op,
        val,
        wire::xonly(&bond_desc.scoped_keys[0]).unwrap(),
        wire::xonly(&bond_desc.cold_key).unwrap(),
        bond_desc.fallback_height,
        payout_spk.clone(),
    );
    let ds = arb::attendee_forfeit_digests_for_case(
        &alerted,
        &resp_bond,
        &xo(oracle_kp),
        arb::loser_fee(&alerted),
        &seizure_spk,
    );
    let sigs: Vec<String> = ds
        .iter()
        .map(|d| hex::encode(sign_forfeit_leaf_digest(resp_scoped_kp, d)))
        .collect();
    let forfeits_msg = Msg::Forfeits {
        case_id: case_id.clone(),
        tier: 0,
        stake: bond_op.to_string(),
        value: val,
        sigs: sigs.clone(),
        holders: vec![],
        preferred: String::new(),
    };

    let mut history = vec![
        env_at(arch_kp, h_funded, Msg::Announce { role: "archivist".into(), key: h32(arch_kp), url: "http://127.0.0.1:7481".into() }),
        env_at(caller_kp, h_funded, alert_msg),
        env_at(resp_id_kp, h_funded, accept_msg),
        env_at(caller_kp, h_funded, roster_msg),
        env_at(resp_id_kp, h_inc, forfeits_msg),
    ];

    let mut close_height = h_inc;
    if !leave_open {
        let on_scene_h = h_inc;
        history.push(env_at(
            resp_id_kp,
            on_scene_h,
            Msg::OnScene {
                case_id: case_id.clone(),
                lat: 40.0,
                lon: -3.0,
                accuracy_m: 10.0,
                at_secs: 1,
            },
        ));
        let ballot_resp = Ballot {
            acts: vec![Act {
                seat: 0,
                class: Class::Documentation,
                footage: None,
            }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let ballot_caller = Ballot {
            acts: vec![Act {
                seat: 0,
                class: if settle_loser_pays { Class::None } else { Class::Documentation },
                footage: None,
            }],
            outcome_achieved: true,
            misuse: false,
            faults: vec![],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        let salt_r = [0x11u8; 32];
        let salt_c = [0x22u8; 32];
        let c_r = ballot_resp.commitment(&salt_r, &h32(resp_id_kp));
        let c_c = ballot_caller.commitment(&salt_c, &h32(caller_kp));
        let ch = on_scene_h + 1;
        let rh = ch + 1;
        history.push(env_at(resp_id_kp, ch, Msg::BallotCommit { case_id: case_id.clone(), commitment: hex::encode(c_r) }));
        history.push(env_at(caller_kp, ch, Msg::BallotCommit { case_id: case_id.clone(), commitment: hex::encode(c_c) }));
        history.push(env_at(caller_kp, rh, Msg::BallotReveal { case_id: case_id.clone(), ballot: ballot_caller, salt: hex::encode(salt_c) }));
        history.push(env_at(resp_id_kp, rh, Msg::BallotReveal { case_id: case_id.clone(), ballot: ballot_resp, salt: hex::encode(salt_r) }));
        if !settle_loser_pays {
            close_height = rt.mine(tmpl.dispute_blocks + 3);
            history.push(env_at(
                oracle_kp,
                close_height,
                Msg::AttestShare {
                    case_id: case_id.clone(),
                    pot: 0,
                    share: "00".repeat(32),
                },
            ));
        }
    }

    let mut fx = CaseFixture {
        case_id,
        alerted,
        rostered,
        seizure_spk,
        responder_bond_op: bond_op,
        responder_bond: resp_bond,
        responder_desc: bond_desc,
        close_height,
        history,
    };
    if !leave_open && settle_loser_pays {
        let arb_kps = vec![kp(150), kp(151), kp(152)];
        let fault_ballot = Ballot {
            acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }],
            outcome_achieved: false,
            misuse: false,
            faults: vec![Fault { seat: 0, severity: Severity::Lapse, harmed: None }],
            q4_faults: vec![],
            package_ballots: vec![],
            disputed_items: vec![],
        };
        add_tier1_fault_ruling(rt, &mut fx, &arb_kps, caller_kp, oracle_kp, fault_ballot);
    }
    fx
}

/// Completes and settles Tier-1 loser-pays / responder-fault verdict when a dispute exists.
fn add_tier1_fault_ruling(
    rt: &RegtestNode,
    fx: &mut CaseFixture,
    arb_kps: &[Keypair],
    caller_kp: &Keypair,
    oracle_kp: &Keypair,
    fault_ballot: Ballot,
) {
    let tip = rt.rpc.height();
    let mut offers = Vec::new();
    let mut payouts: HashMap<String, ScriptBuf> = HashMap::new();
    for (i, akp) in arb_kps.iter().enumerate() {
        let ab_kp = kp(200 + i as u8);
        let ac_kp = kp(220 + i as u8);
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![h32(&ab_kp)],
            scoped_threshold: 1,
            cold_key: h32(&ac_kp),
            oracle_key: h32(oracle_kp),
            fallback_height: tip + 900,
            sats: bitaid_node::sats(arb::ENTRY_BOND),
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let reg_rec = bitaid_node::ledger::register_record(&xo(&ab_kp), &xo(&ac_kp), desc.fallback_height, 0);
        let b_op = rt
            .rpc
            .fund_with_record(&desc.script_pubkey().unwrap(), bitaid_node::sats(arb::ENTRY_BOND), &reg_rec)
            .unwrap();
        let h_off = rt.mine(1);
        let pspk = p2tr_spk(akp);
        payouts.insert(h32(akp), pspk.clone());
        fx.history.push(env_at(
            akp,
            h_off,
            Msg::SeatOffer {
                case_id: fx.case_id.clone(),
                tier: 1,
                bond: b_op.to_string(),
                bond_scoped: h32(&ab_kp),
                bond_cold: h32(&ac_kp),
                bond_fallback: desc.fallback_height,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: bitaid_node::sats(arb::ENTRY_BOND),
                payout_spk: pspk.to_hex_string(),
                twofa_sig: None,
            },
        ));
        offers.push(h32(akp));
    }

    let fee = arb::seat_fee(fx.alerted.template.arb_fee, 1);
    let esc_amt = arb::panel_size(1) as u64 * fee;
    let lock = tip + arb::post_lock() + 100;
    let esc_spk = arb::escrow(&xo(caller_kp), lock, OutPoint::default(), 0, ScriptBuf::new())
        .tree(&xo(oracle_kp))
        .script_pubkey();
    let rec = bitaid_node::ledger::post_record(&fx.alerted.case_id, 1, fee as u32, &xo(caller_kp), lock);
    let post_op = rt.rpc.fund_with_record(&esc_spk, esc_amt, &rec).unwrap();
    let h_open = rt.mine(1);
    fx.history.push(env_at(
        caller_kp,
        h_open,
        Msg::Escalate {
            case_id: fx.case_id.clone(),
            tier: 1,
            reason: "disputed".into(),
            post: post_op.txid.to_string(),
        },
    ));

    let draw_h = h_open + bitaid_node::draw_blocks();
    let h_draw = rt.mine(bitaid_node::draw_blocks() + bitaid_node::draw_depth() + 1);
    let hash = rt.rpc.block_hash(draw_h).unwrap();
    let seats = arb::draw(&hash, &fx.case_id, 1, &offers, arb::panel_size(1));
    fx.history.push(env_at(
        caller_kp,
        h_draw,
        Msg::Seated {
            case_id: fx.case_id.clone(),
            tier: 1,
            height: draw_h,
            block_hash: hash,
            offers,
            seats: seats.clone(),
            refund_spk: p2tr_spk(caller_kp).to_hex_string(),
            sealed_keys: vec![],
        },
    ));
    for s in &seats {
        let f_op = rt.rpc.fund(&payouts[s], fee).unwrap();
        let h_fee = rt.mine(1);
        fx.history.push(env_at(
            caller_kp,
            h_fee,
            Msg::FeePaid {
                case_id: fx.case_id.clone(),
                tier: 1,
                txid: f_op.txid.to_string(),
            },
        ));
    }
    let mut reveals_in = Vec::new();
    let mut reveals_vec: Vec<(String, Ballot)> = Vec::new();
    let commit_h = rt.rpc.height() + 1;
    for (i, akp) in arb_kps.iter().enumerate() {
        let salt = [0x40 + i as u8; 32];
        let comm = fault_ballot.commitment(&salt, &h32(akp));
        fx.history.push(env_at(akp, commit_h, Msg::VerdictCommit { case_id: fx.case_id.clone(), tier: 1, commitment: hex::encode(comm), twofa_sig: None }));
        fx.history.push(env_at(akp, commit_h + 1, Msg::VerdictReveal { case_id: fx.case_id.clone(), tier: 1, verdict: fault_ballot.clone(), salt: hex::encode(salt) }));
        reveals_in.push(h32(akp));
        reveals_vec.push((h32(akp), fault_ballot.clone()));
    }
    let tc_spk = p2tr_spk(caller_kp);
    let comm_hash = arb::tier_commitment(&fx.case_id, 1, &seats, &reveals_vec);
    let tc_op = rt
        .rpc
        .fund_with_record(&tc_spk, 1_000, &bitaid_node::ledger::tier_record(&fx.case_id, 1, &comm_hash))
        .unwrap();
    let h_commit = rt.mine(1);
    fx.history.push(env_at(
        caller_kp,
        h_commit,
        Msg::TierCommitted {
            case_id: fx.case_id.clone(),
            tier: 1,
            txid: tc_op.txid.to_string(),
            revealed: reveals_in,
            committed: vec![],
        },
    ));
    fx.close_height = h_commit;
    fx.history.push(env_at(
        oracle_kp,
        h_commit,
        Msg::AttestShare {
            case_id: fx.case_id.clone(),
            pot: 0,
            share: "00".repeat(32),
        },
    ));
}

#[test]
fn t01_relock_inside_hold_moves_forfeiture_and_pays_out_on_new_bond() {
    let rt = RegtestNode::start("t01");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(1), kp(2), kp(3), kp(4), kp(5), kp(6), kp(7), kp(8),
    );
    let mut fx = setup_closed_responder_case(&rt, 11, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, true, false);
    // Verify attending vote counted cleanly and Tier 1 calls for the penalty on old_op BEFORE any re-lock.
    let rp_before = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_before.ballots.len(), 1);
    assert_eq!(rp_before.final_ruling().map(|x| x.0), Some(1));
    assert_eq!(rp_before.penalties().len(), 1, "expected tier-0 fault penalty on old bond before relock");
    assert_eq!(rp_before.penalties()[0].bond.op, fx.responder_bond_op);

    // Advance past 144-block relock cooldown (still well inside 12,960-block hold!)
    rt.mine(145);
    let new_fb = fx.responder_desc.fallback_height + 20_000;
    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: new_fb,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut rtx, r_digest, req_msg) = prepare_relock_request(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.responder_bond_op,
        &fx.responder_desc,
        fx.responder_bond.value,
        &new_desc,
        &s1,
        Some(&cold),
        None,
    )
    .unwrap();

    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, req_msg));
    let cosigned = HashMap::new();
    let (cosign_d, relocked_msg) = verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap();
    assert_eq!(cosign_d, r_digest);
    fx.history.push(env_at(&oracle, h_req, relocked_msg));

    complete_relock_witness(
        &fx.responder_desc,
        &mut rtx,
        &schnorr_sign(&cold, &cosign_d),
        &schnorr_sign(&oracle, &cosign_d),
    )
    .unwrap();
    rt.rpc.package(&rtx).expect("submit relock v3+P2A package");
    rt.mine(1);
    let new_op = OutPoint::new(rtx.compute_txid(), 0);
    assert!(rt.rpc.confirmed_utxo(&new_op).is_some());

    // Now Replay::build resolves penalty onto new_op and pays out on regtest!
    let rp_after = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp_after.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].bond.op, new_op);
    let mut pen_tx = pens[0].tx.clone();
    let pre_sig = hex::decode(&pens[0].pre).unwrap();
    let osig = schnorr_sign(&oracle, &pens[0].digest);
    pens[0].bond.witness(&xo(&oracle), &mut pen_tx, &pre_sig, &osig);
    let pen_txid = rt.rpc.package(&pen_tx).expect("broadcast moved forfeiture on new_op");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&pen_txid.to_string()).is_some());
    assert!(rt.rpc.received(&fx.seizure_spk) >= pens[0].amount);
}

#[test]
fn t02_relock_missing_forfeiture_refused_and_old_bond_stays_seizable() {
    let rt = RegtestNode::start("t02");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(11), kp(12), kp(13), kp(14), kp(15), kp(16), kp(17), kp(18),
    );
    let mut fx = setup_closed_responder_case(&rt, 21, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, true, false);
    let rp_pre = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_pre.ballots.len(), 1);
    assert_eq!(rp_pre.penalties().len(), 1);
    assert_eq!(rp_pre.penalties()[0].bond.op, fx.responder_bond_op);
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (rtx, _, req_msg) = prepare_relock_request(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.responder_bond_op,
        &fx.responder_desc,
        fx.responder_bond.value,
        &new_desc,
        &s1,
        Some(&cold),
        None,
    )
    .unwrap();
    // Strip moved_forfeits!
    let bad_req = match req_msg {
        Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, entry_seizure, holders, cold_auth_sig, .. } => {
            Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, moved_forfeits: vec![], entry_seizure, holders, cold_auth_sig }
        }
        _ => unreachable!(),
    };
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, bad_req));
    let cosigned = HashMap::new();
    let err = verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap_err();
    assert!(err.contains("missing moved tier-0 forfeiture"), "unexpected err: {err}");

    let rc = RelockChain::from_history(&fx.history, &rt.rpc, &h32(&oracle));
    assert!(!rc.is_frozen(&fx.responder_bond_op));

    // Old bond stays seizable on chain!
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp.penalties();
    assert_eq!(pens[0].bond.op, fx.responder_bond_op);
    let mut pen_tx = pens[0].tx.clone();
    let osig = schnorr_sign(&oracle, &pens[0].digest);
    pens[0].bond.witness(&xo(&oracle), &mut pen_tx, &hex::decode(&pens[0].pre).unwrap(), &osig);
    let txid = rt.rpc.package(&pen_tx).expect("seize old_op after rejected relock");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&txid.to_string()).is_some());
}

#[test]
fn t03_relock_while_case_open_refused() {
    let rt = RegtestNode::start("t03");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(21), kp(22), kp(23), kp(24), kp(25), kp(26), kp(27), kp(28),
    );
    // Fund and age the responder bond past the 144-block cooldown BEFORE opening Case A,
    // so Case A is genuinely still inside its live window when the re-lock is requested.
    let tip = rt.rpc.height();
    let bond_sats = 1_000_000u64;
    let desc0 = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s0)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: tip + 1_200,
        sats: bond_sats,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let bond_op = rt.rpc.fund(&desc0.script_pubkey().unwrap(), bond_sats).unwrap();
    rt.mine(145);

    let mut fx = setup_closed_responder_case(
        &rt,
        31,
        &caller,
        &resp_id,
        &s0,
        &cold,
        &oracle,
        &attest,
        &arch,
        Some((bond_op, desc0, bond_sats)),
        false,
        true,
    );

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (rtx, _, req_msg) = prepare_relock_request(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.responder_bond_op,
        &fx.responder_desc,
        fx.responder_bond.value,
        &new_desc,
        &s1,
        Some(&cold),
        None,
    )
    .unwrap();
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, req_msg));
    let cosigned = HashMap::new();
    let err = verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap_err();
    assert!(err.contains("open case"), "expected open case refusal, got: {err}");
}

#[test]
fn t04_relock_swapped_cold_key_shaved_value_and_extra_input_refused_e2e() {
    let rt = RegtestNode::start("t04");
    let (caller, resp_id, s0, s1, cold, bad_cold, oracle, attest, arch) = (
        kp(31), kp(32), kp(33), kp(34), kp(35), kp(39), kp(36), kp(37), kp(38),
    );
    let mut fx = setup_closed_responder_case(&rt, 41, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, false, false);
    let extra_op = rt.rpc.fund(&p2tr_spk(&resp_id), 500_000).unwrap();
    rt.mine(145);

    // Prepare a valid request first, then also test tampered variants against real regtest UTXO!
    let good_new = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (good_tx, _, good_req) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &good_new, &s1, Some(&cold), None,
    ).unwrap();
    let h_req = rt.rpc.height();
    let mut h_good = fx.history.clone();
    h_good.push(env_at(&resp_id, h_req, good_req));
    let cosigned = HashMap::new();

    // 1. Shaved value
    let mut tx_shaved = good_tx.clone();
    tx_shaved.output[0].value = Amount::from_sat(fx.responder_bond.value - 1_000);
    assert!(verify_relock_cosign(&h_good, &rt.rpc, &tx_shaved, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // 2. Extra input
    let mut tx_extra = good_tx.clone();
    tx_extra.input.push(TxIn { previous_output: extra_op, ..Default::default() });
    assert!(verify_relock_cosign(&h_good, &rt.rpc, &tx_extra, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // 3. Swapped cold key
    let swap_new = ExternalBondDescriptor {
        cold_key: h32(&bad_cold),
        ..good_new
    };
    let (tx_swap, _, swap_req) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &swap_new, &s1, Some(&cold), None,
    ).unwrap();
    fx.history.push(env_at(&resp_id, h_req, swap_req));
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &tx_swap, &h32(&oracle), &cosigned, h_req + 100).is_err());
}

#[test]
fn t05_responder_relocks_inside_hold_and_gets_seated_again_without_second_bond() {
    let rt = RegtestNode::start("t05");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(41), kp(42), kp(43), kp(44), kp(45), kp(46), kp(47), kp(48),
    );
    let mut fx = setup_closed_responder_case(&rt, 51, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, false, false);
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut rtx, _, req_msg) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &new_desc, &s1, Some(&cold), None,
    ).unwrap();
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, req_msg));
    let cosigned = HashMap::new();
    let (cd, relocked) = verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap();
    fx.history.push(env_at(&oracle, h_req, relocked));
    complete_relock_witness(&fx.responder_desc, &mut rtx, &schnorr_sign(&cold, &cd), &schnorr_sign(&oracle, &cd)).unwrap();

    // Broadcast relock_tx into mempool (0 confs): before confirmation, confirmed_utxo is None so seating MUST refuse!
    rt.rpc.package(&rtx).unwrap();
    let new_op = OutPoint::new(rtx.compute_txid(), 0);
    let rc = RelockChain::from_history(&fx.history, &rt.rpc, &h32(&oracle));
    assert!(rc.is_relock_output(&new_op));
    assert!(rt.rpc.confirmed_utxo(&new_op).is_none());

    // Mine 1 block to confirm new_op, then reuse new_op directly for Case B without funding a second bond!
    rt.mine(1);
    assert!(rt.rpc.confirmed_utxo(&new_op).is_some());
    let fx2 = setup_closed_responder_case(
        &rt,
        52,
        &caller,
        &resp_id,
        &s1,
        &cold,
        &oracle,
        &attest,
        &arch,
        Some((new_op, new_desc, fx.responder_bond.value)),
        false,
        false,
    );
    let acc_map = HashMap::from([(
        h32(&resp_id),
        AcceptInfo {
            musig_key: hex::encode(fx2.rostered.musig_keys[0].serialize()),
            payout_spk: fx2.rostered.payout_spks[0].to_hex_string(),
            bond: new_op.to_string(),
            bond_scoped: h32(&s1),
            bond_cold: h32(&cold),
            bond_fallback: fx2.responder_desc.fallback_height,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: vec![],
            claimed_eta_secs: 0,
            accept_hash: String::new(),
            forfeits: vec![],
            twofa_sig: None,
            twofa_digest: None,
        },
    )]);
    assert!(case::check_roster(
        &fx2.alerted,
        &fx2.rostered,
        &acc_map,
        |op| rt.rpc.confirmed_utxo(op).map(|x| x.0),
        rt.rpc.height(),
        1_000_000,
        100,
        &HashMap::new(),
    ).is_ok());
}

#[test]
fn t06_same_block_accept_and_relock_race_and_post_relock_freeze_enforced() {
    let rt = RegtestNode::start("t06");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(51), kp(52), kp(53), kp(54), kp(55), kp(56), kp(57), kp(58),
    );
    let mut fx = setup_closed_responder_case(&rt, 61, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, false, false);
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (rtx, _, req_msg) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &new_desc, &s1, Some(&cold), None,
    ).unwrap();

    // Part A: Same-block tie (Accept on a new case B at EXACT same block height as RelockRequest).
    let h_tie = rt.rpc.height();
    let case_b = hex::encode([62u8; 32]);
    let mut hist_tie = fx.history.clone();
    hist_tie.push(env_at(
        &resp_id,
        h_tie,
        Msg::Accept {
            case_id: case_b.clone(),
            musig_key: hex::encode(kp(59).public_key().serialize()),
            bond: fx.responder_bond_op.to_string(),
            bond_scoped: h32(&s0),
            bond_cold: h32(&cold),
            bond_fallback: fx.responder_desc.fallback_height,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            payout_spk: p2tr_spk(&resp_id).to_hex_string(),
            mode: "walk".into(),
            claimed_eta_secs: 60,
            lat: None,
            lon: None,
            accuracy_m: None,
            offered_packages: vec![],
            forfeits: vec![],
            twofa_sig: None,
        },
    ));
    hist_tie.push(env_at(&resp_id, h_tie, req_msg.clone()));
    let cosigned = HashMap::new();
    assert!(verify_relock_cosign(&hist_tie, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_tie + 100).is_err(), "same-block tie must refuse relock");
    let rc_tie = RelockChain::from_history(&hist_tie, &rt.rpc, &h32(&oracle));
    assert!(!rc_tie.is_frozen(&fx.responder_bond_op));

    // Part B: Valid RelockRequest at h_tie (no Case B), then Accept at h_tie + 1 MUST be frozen/rejected by roster!
    fx.history.push(env_at(&resp_id, h_tie, req_msg));
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_tie + 100).is_ok());
    let rc_frozen = RelockChain::from_history(&fx.history, &rt.rpc, &h32(&oracle));
    assert!(rc_frozen.is_frozen(&fx.responder_bond_op));
    // Roster check closure rejects frozen bond:
    let acc_map = HashMap::from([(
        h32(&resp_id),
        AcceptInfo {
            musig_key: hex::encode(fx.rostered.musig_keys[0].serialize()),
            payout_spk: fx.rostered.payout_spks[0].to_hex_string(),
            bond: fx.responder_bond_op.to_string(),
            bond_scoped: h32(&s0),
            bond_cold: h32(&cold),
            bond_fallback: fx.responder_desc.fallback_height,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            offered_packages: vec![],
            claimed_eta_secs: 0,
            accept_hash: String::new(),
            forfeits: vec![],
            twofa_sig: None,
            twofa_digest: None,
        },
    )]);
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &acc_map,
        |op| if rc_frozen.is_frozen(op) { None } else { rt.rpc.utxo(op) },
        h_tie + 1,
        1_000_000,
        100,
        &HashMap::new(),
    ).is_err());
}

#[test]
fn t07_withheld_and_mempool_raced_relock_both_seizable_and_double_or_unconfirmed_relock_refused() {
    let rt = RegtestNode::start("t07");
    let (caller, resp_id, s0, s1, s2, cold, oracle, attest, arch) = (
        kp(61), kp(62), kp(63), kp(64), kp(60), kp(65), kp(66), kp(67), kp(68),
    );
    let mut fx = setup_closed_responder_case(&rt, 71, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, true, false);
    let rp_pre = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_pre.ballots.len(), 1);
    assert_eq!(rp_pre.penalties().len(), 1);
    assert_eq!(rp_pre.penalties()[0].bond.op, fx.responder_bond_op);
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut rtx, cd, req_msg) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &new_desc, &s1, Some(&cold), None,
    ).unwrap();
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, req_msg));
    let mut cosigned = HashMap::new();
    let (d1, relocked) = verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap();
    assert_eq!(d1, cd);
    cosigned.insert(fx.responder_bond_op, rtx.compute_txid());
    fx.history.push(env_at(&oracle, h_req, relocked));

    // Double relock on same old_op (different fallback/key) refused!
    let alt_desc = ExternalBondDescriptor {
        fallback_height: new_desc.fallback_height + 5,
        ..new_desc.clone()
    };
    let alt_tx = build_relock_tx(fx.responder_bond_op, fx.responder_bond.value, &alt_desc).unwrap();
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &alt_tx, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // Re-lock chaining from unconfirmed new_op (relock_tx withheld!) refused!
    let new_op = OutPoint::new(rtx.compute_txid(), 0);
    let desc_s2 = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s2)],
        ..new_desc.clone()
    };
    let (rtx_unconf, _, req_unconf) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), new_op, &new_desc, fx.responder_bond.value, &desc_s2, &s2, Some(&cold), None,
    ).unwrap();
    let mut h_unconf = fx.history.clone();
    h_unconf.push(env_at(&resp_id, h_req + 1, req_unconf));
    assert!(verify_relock_cosign(&h_unconf, &rt.rpc, &rtx_unconf, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // Case 7A: Withheld relock_tx: Replay keeps BOTH op_0 and op_1 live (op_0 primary, op_1 in alternate_forfeit_due)
    let rp_withheld = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_withheld.penalties()[0].bond.op, fx.responder_bond_op);
    assert!(!rp_withheld.alternate_forfeit_due().is_empty(), "moved forfeiture must also be pre-authorized");

    // Case 7B: Now worker broadcasts relock_tx and wins the block first -> new_op confirms, old_op spent -> moved forfeiture confirms on new_op!
    complete_relock_witness(&fx.responder_desc, &mut rtx, &schnorr_sign(&cold, &d1), &schnorr_sign(&oracle, &d1)).unwrap();
    rt.rpc.package(&rtx).unwrap();
    rt.mine(1);
    let rp_raced = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp_raced.penalties();
    assert_eq!(pens[0].bond.op, new_op);
    let mut ptx = pens[0].tx.clone();
    pens[0].bond.witness(&xo(&oracle), &mut ptx, &hex::decode(&pens[0].pre).unwrap(), &schnorr_sign(&oracle, &pens[0].digest));
    let p_txid = rt.rpc.package(&ptx).unwrap();
    rt.mine(1);
    assert!(rt.rpc.tx_height(&p_txid.to_string()).is_some());
}

#[test]
fn t08_relock_nonzero_locktime_csv_sequence_and_v2_refused() {
    let rt = RegtestNode::start("t08");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(71), kp(72), kp(73), kp(74), kp(75), kp(76), kp(77), kp(78),
    );
    let mut fx = setup_closed_responder_case(&rt, 81, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, false, false);
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (good_tx, _, req_msg) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &new_desc, &s1, Some(&cold), None,
    ).unwrap();
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, req_msg));
    let cosigned = HashMap::new();

    // Non-zero lock_time refused
    let mut bad_lt = good_tx.clone();
    bad_lt.lock_time = bitcoin::absolute::LockTime::from_height(h_req + 5_000).unwrap();
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &bad_lt, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // CSV relative timelock sequence refused
    let mut bad_seq = good_tx.clone();
    bad_seq.input[0].sequence = Sequence::from_height(10);
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &bad_seq, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // 1-output v2 refused
    let bad_v2 = Transaction {
        version: bitcoin::transaction::Version(2),
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![TxIn { previous_output: fx.responder_bond_op, sequence: Sequence::ENABLE_RBF_NO_LOCKTIME, ..Default::default() }],
        output: vec![good_tx.output[0].clone()],
    };
    assert!(verify_relock_cosign(&fx.history, &rt.rpc, &bad_v2, &h32(&oracle), &cosigned, h_req + 100).is_err());
}

#[test]
fn t09_two_hop_relock_preserves_case1_forfeiture_and_partial_change_to_op2_script() {
    let rt = RegtestNode::start("t09");
    let (caller, resp_id, s0, s1, s2, cold, oracle, attest, arch) = (
        kp(81), kp(82), kp(83), kp(84), kp(89), kp(85), kp(86), kp(87), kp(88),
    );
    let mut fx = setup_closed_responder_case(&rt, 91, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, true, false);
    let rp_pre = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_pre.ballots.len(), 1);
    assert_eq!(rp_pre.penalties().len(), 1);
    assert_eq!(rp_pre.penalties()[0].bond.op, fx.responder_bond_op);
    rt.mine(145);

    // Hop 1: op_0 -> op_1
    let desc1 = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut rtx1, _, req1) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc, fx.responder_bond.value, &desc1, &s1, Some(&cold), None,
    ).unwrap();
    let h1 = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h1, req1));
    let mut cosigned = HashMap::new();
    let (d1, rl1) = verify_relock_cosign(&fx.history, &rt.rpc, &rtx1, &h32(&oracle), &cosigned, h1 + 100).unwrap();
    cosigned.insert(fx.responder_bond_op, rtx1.compute_txid());
    fx.history.push(env_at(&oracle, h1, rl1));
    complete_relock_witness(&fx.responder_desc, &mut rtx1, &schnorr_sign(&cold, &d1), &schnorr_sign(&oracle, &d1)).unwrap();
    rt.rpc.package(&rtx1).unwrap();
    rt.mine(1);
    let op_1 = OutPoint::new(rtx1.compute_txid(), 0);

    // Cooldown before Hop 2
    rt.mine(145);

    // Hop 2: op_1 -> op_2 (still inside Case 1 hold!)
    let desc2 = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s2)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: desc1.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut rtx2, _, req2) = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), op_1, &desc1, fx.responder_bond.value, &desc2, &s2, Some(&cold), None,
    ).unwrap();
    let h2 = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h2, req2));
    let (d2, rl2) = verify_relock_cosign(&fx.history, &rt.rpc, &rtx2, &h32(&oracle), &cosigned, h2 + 100).unwrap();
    fx.history.push(env_at(&oracle, h2, rl2));
    complete_relock_witness(&desc1, &mut rtx2, &schnorr_sign(&cold, &d2), &schnorr_sign(&oracle, &d2)).unwrap();
    rt.rpc.package(&rtx2).unwrap();
    rt.mine(1);
    let op_2 = OutPoint::new(rtx2.compute_txid(), 0);

    let rc = RelockChain::from_history(&fx.history, &rt.rpc, &h32(&oracle));
    assert_eq!(rc.root_of(&op_2), fx.responder_bond_op);
    assert_eq!(rc.root_of(&op_1), fx.responder_bond_op);

    // Partial (loser_pays) forfeiture executes on op_2 and returns remainder to op_2's NEW script!
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].bond.op, op_2);
    assert!(pens[0].amount < fx.responder_bond.value);
    assert!(pens[0].tx.output.len() >= 2);
    assert_eq!(pens[0].tx.output[0].script_pubkey, fx.seizure_spk);
    assert_eq!(pens[0].tx.output[1].script_pubkey, desc2.script_pubkey().unwrap());
    assert_eq!(pens[0].tx.output[1].value.to_sat(), fx.responder_bond.value - pens[0].amount);

    let mut ptx = pens[0].tx.clone();
    pens[0].bond.witness(&xo(&oracle), &mut ptx, &hex::decode(&pens[0].pre).unwrap(), &schnorr_sign(&oracle, &pens[0].digest));
    let p_txid = rt.rpc.package(&ptx).unwrap();
    rt.mine(1);
    assert!(rt.rpc.tx_height(&p_txid.to_string()).is_some());
    assert!(rt.rpc.confirmed_utxo(&OutPoint::new(p_txid, 1)).is_some());
}

#[test]
fn t10_idle_arbitrator_entry_bond_relock_requires_entry_seizure_and_cooldown_waived_on_oracle_rotation() {
    let rt = RegtestNode::start("t10");
    let (arb_id, s0, s1, cold, oracle1, oracle2, arch) = (
        kp(91), kp(92), kp(93), kp(94), kp(95), kp(96), kp(97),
    );
    let reg = arb::registry_case();
    let val = bitaid_node::sats(arb::ENTRY_BOND);
    let tip = rt.rpc.height();
    let desc0 = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s0)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle1),
        fallback_height: tip + 900,
        sats: val,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op_e = rt.rpc.fund(&desc0.script_pubkey().unwrap(), val).unwrap();
    let h_reg = rt.mine(1);

    let entry_bond = Bond::single(
        op_e,
        val,
        xo(&s0),
        xo(&cold),
        desc0.fallback_height,
        p2tr_spk(&arb_id),
    );
    let holders = vec![h32(&arch)];
    let hx = vec![xo(&arch)];
    let (_, ed) = entry_bond.entry_seizure(&xo(&oracle1), None, &hx).unwrap();
    let mut history = vec![
        env_at(&arch, h_reg, Msg::Announce { role: "archivist".into(), key: h32(&arch), url: "http://127.0.0.1:7481".into() }),
        env_at(&arb_id, h_reg, Msg::SeatOffer {
            case_id: reg.clone(),
            tier: 0,
            bond: op_e.to_string(),
            bond_scoped: h32(&s0),
            bond_cold: h32(&cold),
            bond_fallback: desc0.fallback_height,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: val,
            payout_spk: p2tr_spk(&arb_id).to_hex_string(),
            twofa_sig: None,
        }),
        env_at(&arb_id, h_reg, Msg::Forfeits {
            case_id: reg.clone(),
            tier: 0,
            stake: op_e.to_string(),
            value: val,
            sigs: vec![hex::encode(sign_forfeit_leaf_digest(&s0, &ed))],
            holders: holders.clone(),
            preferred: String::new(),
        }),
    ];

    // 1. Immediate re-lock with SAME oracle within <144 blocks -> refused by cooldown!
    let desc_same_oracle = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        fallback_height: desc0.fallback_height + 10_000,
        ..desc0.clone()
    };
    let (rtx_cd, _, req_cd) = prepare_relock_request(
        &history, &rt.rpc, &h32(&arb_id), op_e, &desc0, val, &desc_same_oracle, &s1, Some(&cold), None,
    ).unwrap();
    let h_now = rt.mine(2);
    let mut h_cd = history.clone();
    h_cd.push(env_at(&arb_id, h_now, req_cd));
    let cosigned = HashMap::new();
    let err_cd = verify_relock_cosign(&h_cd, &rt.rpc, &rtx_cd, &h32(&oracle1), &cosigned, h_now + 100).unwrap_err();
    assert!(err_cd.contains("cooldown"), "expected cooldown refusal, got: {err_cd}");

    // 2. Pool oracle_key rotation (oracle1 -> oracle2) waives cooldown, BUT missing entry_seizure is STILL refused even when idle!
    let desc_rot = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        oracle_key: h32(&oracle2),
        fallback_height: desc0.fallback_height + 20_000,
        ..desc0.clone()
    };
    let (mut rtx_rot, _, req_rot) = prepare_relock_request(
        &history, &rt.rpc, &h32(&arb_id), op_e, &desc0, val, &desc_rot, &s1, Some(&cold), None,
    ).unwrap();
    let bad_no_entry = match req_rot.clone() {
        Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, moved_forfeits, holders, cold_auth_sig, .. } => {
            Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, moved_forfeits, entry_seizure: None, holders, cold_auth_sig }
        }
        _ => unreachable!(),
    };
    let mut h_no_entry = history.clone();
    h_no_entry.push(env_at(&arb_id, h_now, bad_no_entry));
    let err_es = verify_relock_cosign(&h_no_entry, &rt.rpc, &rtx_rot, &h32(&oracle2), &cosigned, h_now + 100).unwrap_err();
    assert!(err_es.contains("entry_seizure"), "expected missing entry_seizure refusal, got: {err_es}");

    // 3. Valid idle entry-bond relock with oracle rotation + moved entry_seizure -> ACCEPTED & confirmed on chain!
    history.push(env_at(&arb_id, h_now, req_rot));
    let (d_rot, rl_rot) = verify_relock_cosign(&history, &rt.rpc, &rtx_rot, &h32(&oracle2), &cosigned, h_now + 100).unwrap();
    history.push(env_at(&oracle1, h_now, rl_rot));
    complete_relock_witness(&desc0, &mut rtx_rot, &schnorr_sign(&cold, &d_rot), &schnorr_sign(&oracle1, &d_rot)).unwrap();
    rt.rpc.package(&rtx_rot).expect("broadcast rotated entry bond relock");
    rt.mine(1);
    let op_e2 = OutPoint::new(rtx_rot.compute_txid(), 0);

    // 4. Verify moved entry seizure targeting holding_tree(oracle2, holders, cold) confirms cleanly on chain!
    let new_entry = Bond::single(
        op_e2,
        val,
        xo(&s1),
        xo(&cold),
        desc_rot.fallback_height,
        p2tr_spk(&arb_id),
    );
    let (mut es_tx, es_d) = new_entry.entry_seizure(&xo(&oracle2), None, &hx).unwrap();
    let es_sig_hex = match &history.iter().find(|e| matches!(e.msg, Msg::RelockRequest { .. })).unwrap().msg {
        Msg::RelockRequest { entry_seizure: Some(s), .. } => s.clone(),
        _ => unreachable!(),
    };
    new_entry.witness(&xo(&oracle2), &mut es_tx, &hex::decode(&es_sig_hex).unwrap(), &schnorr_sign(&oracle2, &es_d));
    let es_txid = rt.rpc.package(&es_tx).expect("broadcast moved entry_seizure into holding_tree(oracle2)");
    rt.mine(1);
    let seize_spk = p2tr_spk(&arch);
    let (mut mv_tx, mv_d) = arb::holding_move(&xo(&oracle2), None, &hx, &xo(&cold), &es_tx, val, &seize_spk, None).unwrap();
    let arch_sigs = HashMap::from([(xo(&arch), schnorr_sign(&arch, &mv_d).to_vec())]);
    arb::holding_witness(&xo(&oracle2), None, &hx, &xo(&cold), &mut mv_tx, &schnorr_sign(&oracle2, &mv_d), &arch_sigs).unwrap();
    let mv_txid = rt.rpc.package(&mv_tx).expect("move seized entry bond out of holding_tree");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&es_txid.to_string()).is_some());
    assert!(rt.rpc.tx_height(&mv_txid.to_string()).is_some());
    assert!(rt.rpc.received(&seize_spk) >= val);
}

#[test]
fn t11_relock_refused_while_review_open() {
    // Every case drawn for review: the closed case is under review when the owner asks to re-lock.
    FORCE_REVIEW.with(|f| f.set(true));
    let rt = RegtestNode::start("t11");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(1), kp(2), kp(3), kp(4), kp(5), kp(6), kp(7), kp(8),
    );
    let mut fx = setup_closed_responder_case(&rt, 111, &caller, &resp_id, &s0, &cold, &oracle, &attest, &arch, None, true, false);
    rt.mine(145);
    // nobody eligible for its panel: the review waits, and holds no collateral meanwhile
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::Pending(0));
    assert!(rp.review_short && !rp.review_holds(&fx.alerted, &rt.rpc), "a review short of reviewers waits without holding the bond");

    // enough other arbitrators, each with a real entry bond the chain registers: the only ones eligible
    let h_pool = rt.rpc.height();
    let mut pool_offers = vec![];
    for i in 0..(arb::REVIEW_MIN_ELIGIBLE as u8 + 1) {
        let (k, bk) = (kp(0x90 + i), kp(0xb0 + i));
        let fallback = h_pool + 20_000;
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![h32(&k)],
            scoped_threshold: 1,
            cold_key: h32(&bk),
            oracle_key: h32(&oracle),
            fallback_height: fallback,
            sats: bitaid_node::sats(arb::ENTRY_BOND),
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let rec = bitaid_node::ledger::register_record(&xo(&k), &xo(&bk), fallback, 0);
        let op = rt.rpc.fund_with_record(&desc.script_pubkey().unwrap(), desc.sats, &rec).unwrap();
        rt.mine(1);
        pool_offers.push((k, bk, op, fallback));
    }
    let h_offer = rt.rpc.height();
    for (k, bk, op, fallback) in &pool_offers {
        fx.history.push(env_at(k, h_offer, Msg::SeatOffer {
            case_id: "ee".repeat(32),
            tier: 1,
            bond: op.to_string(),
            bond_scoped: h32(k),
            bond_cold: h32(bk),
            bond_fallback: *fallback,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: bitaid_node::sats(arb::ENTRY_BOND),
            payout_spk: p2tr_spk(k).to_hex_string(),
            twofa_sig: None,
        }));
    }
    rt.mine(40);
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert!(
        matches!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::Pending(_)),
        "fixture must leave the case under review"
    );
    assert!(!rp.review_short && rp.review_holds(&fx.alerted, &rt.rpc), "resumed once enough are eligible, the review holds the bond");
    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let prepared = prepare_relock_request(
        &fx.history, &rt.rpc, &h32(&resp_id), fx.responder_bond_op, &fx.responder_desc,
        fx.responder_bond.value, &new_desc, &s1, Some(&cold), None,
    );
    let err = match prepared {
        Err(e) => e,
        Ok((rtx, _, req_msg)) => {
            let h_req = rt.rpc.height();
            fx.history.push(env_at(&resp_id, h_req, req_msg));
            verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &HashMap::new(), h_req + 100)
                .expect_err("oracle must refuse a re-lock while a review of its case is open")
        }
    };
    assert!(err.contains("review"), "refusal names the review: {err}");
    // and the old bond is untouched
    assert!(rt.rpc.confirmed_utxo(&fx.responder_bond_op).is_some());
}

#[test]
fn t12_cold_wallet_psbt_relock_and_hot_hijacker_refused() {
    let rt = RegtestNode::start("t12");
    let (caller, resp_id, s0, s1, cold, oracle, attest, arch) = (
        kp(101), kp(102), kp(103), kp(104), kp(105), kp(106), kp(107), kp(108),
    );
    let mut fx = setup_closed_responder_case(
        &rt,
        121,
        &caller,
        &resp_id,
        &s0,
        &cold,
        &oracle,
        &attest,
        &arch,
        None,
        true,
        false,
    );
    rt.mine(145);

    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: fx.responder_bond.value,
        scoped_secret_hex: None,
        cold_origin: None,
    };

    // Build unsigned re-lock request (NO cold key on hot node!).
    let (rtx, relock_d, base_req) = prepare_relock_request(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.responder_bond_op,
        &fx.responder_desc,
        fx.responder_bond.value,
        &new_desc,
        &s1,
        None,
        None,
    )
    .unwrap();
    let cosigned = HashMap::new();
    let h_req = rt.rpc.height();

    // Part A: Hot-device hijacker (`resp_id` + `s0`, NO `cold`) cannot freeze `old_op` or create a hop!
    let mut hist_hijack_missing = fx.history.clone();
    hist_hijack_missing.push(env_at(&resp_id, h_req, base_req.clone()));
    let rc_missing = RelockChain::from_history(&hist_hijack_missing, &rt.rpc, &h32(&oracle));
    assert!(!rc_missing.is_frozen(&fx.responder_bond_op), "missing cold_auth_sig must not freeze old_op");
    assert!(rc_missing.hops_by_old.is_empty());
    assert!(verify_relock_cosign(&hist_hijack_missing, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).is_err());

    let forged_req = match base_req.clone() {
        Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, moved_forfeits, entry_seizure, holders, .. } => {
            Msg::RelockRequest {
                case_id,
                old_op,
                new_op,
                old_desc,
                new_desc,
                moved_forfeits,
                entry_seizure,
                holders,
                cold_auth_sig: Some(hex::encode(schnorr_sign(&s0, &relock_d))),
            }
        }
        _ => unreachable!(),
    };
    let mut hist_hijack_hot = fx.history.clone();
    hist_hijack_hot.push(env_at(&resp_id, h_req, forged_req));
    let rc_forged = RelockChain::from_history(&hist_hijack_hot, &rt.rpc, &h32(&oracle));
    assert!(!rc_forged.is_frozen(&fx.responder_bond_op), "hot-signed RelockRequest must not freeze old_op");
    assert!(rc_forged.hops_by_old.is_empty());
    assert!(verify_relock_cosign(&hist_hijack_hot, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).is_err());

    // Hijacker spam did NOT block withdrawal state on `old_op` (any refusal is strictly the post-case hold, not re-lock).
    let w_tx = build_withdrawal_tx(fx.responder_bond_op, fx.responder_bond.value, p2tr_spk(&caller), 500).unwrap();
    let mut hist_with_w = hist_hijack_hot.clone();
    hist_with_w.push(env_at(
        &resp_id,
        h_req,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: fx.responder_bond_op.to_string(),
            txid: w_tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&fx.responder_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let w_err = verify_withdrawal_cosign(&hist_with_w, &rt.rpc, &w_tx, &h32(&oracle), &cosigned, 1).unwrap_err();
    assert!(w_err.contains("hold"), "unexpected non-hold error after refused hijacker relock: {w_err}");

    // Part B: Real Bitcoin Core 31.1 blank descriptor wallet (ONLY `cold`'s key) signs v3+P2A re-lock PSBT.
    let psbt_unsigned = build_relock_psbt(
        &fx.responder_desc,
        fx.responder_bond_op,
        fx.responder_bond.value,
        rtx.clone(),
        None,
    )
    .unwrap();
    let cold_wallet = rt.create_cold_wallet("cold_relock_t12", &fx.responder_desc.public_fallback_descriptor(), &cold);
    let proc_res = cold_wallet
        .wcall("walletprocesspsbt", json!([psbt_to_base64(&psbt_unsigned), true, "DEFAULT"]))
        .expect("Bitcoin Core walletprocesspsbt on v3+P2A relock PSBT");
    let signed_b64 = proc_res["psbt"].as_str().expect("processed psbt");
    let mut psbt_cold_signed = psbt_from_base64(signed_b64).unwrap();
    let cold_sig = extract_cold_sig_from_relock_psbt(&psbt_cold_signed, &fx.responder_desc)
        .unwrap()
        .expect("Core cold wallet must have signed bond_leaf::WITHDRAW");

    let authed_req = match base_req {
        Msg::RelockRequest { case_id, old_op, new_op, old_desc, new_desc, moved_forfeits, entry_seizure, holders, .. } => {
            Msg::RelockRequest {
                case_id,
                old_op,
                new_op,
                old_desc,
                new_desc,
                moved_forfeits,
                entry_seizure,
                holders,
                cold_auth_sig: Some(hex::encode(cold_sig.to_vec())),
            }
        }
        _ => unreachable!(),
    };
    fx.history.push(env_at(&resp_id, h_req, authed_req));

    let (cosign_d, relocked_msg) =
        verify_relock_cosign(&fx.history, &rt.rpc, &rtx, &h32(&oracle), &cosigned, h_req + 100).unwrap();
    assert_eq!(cosign_d, relock_d);
    fx.history.push(env_at(&oracle, h_req, relocked_msg));
    let osig = schnorr_sign(&oracle, &cosign_d);

    attach_oracle_sig_to_relock_psbt(&mut psbt_cold_signed, &fx.responder_desc, &osig).unwrap();
    let finalized_rust = finalize_relock_psbt(&psbt_cold_signed, &fx.responder_desc).unwrap();
    let fin_core = cold_wallet
        .call("finalizepsbt", json!([psbt_to_base64(&psbt_cold_signed)]))
        .expect("Bitcoin Core finalizepsbt on v3+P2A relock PSBT");
    assert_eq!(fin_core["complete"], json!(true), "Core finalizepsbt incomplete: {fin_core}");
    assert_eq!(serialize_hex(&finalized_rust), fin_core["hex"].as_str().unwrap());

    // Part C: Tampered witness attempting to spend bond_leaf::FORFEIT with `s0` + `oracle`'s WITHDRAW co-sig is rejected by bitcoind!
    let tree = fx.responder_desc.build_tree().unwrap();
    let mut bad_forfeit_rtx = rtx.clone();
    bad_forfeit_rtx.input[0].witness = Witness::from_slice(&[
        osig.to_vec(),
        schnorr_sign(&s0, &cosign_d).to_vec(),
        tree.scripts[bond_leaf::FORFEIT].to_bytes(),
        tree.control(bond_leaf::FORFEIT).serialize(),
    ]);
    assert!(
        rt.rpc.package(&bad_forfeit_rtx).is_err(),
        "hot-key FORFEIT witness must be rejected on chain"
    );

    // Broadcast the genuine cold+oracle WITHDRAW-leaf v3+P2A package and verify moved forfeiture settles on new_op!
    rt.rpc.package(&finalized_rust).expect("broadcast cold-signed v3+P2A relock package");
    rt.mine(1);
    let new_op = OutPoint::new(finalized_rust.compute_txid(), 0);
    let (new_out, new_conf) = rt.rpc.confirmed_utxo(&new_op).expect("new_op confirmed on chain");
    assert!(new_conf >= 1);
    assert_eq!(new_out.value.to_sat(), fx.responder_bond.value);
    assert_eq!(new_out.script_pubkey, new_desc.script_pubkey().unwrap());

    let rp_after = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp_after.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].bond.op, new_op);
    let mut pen_tx = pens[0].tx.clone();
    pens[0].bond.witness(
        &xo(&oracle),
        &mut pen_tx,
        &hex::decode(&pens[0].pre).unwrap(),
        &schnorr_sign(&oracle, &pens[0].digest),
    );
    let pen_txid = rt.rpc.package(&pen_tx).expect("broadcast moved forfeiture on cold-relocked new_op");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&pen_txid.to_string()).is_some());
    assert!(rt.rpc.received(&fx.seizure_spk) >= pens[0].amount);
}

#[test]
fn t13_relocked_entry_bond_two_door_holding_preferred_fallback_and_legacy() {
    let rt = RegtestNode::start("t13");
    let (oracle1, oracle2, pref2, evil_pref, attest2) = (kp(121), kp(122), kp(123), kp(124), kp(125));
    let (caller_kp, resp_kp, resp_sc, resp_cold) = (kp(126), kp(127), kp(128), kp(129));
    let archs = [kp(131), kp(132), kp(133)];
    let holders: Vec<String> = archs.iter().map(h32).collect();
    let hx: Vec<XOnlyPublicKey> = archs.iter().map(xo).collect();
    let reg = arb::registry_case();
    let val = bitaid_node::sats(arb::ENTRY_BOND);
    let tip = rt.rpc.height();

    let mut history: Vec<Envelope> = archs
        .iter()
        .enumerate()
        .map(|(i, ak)| {
            env_at(
                ak,
                tip,
                Msg::Announce {
                    role: "archivist".into(),
                    key: h32(ak),
                    url: format!("http://127.0.0.1:748{}", i + 1),
                },
            )
        })
        .collect();

    // Helper: register an entry bond under one-door `oracle1`, re-lock to `oracle2` with optional `new_pref`.
    let register_and_relock = |hist: &mut Vec<Envelope>,
                               arb_id: &Keypair,
                               s0: &Keypair,
                               s1: &Keypair,
                               cold: &Keypair,
                               new_pref: Option<&str>| {
        let fb0 = rt.rpc.height() + 900;
        let desc0 = ExternalBondDescriptor {
            scoped_keys: vec![h32(s0)],
            scoped_threshold: 1,
            cold_key: h32(cold),
            oracle_key: h32(&oracle1),
            fallback_height: fb0,
            sats: val,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let op0 = rt.rpc.fund(&desc0.script_pubkey().unwrap(), val).unwrap();
        let h_reg = rt.mine(1);
        let entry0 = Bond::single(op0, val, xo(s0), xo(cold), fb0, p2tr_spk(arb_id));
        let (_, ed0) = entry0.entry_seizure(&xo(&oracle1), None, &hx).unwrap();
        hist.push(env_at(
            arb_id,
            h_reg,
            Msg::SeatOffer {
                case_id: reg.clone(),
                tier: 0,
                bond: op0.to_string(),
                bond_scoped: h32(s0),
                bond_cold: h32(cold),
                bond_fallback: fb0,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: val,
                payout_spk: p2tr_spk(arb_id).to_hex_string(),
                twofa_sig: None,
            },
        ));
        hist.push(env_at(
            arb_id,
            h_reg,
            Msg::Forfeits {
                case_id: reg.clone(),
                tier: 0,
                stake: op0.to_string(),
                value: val,
                sigs: vec![hex::encode(sign_forfeit_leaf_digest(s0, &ed0))],
                holders: holders.clone(),
                preferred: String::new(),
            },
        ));
        let desc1 = ExternalBondDescriptor {
            scoped_keys: vec![h32(s1)],
            oracle_key: h32(&oracle2),
            fallback_height: fb0 + 20_000,
            ..desc0.clone()
        };
        let (rtx, _, req) = prepare_relock_request_with_preferred(
            hist,
            &rt.rpc,
            &h32(arb_id),
            op0,
            &desc0,
            val,
            &desc1,
            s1,
            Some(cold),
            None,
            new_pref,
        )
        .unwrap();
        (desc0, desc1, rtx, req)
    };

    // 1. Re-locked entry bond to two-door (oracle2, pref2) -> seized & moved through PREFERRED door.
    let (arb1, a1_s0, a1_s1, a1_cold) = (kp(141), kp(142), kp(143), kp(144));
    let (d1_0, d1_1, mut rtx1, req1) =
        register_and_relock(&mut history, &arb1, &a1_s0, &a1_s1, &a1_cold, Some(&h32(&pref2)));
    let h_req1 = rt.mine(1);

    // Anti-spoofing: one-door verifier (expected_preferred = None) and mismatched preferred key both refuse.
    let mut h_check1 = history.clone();
    h_check1.push(env_at(&arb1, h_req1, req1.clone()));
    let cosigned = HashMap::new();
    assert!(
        verify_relock_cosign(&h_check1, &rt.rpc, &rtx1, &h32(&oracle2), &cosigned, h_req1 + 100)
            .is_err(),
        "one-door verifier must reject non-empty preferred_key"
    );
    assert!(
        verify_relock_cosign_with_preferred(
            &h_check1,
            &rt.rpc,
            &rtx1,
            &h32(&oracle2),
            &cosigned,
            h_req1 + 100,
            Some(&h32(&evil_pref)),
        )
        .is_err(),
        "mismatched preferred_key must be rejected"
    );
    // preferred_key == oracle_key must be rejected.
    let bad_same_key = match req1.clone() {
        Msg::RelockRequest {
            case_id,
            old_op,
            new_op,
            old_desc,
            mut new_desc,
            moved_forfeits,
            entry_seizure,
            holders,
            cold_auth_sig,
        } => {
            new_desc.preferred_key = h32(&oracle2);
            Msg::RelockRequest {
                case_id,
                old_op,
                new_op,
                old_desc,
                new_desc,
                moved_forfeits,
                entry_seizure,
                holders,
                cold_auth_sig,
            }
        }
        _ => unreachable!(),
    };
    let mut h_same = history.clone();
    h_same.push(env_at(&arb1, h_req1, bad_same_key));
    assert!(
        verify_relock_cosign_with_preferred(
            &h_same,
            &rt.rpc,
            &rtx1,
            &h32(&oracle2),
            &cosigned,
            h_req1 + 100,
            Some(&h32(&oracle2)),
        )
        .is_err(),
        "preferred_key equal to oracle_key must be rejected"
    );

    history.push(env_at(&arb1, h_req1, req1.clone()));
    let (d1, rl1) = verify_relock_cosign_with_preferred(
        &history,
        &rt.rpc,
        &rtx1,
        &h32(&oracle2),
        &cosigned,
        h_req1 + 100,
        Some(&h32(&pref2)),
    )
    .expect("valid two-door relock accepted");
    history.push(env_at(&oracle1, h_req1, rl1));
    complete_relock_witness(&d1_0, &mut rtx1, &schnorr_sign(&a1_cold, &d1), &schnorr_sign(&oracle1, &d1)).unwrap();
    rt.rpc.package(&rtx1).expect("broadcast relock 1");
    rt.mine(1);
    let op1 = OutPoint::new(rtx1.compute_txid(), 0);

    // 2. Second re-locked entry bond to (oracle2, pref2) -> seized & moved through FALLBACK door.
    let (arb2, a2_s0, a2_s1, a2_cold) = (kp(151), kp(152), kp(153), kp(154));
    let (d2_0, d2_1, mut rtx2, req2) =
        register_and_relock(&mut history, &arb2, &a2_s0, &a2_s1, &a2_cold, Some(&h32(&pref2)));
    let h_req2 = rt.mine(1);
    history.push(env_at(&arb2, h_req2, req2.clone()));
    let (d2, rl2) = verify_relock_cosign_with_preferred(
        &history,
        &rt.rpc,
        &rtx2,
        &h32(&oracle2),
        &cosigned,
        h_req2 + 100,
        Some(&h32(&pref2)),
    )
    .unwrap();
    history.push(env_at(&oracle1, h_req2, rl2));
    complete_relock_witness(&d2_0, &mut rtx2, &schnorr_sign(&a2_cold, &d2), &schnorr_sign(&oracle1, &d2)).unwrap();
    rt.rpc.package(&rtx2).expect("broadcast relock 2");
    rt.mine(1);
    let op2 = OutPoint::new(rtx2.compute_txid(), 0);

    // 3. Third re-locked entry bond WITHOUT preferred_key -> one-door holding still works.
    let (arb3, a3_s0, a3_s1, a3_cold) = (kp(161), kp(162), kp(163), kp(164));
    let (d3_0, d3_1, mut rtx3, req3) =
        register_and_relock(&mut history, &arb3, &a3_s0, &a3_s1, &a3_cold, None);
    let h_req3 = rt.mine(1);
    history.push(env_at(&arb3, h_req3, req3.clone()));
    let (d3, rl3) =
        verify_relock_cosign(&history, &rt.rpc, &rtx3, &h32(&oracle2), &cosigned, h_req3 + 100)
            .unwrap();
    history.push(env_at(&oracle1, h_req3, rl3));
    complete_relock_witness(&d3_0, &mut rtx3, &schnorr_sign(&a3_cold, &d3), &schnorr_sign(&oracle1, &d3)).unwrap();
    rt.rpc.package(&rtx3).expect("broadcast relock 3 (no preferred_key)");
    rt.mine(1);
    let op3 = OutPoint::new(rtx3.compute_txid(), 0);

    // 4. Fourth entry bond attempting a rogue preferred_key under oracle2 is rejected by Replay::build.
    let (arb4, a4_s0, a4_s1, a4_cold) = (kp(171), kp(172), kp(173), kp(174));
    let (_d4_0, _d4_1, _rtx4, req4) =
        register_and_relock(&mut history, &arb4, &a4_s0, &a4_s1, &a4_cold, Some(&h32(&evil_pref)));
    let h_req4 = rt.mine(1);
    history.push(env_at(&arb4, h_req4, req4));

    // Build a case Alerted + Rostered under the two-door pool (oracle2, pref2) and verify Replay::build.
    let mut fx_case = setup_closed_responder_case(
        &rt,
        0xD3,
        &caller_kp,
        &resp_kp,
        &resp_sc,
        &resp_cold,
        &oracle2,
        &attest2,
        &archs[0],
        None,
        false,
        true,
    );
    fx_case.alerted.preferred_key = h32(&pref2);
    let mut full_hist = history.clone();
    full_hist.extend(fx_case.history.clone());
    let rp = Replay::build(&full_hist, &fx_case.alerted, &fx_case.rostered, &rt.rpc)
        .expect("replay succeeds with re-locked entry bonds");

    assert_eq!(rp.bond_oracle(&op1), xo(&oracle2));
    assert_eq!(
        rp.entry_preferred(&fx_case.alerted, &h32(&arb1), &op1, &xo(&oracle2)),
        Some(xo(&pref2))
    );
    assert_eq!(rp.entries[&h32(&arb1)].0.op, op1);

    assert_eq!(rp.bond_oracle(&op2), xo(&oracle2));
    assert_eq!(
        rp.entry_preferred(&fx_case.alerted, &h32(&arb2), &op2, &xo(&oracle2)),
        Some(xo(&pref2))
    );
    assert_eq!(rp.entries[&h32(&arb2)].0.op, op2);

    assert_eq!(rp.bond_oracle(&op3), xo(&oracle2));
    assert_eq!(
        rp.entry_preferred(&fx_case.alerted, &h32(&arb3), &op3, &xo(&oracle2)),
        None
    );
    assert_eq!(rp.entries[&h32(&arb3)].0.op, op3);

    assert_eq!(
        rp.entry_preferred(&fx_case.alerted, &h32(&arb4), &OutPoint::new(_rtx4.compute_txid(), 0), &xo(&oracle2)),
        None,
        "rogue preferred_key under case oracle must be ignored by replay"
    );

    // Spend 1: seize op1 -> two-door holding -> move via PREFERRED door on regtest.
    let es_sig1 = match req1 {
        Msg::RelockRequest { entry_seizure: Some(s), .. } => s,
        _ => unreachable!(),
    };
    let entry1 = Bond::single(op1, val, xo(&a1_s1), xo(&a1_cold), d1_1.fallback_height, p2tr_spk(&arb1));
    let (mut es_tx1, es_d1) = entry1.entry_seizure(&xo(&oracle2), Some(&xo(&pref2)), &hx).unwrap();
    entry1.witness(&xo(&oracle2), &mut es_tx1, &hex::decode(&es_sig1).unwrap(), &schnorr_sign(&oracle2, &es_d1));
    rt.rpc.package(&es_tx1).expect("broadcast two-door entry seizure 1");
    rt.mine(1);
    let after_seizure = |when: &str| {
        let rp = Replay::build(&full_hist, &fx_case.alerted, &fx_case.rostered, &rt.rpc).unwrap();
        let (b, _, hs) = rp.entries[&h32(&arb1)].clone();
        assert_eq!(b.op, op1, "{when}: replay still points at the re-locked bond, not the one it replaced");
        let pref = rp.entry_preferred(&fx_case.alerted, &h32(&arb1), &b.op, &rp.bond_oracle(&b.op));
        let (tx, _) = b.entry_seizure(&rp.bond_oracle(&b.op), pref.as_ref(), &hs).unwrap();
        assert_eq!(tx.compute_txid(), es_tx1.compute_txid(), "{when}: and rebuilds the seizure on chain");
    };
    after_seizure("seized");

    let seize1_spk = p2tr_spk(&kp(181));
    let (mut mv1, _mv1_fb_d) =
        arb::holding_move(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a1_cold), &es_tx1, val, &seize1_spk, None)
            .unwrap();
    let mv1_pd =
        arb::holding_preferred_digest(&xo(&oracle2), &xo(&pref2), &hx, &xo(&a1_cold), &mv1, val)
            .unwrap();
    // Ordinary key alone must fail on preferred door leaf.
    let mut mv1_bad = mv1.clone();
    arb::holding_preferred_witness(
        &xo(&oracle2),
        &xo(&pref2),
        &hx,
        &xo(&a1_cold),
        &mut mv1_bad,
        &schnorr_sign(&oracle2, &mv1_pd),
    )
    .unwrap();
    assert!(rt.rpc.package(&mv1_bad).is_err(), "ordinary key alone refused on preferred door");

    arb::holding_preferred_witness(
        &xo(&oracle2),
        &xo(&pref2),
        &hx,
        &xo(&a1_cold),
        &mut mv1,
        &schnorr_sign(&pref2, &mv1_pd),
    )
    .unwrap();
    let (tree1, _) = arb::holding_tree_with(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a1_cold)).unwrap();
    assert_eq!(
        arb::holding_door_of(&tree1, &mv1.input[0].witness),
        Some(bitaid_core::stall::Door::Preferred)
    );
    let mv1_id = rt.rpc.package(&mv1).expect("move via preferred door on regtest");
    rt.mine(1);
    after_seizure("moved");
    assert!(rt.rpc.tx_height(&mv1_id.to_string()).is_some());
    assert!(rt.rpc.received(&seize1_spk) >= val);

    // Spend 2: seize op2 -> two-door holding -> move via FALLBACK door (oracle2 + 2 of 3 archivists).
    let es_sig2 = match req2 {
        Msg::RelockRequest { entry_seizure: Some(s), .. } => s,
        _ => unreachable!(),
    };
    let entry2 = Bond::single(op2, val, xo(&a2_s1), xo(&a2_cold), d2_1.fallback_height, p2tr_spk(&arb2));
    let (mut es_tx2, es_d2) = entry2.entry_seizure(&xo(&oracle2), Some(&xo(&pref2)), &hx).unwrap();
    entry2.witness(&xo(&oracle2), &mut es_tx2, &hex::decode(&es_sig2).unwrap(), &schnorr_sign(&oracle2, &es_d2));
    rt.rpc.package(&es_tx2).expect("broadcast two-door entry seizure 2");
    rt.mine(1);

    let seize2_spk = p2tr_spk(&kp(182));
    let (mut mv2, mv2_d) =
        arb::holding_move(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a2_cold), &es_tx2, val, &seize2_spk, None)
            .unwrap();
    let os2 = schnorr_sign(&oracle2, &mv2_d);
    let mut mv2_short = mv2.clone();
    let one_arch = HashMap::from([(xo(&archs[0]), schnorr_sign(&archs[0], &mv2_d).to_vec())]);
    assert!(
        arb::holding_witness(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a2_cold), &mut mv2_short, &os2, &one_arch).is_none(),
        "oracle + 1 of 3 archivists must be refused by holding_witness"
    );
    // Also prove on regtest consensus that a raw 1-of-3 fallback witness stack is rejected.
    let (tree2, pol2) = arb::holding_tree_with(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a2_cold)).unwrap();
    let mut stack = vec![os2.to_vec()];
    for pk in pol2.devices.iter().rev() {
        let sig = if *pk == xo(&archs[0]) {
            schnorr_sign(&archs[0], &mv2_d).to_vec()
        } else {
            vec![]
        };
        stack.push(sig);
    }
    stack.push(tree2.scripts[0].to_bytes());
    stack.push(tree2.control(0).serialize());
    mv2_short.input[0].witness = Witness::from_slice(&stack);
    assert!(rt.rpc.package(&mv2_short).is_err(), "oracle + 1 of 3 archivists must be refused on regtest");

    let two_arch = HashMap::from([
        (xo(&archs[0]), schnorr_sign(&archs[0], &mv2_d).to_vec()),
        (xo(&archs[1]), schnorr_sign(&archs[1], &mv2_d).to_vec()),
    ]);
    arb::holding_witness(&xo(&oracle2), Some(&xo(&pref2)), &hx, &xo(&a2_cold), &mut mv2, &os2, &two_arch).unwrap();
    assert_eq!(
        arb::holding_door_of(&tree2, &mv2.input[0].witness),
        Some(bitaid_core::stall::Door::Fallback)
    );
    let mv2_id = rt.rpc.package(&mv2).expect("move via fallback door on regtest");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&mv2_id.to_string()).is_some());
    assert!(rt.rpc.received(&seize2_spk) >= val);

    // Spend 3: seize op3 -> one-door holding (no preferred_key) -> move via oracle2 + 2 of 3 archivists.
    let es_sig3 = match req3 {
        Msg::RelockRequest { entry_seizure: Some(s), .. } => s,
        _ => unreachable!(),
    };
    let entry3 = Bond::single(op3, val, xo(&a3_s1), xo(&a3_cold), d3_1.fallback_height, p2tr_spk(&arb3));
    let (mut es_tx3, es_d3) = entry3.entry_seizure(&xo(&oracle2), None, &hx).unwrap();
    entry3.witness(&xo(&oracle2), &mut es_tx3, &hex::decode(&es_sig3).unwrap(), &schnorr_sign(&oracle2, &es_d3));
    rt.rpc.package(&es_tx3).expect("broadcast one-door entry seizure 3");
    rt.mine(1);

    let seize3_spk = p2tr_spk(&kp(183));
    let (mut mv3, mv3_d) =
        arb::holding_move(&xo(&oracle2), None, &hx, &xo(&a3_cold), &es_tx3, val, &seize3_spk, None)
            .unwrap();
    let arch3_sigs = HashMap::from([
        (xo(&archs[0]), schnorr_sign(&archs[0], &mv3_d).to_vec()),
        (xo(&archs[1]), schnorr_sign(&archs[1], &mv3_d).to_vec()),
    ]);
    arb::holding_witness(&xo(&oracle2), None, &hx, &xo(&a3_cold), &mut mv3, &schnorr_sign(&oracle2, &mv3_d), &arch3_sigs).unwrap();
    let (plain3, _) = arb::holding_tree(&xo(&oracle2), &hx, &xo(&a3_cold)).unwrap();
    assert_eq!(arb::holding_door_of(&plain3, &mv3.input[0].witness), None);
    let mv3_id = rt.rpc.package(&mv3).expect("move one-door holding on regtest");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&mv3_id.to_string()).is_some());
    assert!(rt.rpc.received(&seize3_spk) >= val);
}

/// Bonds that already had two doors under an earlier pool `(oracle1, pref1)`, seen by a case of the
/// later pool `(oracle2, pref2)`: once re-locked, the seizure uses the later pool's preferred key; and
/// an arbitrator that named a key of its own under the earlier pool, then asked for a re-lock it never
/// completed, gets no preferred door out of it.
#[test]
fn t14_earlier_pool_preferred_key_never_comes_from_the_arbitrator_alone() {
    let rt = RegtestNode::start("t14");
    let (oracle1, pref1, oracle2, pref2, own) = (kp(121), kp(122), kp(123), kp(124), kp(125));
    let arch = kp(131);
    let hx = vec![xo(&arch)];
    let reg = arb::registry_case();
    let val = bitaid_node::sats(arb::ENTRY_BOND);
    let mut hist = vec![env_at(&arch, rt.rpc.height(), Msg::Announce { role: "archivist".into(), key: h32(&arch), url: "http://127.0.0.1:7481".into() })];
    let cosigned = HashMap::new();

    let mut relock = |hist: &mut Vec<Envelope>, base: u8, named: &Keypair, complete: bool| -> (Keypair, OutPoint, OutPoint) {
        let (who, s0, s1, cold) = (kp(base), kp(base + 1), kp(base + 2), kp(base + 3));
        let fb = rt.rpc.height() + 900;
        let d0 = ExternalBondDescriptor {
            scoped_keys: vec![h32(&s0)],
            scoped_threshold: 1,
            cold_key: h32(&cold),
            oracle_key: h32(&oracle1),
            fallback_height: fb,
            sats: val,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let op0 = rt.rpc.fund(&d0.script_pubkey().unwrap(), val).unwrap();
        let h = rt.mine(1);
        let b0 = Bond::single(op0, val, xo(&s0), xo(&cold), fb, p2tr_spk(&who));
        let (_, ed) = b0.entry_seizure(&xo(&oracle1), Some(&xo(named)), &hx).unwrap();
        hist.push(env_at(&who, h, Msg::SeatOffer {
            case_id: reg.clone(),
            tier: 0,
            bond: op0.to_string(),
            bond_scoped: h32(&s0),
            bond_cold: h32(&cold),
            bond_fallback: fb,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: val,
            payout_spk: p2tr_spk(&who).to_hex_string(),
            twofa_sig: None,
        }));
        hist.push(env_at(&who, h, Msg::Forfeits {
            case_id: reg.clone(),
            tier: 0,
            stake: op0.to_string(),
            value: val,
            sigs: vec![hex::encode(sign_forfeit_leaf_digest(&s0, &ed))],
            holders: vec![h32(&arch)],
            preferred: h32(named),
        }));
        let d1 = ExternalBondDescriptor { scoped_keys: vec![h32(&s1)], oracle_key: h32(&oracle2), fallback_height: fb + 20_000, ..d0.clone() };
        let (mut tx, _, req) = prepare_relock_request_with_preferred(
            hist, &rt.rpc, &h32(&who), op0, &d0, val, &d1, &s1, Some(&cold), None, Some(&h32(&pref2)),
        )
        .unwrap();
        let h = rt.mine(1);
        hist.push(env_at(&who, h, req));
        if complete {
            let (d, done) = verify_relock_cosign_with_preferred(hist, &rt.rpc, &tx, &h32(&oracle2), &cosigned, h + 100, Some(&h32(&pref2)))
                .expect("a two-door bond re-locks to the later pool");
            hist.push(env_at(&oracle1, h, done));
            complete_relock_witness(&d0, &mut tx, &schnorr_sign(&cold, &d), &schnorr_sign(&oracle1, &d)).unwrap();
            rt.rpc.package(&tx).unwrap();
            rt.mine(1);
        }
        (who, op0, OutPoint::new(tx.compute_txid(), 0))
    };
    let (honest, _, honest_new) = relock(&mut hist, 141, &pref1, true);
    let (rogue, rogue_old, _) = relock(&mut hist, 151, &own, false);

    let mut fx = setup_closed_responder_case(
        &rt, 0xD4, &kp(126), &kp(127), &kp(128), &kp(129), &oracle2, &kp(130), &arch, None, false, true,
    );
    fx.alerted.preferred_key = h32(&pref2);
    hist.extend(fx.history.clone());
    let rp = Replay::build(&hist, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();

    assert_eq!(rp.entries[&h32(&honest)].0.op, honest_new);
    assert_eq!(rp.entry_preferred(&fx.alerted, &h32(&honest), &honest_new, &xo(&oracle2)), Some(xo(&pref2)));

    assert_eq!(
        rp.entry_preferred(&fx.alerted, &h32(&rogue), &rogue_old, &xo(&oracle1)),
        None,
        "a preferred key only the arbitrator named, under an earlier pool, must never open a door"
    );

    // A case of the earlier pool itself: that pool co-signed the honest move, so the later pool's key
    // counts; the arbitrator that named its own key is not on this pool's record at all.
    let mut fx1 = setup_closed_responder_case(
        &rt, 0xD5, &kp(161), &kp(162), &kp(163), &kp(164), &oracle1, &kp(165), &arch, None, false, true,
    );
    fx1.alerted.preferred_key = h32(&pref1);
    hist.extend(fx1.history.clone());
    let rp1 = Replay::build(&hist, &fx1.alerted, &fx1.rostered, &rt.rpc).unwrap();
    assert_eq!(rp1.entries[&h32(&honest)].0.op, honest_new);
    assert_eq!(rp1.entry_preferred(&fx1.alerted, &h32(&honest), &honest_new, &xo(&oracle2)), Some(xo(&pref2)));
    assert!(!rp1.entries.contains_key(&h32(&rogue)));
}
