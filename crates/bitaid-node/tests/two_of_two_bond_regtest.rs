//! End-to-end Bitcoin Core 31.1 regtest suite for 2-of-2 KeyPolicy bonds (P_phone + P_home).
//!
//! Covers:
//! - `b01`: 2-of-2 Taproot `bond_with` acceptance, `case::check_roster` (2-of-2 accepted, 1-of-1 refused),
//!   Home Node `light_server::handle_forfeit_cosign_request` (`is_own`, `HomePolicy` manual/area/caps
//!   refusals and approval), rejection of phone-only `Forfeits`, and real 2-of-2 `CHECKSIGADD`
//!   forfeiture settled on regtest.
//! - `b02`: Cold-key manual BIP-371 PSBT re-lock of a 2-of-2 bond (`[P_phone0, P_home0] -> [P_phone1, P_home1]`)
//!   inside hold via `prepare_relock_request_with_signers` + real Bitcoin Core 31.1 descriptor wallet,
//!   followed by on-chain settlement of the moved 2-of-2 `CHECKSIGADD` forfeiture on `new_op`.

use bitaid_core::outputs::{funding, funding_leaf};
use bitaid_core::txbuild;
use bitaid_node::arb::{self, Bond, Replay};
use bitaid_node::case::{self, AcceptInfo, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::external_bond::ExternalBondDescriptor;
use bitaid_node::home_policy::{HomePolicy, PolicyTracker};
use bitaid_node::light_server::handle_forfeit_cosign_request;
use bitaid_node::relock::{
    attach_oracle_sig_to_relock_psbt, build_relock_psbt, extract_cold_sig_from_relock_psbt,
    finalize_relock_psbt, prepare_relock_request_with_signers, sign_forfeit_leaf_digest,
    verify_relock_cosign,
};
use bitaid_node::wire::{self, Act, Ballot, Class, Envelope, Fault, Msg, Severity, Template};
use bitaid_node::withdraw::{psbt_from_base64, psbt_to_base64};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{Network, OutPoint, PrivateKey, ScriptBuf, Witness};
use h3o::{LatLng, Resolution};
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
            "bitaid-2of2-{}-{}-{}",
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
        let checksum = info["checksum"].as_str().expect("descriptor checksum");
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
        assert_eq!(
            imp[0]["success"],
            json!(true),
            "importdescriptors failed: {imp}"
        );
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
        review_pct: Some(0),
        min_labor_score: 0,
        refund_xpub,
        stepdown_if_unfilled: false,
        service_offer: None,
        seat_classes: vec![],
        stall: None,
    }
}

struct TwoOfTwoFixture {
    alert_raw: Vec<u8>,
    roster_raw: Vec<u8>,
    alerted: Alerted,
    rostered: Rostered,
    accept_info: AcceptInfo,
    payout_spk: ScriptBuf,
    seizure_spk: ScriptBuf,
    bond_op: OutPoint,
    bond_value: u64,
    bond_desc: ExternalBondDescriptor,
    history: Vec<Envelope>,
}

#[allow(clippy::too_many_arguments)]
fn setup_2of2_case(
    rt: &RegtestNode,
    case_seed: u8,
    caller_kp: &Keypair,
    resp_id_kp: &Keypair,
    p_phone_kp: &Keypair,
    p_home_kp: &Keypair,
    cold_kp: &Keypair,
    oracle_kp: &Keypair,
    attest_kp: &Keypair,
    arch_kp: &Keypair,
) -> TwoOfTwoFixture {
    let secp = Secp256k1::new();
    let case_id = hex::encode([case_seed; 32]);
    let caller_wallet_kp = kp(case_seed.wrapping_add(50));
    let caller_scoped_kp = kp(case_seed.wrapping_add(51));
    let caller_musig_kp = kp(case_seed.wrapping_add(52));
    let resp_musig_kp = kp(case_seed.wrapping_add(53));

    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string();
    let tmpl = test_template(refund_xpub);
    let funding_sats: u64 = tmpl.pots.iter().sum();
    let tip = rt.rpc.height();
    let fb = tip + 20_000;

    let ftree = funding(
        &secp,
        &xo(&caller_wallet_kp),
        &xo(&caller_scoped_kp),
        &xo(oracle_kp),
        fb,
    );
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    let bond_sats = 1_000_000u64;
    let bf = tip + 15_000;
    let bond_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(p_phone_kp), h32(p_home_kp)],
        scoped_threshold: 2,
        cold_key: h32(cold_kp),
        oracle_key: h32(oracle_kp),
        fallback_height: bf,
        sats: bond_sats,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let bond_op = rt
        .rpc
        .fund(&bond_desc.script_pubkey().unwrap(), bond_sats)
        .unwrap();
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
            wallet_sig: hex::encode(reg_sig),
        },
    );

    let cell = LatLng::new(13.6929, -89.2182)
        .unwrap()
        .to_cell(Resolution::Eight)
        .to_string();
    let alert_msg = Msg::Alert {
        case_id: case_id.clone(),
        cell,
        registration: wire::b64(&reg_bytes),
        template: tmpl.clone(),
        pre_trigger: hex::encode([0xabu8; 32]),
        place: case::place_commitment(&case_id, 13.6929, -89.2182, "salty"),
        sent_ms: 0,
    };
    let alert_raw = wire::sign(caller_kp, h_funded, alert_msg.clone());
    let alert_env = wire::verify(&alert_raw).unwrap();
    let oracle_id = case::pool_id(&h32(oracle_kp), &h32(attest_kp));
    let alerted = Alerted::check(
        &h32(caller_kp),
        &alert_msg,
        |op| rt.rpc.output(op),
        &oracle_id,
    )
    .unwrap();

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
        bond_scoped_keys: bond_desc.scoped_keys.clone(),
        bond_scoped_threshold: Some(2),
        payout_spk: payout_spk.to_hex_string(),
        mode: "walk".into(),
        claimed_eta_secs: 60,
        lat: None,
        lon: None,
        accuracy_m: None,
        offered_packages: vec![],
        twofa_sig: None,
    };
    let accept_info = AcceptInfo {
        musig_key: resp_musig_hex.clone(),
        payout_spk: payout_spk.to_hex_string(),
        bond: bond_op.to_string(),
        bond_scoped: bond_desc.scoped_keys[0].clone(),
        bond_cold: bond_desc.cold_key.clone(),
        bond_fallback: bond_desc.fallback_height,
        bond_scoped_keys: bond_desc.scoped_keys.clone(),
        bond_scoped_threshold: Some(2),
        offered_packages: vec![],
        claimed_eta_secs: 0,
        accept_hash: String::new(),
        twofa_sig: None,
        twofa_digest: None,
    };

    let nonces = vec![
        hex::encode(kp(140).public_key().serialize()),
        hex::encode(kp(141).public_key().serialize()),
        hex::encode(kp(142).public_key().serialize()),
    ];
    let roster_prelim = Msg::Roster {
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
    };
    let mut rostered = Rostered::from_msg(&roster_prelim).unwrap();
    let inc_tx = case::incident_tx(&alerted, &rostered);
    rostered.incident_txid = inc_tx.compute_txid();
    let roster_msg = Msg::Roster {
        case_id: case_id.clone(),
        set_version: 0,
        seats: vec![h32(resp_id_kp)],
        musig_keys: vec![resp_musig_hex],
        payout_spks: vec![payout_spk.to_hex_string()],
        oracle_nonces: nonces,
        refund_height: h_funded + tmpl.refund_delay,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: vec![h32(arch_kp)],
        caller_musig: caller_musig_hex,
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
    let roster_raw = wire::sign(caller_kp, h_funded, roster_msg.clone());
    let roster_env = wire::verify(&roster_raw).unwrap();

    let mut inc_signed = inc_tx;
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

    let history = vec![
        env_at(
            arch_kp,
            h_funded,
            Msg::Announce {
                role: "archivist".into(),
                key: h32(arch_kp),
                url: "http://127.0.0.1:7481".into(),
            },
        ),
        alert_env,
        env_at(resp_id_kp, h_funded, accept_msg),
        roster_env,
        env_at(
            resp_id_kp,
            h_inc,
            Msg::OnScene {
                case_id: case_id.clone(),
                lat: 13.6929,
                lon: -89.2182,
                accuracy_m: 10.0,
                at_secs: 1,
            },
        ),
    ];

    TwoOfTwoFixture {
        alert_raw,
        roster_raw,
        alerted,
        rostered,
        accept_info,
        payout_spk,
        seizure_spk,
        bond_op,
        bond_value: bond_sats,
        bond_desc,
        history,
    }
}

/// Completes a Tier-1 arbitration ruling finding seat 0 guilty of a Lapse fault so `Replay::penalties()` fires.
fn settle_tier1_fault_ruling(
    rt: &RegtestNode,
    history: &mut Vec<Envelope>,
    alerted: &Alerted,
    caller_kp: &Keypair,
    oracle_kp: &Keypair,
) {
    let tip = rt.rpc.height();
    let arb_kps = vec![kp(150), kp(151), kp(152)];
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
            fallback_height: tip + 15_000,
            sats: bitaid_node::sats(arb::ENTRY_BOND),
            scoped_secret_hex: None,
            cold_origin: None,
        };
        let reg_rec =
            bitaid_node::ledger::register_record(&xo(&ab_kp), &xo(&ac_kp), desc.fallback_height, 0);
        let b_op = rt
            .rpc
            .fund_with_record(
                &desc.script_pubkey().unwrap(),
                bitaid_node::sats(arb::ENTRY_BOND),
                &reg_rec,
            )
            .unwrap();
        let h_off = rt.mine(1);
        let pspk = p2tr_spk(akp);
        payouts.insert(h32(akp), pspk.clone());
        history.push(env_at(
            akp,
            h_off,
            Msg::SeatOffer {
                case_id: alerted.case_hex.clone(),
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

    let fee = arb::seat_fee(alerted.template.arb_fee, 1);
    let esc_amt = arb::panel_size(1) as u64 * fee;
    let lock = tip + arb::post_lock() + 100;
    let esc_spk = arb::escrow(
        &xo(caller_kp),
        lock,
        OutPoint::default(),
        0,
        ScriptBuf::new(),
    )
    .tree(&xo(oracle_kp))
    .script_pubkey();
    let rec =
        bitaid_node::ledger::post_record(&alerted.case_id, 1, fee as u32, &xo(caller_kp), lock);
    let post_op = rt.rpc.fund_with_record(&esc_spk, esc_amt, &rec).unwrap();
    let h_open = rt.mine(1);
    history.push(env_at(
        caller_kp,
        h_open,
        Msg::Escalate {
            case_id: alerted.case_hex.clone(),
            tier: 1,
            reason: "disputed".into(),
            post: post_op.txid.to_string(),
        },
    ));

    let draw_h = h_open + bitaid_node::draw_blocks();
    let h_draw = rt.mine(bitaid_node::draw_blocks() + bitaid_node::draw_depth() + 1);
    let hash = rt.rpc.block_hash(draw_h).unwrap();
    let seats = arb::draw(&hash, &alerted.case_hex, 1, &offers, arb::panel_size(1));
    history.push(env_at(
        caller_kp,
        h_draw,
        Msg::Seated {
            case_id: alerted.case_hex.clone(),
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
        history.push(env_at(
            caller_kp,
            h_fee,
            Msg::FeePaid {
                case_id: alerted.case_hex.clone(),
                tier: 1,
                txid: f_op.txid.to_string(),
            },
        ));
    }

    let fault_ballot = Ballot {
        acts: vec![Act {
            seat: 0,
            class: Class::Documentation,
            footage: None,
        }],
        outcome_achieved: false,
        misuse: false,
        faults: vec![Fault {
            seat: 0,
            severity: Severity::Lapse,
            harmed: None,
        }],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let mut reveals_in = Vec::new();
    let mut reveals_vec: Vec<(String, Ballot)> = Vec::new();
    let commit_h = rt.rpc.height() + 1;
    for (i, akp) in arb_kps.iter().enumerate() {
        let salt = [0x40 + i as u8; 32];
        let comm = fault_ballot.commitment(&salt, &h32(akp));
        history.push(env_at(
            akp,
            commit_h,
            Msg::VerdictCommit {
                case_id: alerted.case_hex.clone(),
                tier: 1,
                commitment: hex::encode(comm),
                twofa_sig: None,
            },
        ));
        history.push(env_at(
            akp,
            commit_h + 1,
            Msg::VerdictReveal {
                case_id: alerted.case_hex.clone(),
                tier: 1,
                verdict: fault_ballot.clone(),
                salt: hex::encode(salt),
            },
        ));
        reveals_in.push(h32(akp));
        reveals_vec.push((h32(akp), fault_ballot.clone()));
    }
    let tc_spk = p2tr_spk(caller_kp);
    let comm_hash = arb::tier_commitment(&alerted.case_hex, 1, &seats, &reveals_vec);
    let tc_op = rt
        .rpc
        .fund_with_record(
            &tc_spk,
            1_000,
            &bitaid_node::ledger::tier_record(&alerted.case_hex, 1, &comm_hash),
        )
        .unwrap();
    let h_commit = rt.mine(1);
    history.push(env_at(
        caller_kp,
        h_commit,
        Msg::TierCommitted {
            case_id: alerted.case_hex.clone(),
            tier: 1,
            txid: tc_op.txid.to_string(),
            revealed: reveals_in,
            committed: vec![],
        },
    ));
    history.push(env_at(
        oracle_kp,
        h_commit,
        Msg::AttestShare {
            case_id: alerted.case_hex.clone(),
            pot: 0,
            share: "00".repeat(32),
        },
    ));
}

#[test]
fn b01_two_of_two_bond_accept_forfeit_and_policy_refusal() {
    let rt = RegtestNode::start("b01");
    let (caller, resp_id, p_phone, p_home, cold, oracle, attest, arch) =
        (kp(1), kp(2), kp(3), kp(4), kp(5), kp(6), kp(7), kp(8));
    let mut fx = setup_2of2_case(
        &rt, 11, &caller, &resp_id, &p_phone, &p_home, &cold, &oracle, &attest, &arch,
    );

    // 1. case::check_roster accepts the 2-of-2 AcceptInfo, refuses 1-of-1 claim on the 2-of-2 outpoint.
    let acc_ok = HashMap::from([(h32(&resp_id), fx.accept_info.clone())]);
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &acc_ok,
        |op| rt.rpc.utxo(op),
        rt.rpc.height(),
        1_000_000,
        100,
        &HashMap::new(),
    )
    .is_ok());

    let mut acc_bad_1of1 = fx.accept_info.clone();
    acc_bad_1of1.bond_scoped_keys = vec![];
    acc_bad_1of1.bond_scoped_threshold = None;
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &HashMap::from([(h32(&resp_id), acc_bad_1of1)]),
        |op| rt.rpc.utxo(op),
        rt.rpc.height(),
        1_000_000,
        100,
        &HashMap::new(),
    )
    .is_err());

    // 2. Build link-local ForfeitCosignRequest as phone would send to Home Node.
    let cosign_req = Msg::ForfeitCosignRequest {
        id: "req1".into(),
        case_id: fx.alerted.case_hex.clone(),
        bond_op: fx.bond_op.to_string(),
        bond_scoped_keys: fx.bond_desc.scoped_keys.clone(),
        bond_scoped_threshold: 2,
        bond_cold: h32(&cold),
        bond_fallback: fx.bond_desc.fallback_height,
        bond_payout_spk: fx.payout_spk.to_hex_string(),
        alert_raw: fx.alert_raw.clone(),
        roster_raw: fx.roster_raw.clone(),
    };

    let mut tracker = PolicyTracker::new();
    let good_policy = HomePolicy {
        area_lat: Some(13.6929),
        area_lon: Some(-89.2182),
        area_radius_km: 15.0,
        ..HomePolicy::default()
    };

    // Unpaired device refused.
    assert!(handle_forfeit_cosign_request(
        &p_home,
        &rt.rpc,
        &h32(&resp_id),
        false,
        true,
        &cosign_req,
        &good_policy,
        &mut tracker,
        Some((13.6929, -89.2182)),
        1_700_000_000,
    )
    .is_err());

    // Missing independent gossip log match refused when require_log_match = true.
    assert!(handle_forfeit_cosign_request(
        &p_home,
        &rt.rpc,
        &h32(&resp_id),
        true,
        false,
        &cosign_req,
        &good_policy,
        &mut tracker,
        Some((13.6929, -89.2182)),
        1_700_000_000,
    )
    .is_err());

    // Manual confirmation mode refused.
    let manual_policy = HomePolicy {
        cosign_mode: "manual_confirm".into(),
        ..good_policy.clone()
    };
    assert!(handle_forfeit_cosign_request(
        &p_home,
        &rt.rpc,
        &h32(&resp_id),
        true,
        true,
        &cosign_req,
        &manual_policy,
        &mut tracker,
        Some((13.6929, -89.2182)),
        1_700_000_000,
    )
    .is_err());

    // Out-of-radius alert refused.
    let tight_policy = HomePolicy {
        area_lat: Some(0.0),
        area_lon: Some(0.0),
        area_radius_km: 1.0,
        ..good_policy.clone()
    };
    assert!(handle_forfeit_cosign_request(
        &p_home,
        &rt.rpc,
        &h32(&resp_id),
        true,
        true,
        &cosign_req,
        &tight_policy,
        &mut tracker,
        Some((0.0, 0.0)),
        1_700_000_000,
    )
    .is_err());

    // Valid paired + log match + within limits approved & returns Home Node signatures!
    let home_sigs = handle_forfeit_cosign_request(
        &p_home,
        &rt.rpc,
        &h32(&resp_id),
        true,
        true,
        &cosign_req,
        &good_policy,
        &mut tracker,
        Some((13.6929, -89.2182)),
        1_700_000_000,
    )
    .expect("Home Node must approve and sign 2-of-2 forfeitures");

    // 3. Phone signature ALONE is rejected by Replay::build.
    let bond_2of2 = Bond::with_policy(
        fx.bond_op,
        fx.bond_value,
        wire::bond_policy_from_fields(
            &fx.bond_desc.scoped_keys[0],
            &fx.bond_desc.scoped_keys,
            Some(2),
        )
        .unwrap(),
        xo(&cold),
        fx.bond_desc.fallback_height,
        fx.payout_spk.clone(),
    );
    let ds = arb::attendee_forfeit_digests_for_case(
        &fx.alerted,
        &bond_2of2,
        &xo(&oracle),
        arb::loser_fee(&fx.alerted),
        &fx.seizure_spk,
    );
    assert_eq!(home_sigs.len(), ds.len());
    let phone_only_sigs: Vec<String> = ds
        .iter()
        .map(|d| hex::encode(schnorr_sign(&p_phone, d)))
        .collect();

    // Settle attending vote as loser_pays so Tier-0 forfeiture is due.
    let mut ballot_h = fx.history.clone();
    let bh = rt.rpc.height() + 1;
    let b_resp = Ballot {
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
    let b_caller = Ballot {
        acts: vec![Act {
            seat: 0,
            class: Class::None,
            footage: None,
        }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let s1 = [0x11u8; 32];
    let s2 = [0x22u8; 32];
    ballot_h.push(env_at(
        &resp_id,
        bh,
        Msg::BallotCommit {
            case_id: fx.alerted.case_hex.clone(),
            commitment: hex::encode(b_resp.commitment(&s1, &h32(&resp_id))),
        },
    ));
    ballot_h.push(env_at(
        &caller,
        bh,
        Msg::BallotCommit {
            case_id: fx.alerted.case_hex.clone(),
            commitment: hex::encode(b_caller.commitment(&s2, &h32(&caller))),
        },
    ));
    ballot_h.push(env_at(
        &resp_id,
        bh + 1,
        Msg::BallotReveal {
            case_id: fx.alerted.case_hex.clone(),
            ballot: b_resp,
            salt: hex::encode(s1),
        },
    ));
    ballot_h.push(env_at(
        &caller,
        bh + 1,
        Msg::BallotReveal {
            case_id: fx.alerted.case_hex.clone(),
            ballot: b_caller,
            salt: hex::encode(s2),
        },
    ));
    settle_tier1_fault_ruling(&rt, &mut ballot_h, &fx.alerted, &caller, &oracle);

    let mut hist_phone_only = ballot_h.clone();
    hist_phone_only.push(env_at(
        &resp_id,
        bh,
        Msg::Forfeits {
            case_id: fx.alerted.case_hex.clone(),
            tier: 0,
            stake: fx.bond_op.to_string(),
            value: fx.bond_value,
            sigs: phone_only_sigs,
            holders: vec![],
            preferred: String::new(),
        },
    ));
    let rp_bad = Replay::build(&hist_phone_only, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert!(
        rp_bad.penalties().is_empty(),
        "1-of-1 phone sig must not satisfy 2-of-2 bond"
    );

    // 4. Combined [P_phone, P_home] forfeitures pass Replay::build AND settle on Bitcoin Core regtest!
    let combined_sigs: Vec<String> = ds
        .iter()
        .zip(home_sigs.iter())
        .map(|(d, hs_hex)| {
            let hs = <[u8; 64]>::try_from(hex::decode(hs_hex).unwrap().as_slice()).unwrap();
            let ps = schnorr_sign(&p_phone, d);
            Bond::encode_policy_sigs(&[Some(ps), Some(hs)])
        })
        .collect();
    fx.history = ballot_h;
    fx.history.push(env_at(
        &resp_id,
        bh,
        Msg::Forfeits {
            case_id: fx.alerted.case_hex.clone(),
            tier: 0,
            stake: fx.bond_op.to_string(),
            value: fx.bond_value,
            sigs: combined_sigs,
            holders: vec![],
            preferred: String::new(),
        },
    ));
    let rp_good = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp_good.penalties();
    assert_eq!(pens.len(), 1);
    let mut pen_tx = pens[0].tx.clone();
    let osig = schnorr_sign(&oracle, &pens[0].digest);
    assert!(pens[0]
        .bond
        .witness_from_pre(&xo(&oracle), &mut pen_tx, &pens[0].pre, &osig));
    let pen_txid = rt
        .rpc
        .package(&pen_tx)
        .expect("broadcast 2-of-2 CHECKSIGADD forfeiture");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&pen_txid.to_string()).is_some());
    assert!(rt.rpc.received(&fx.seizure_spk) >= pens[0].amount);
}

#[test]
fn b02_two_of_two_bond_cold_psbt_relock_and_moved_2of2_forfeit_on_chain() {
    let rt = RegtestNode::start("b02");
    let (caller, resp_id, p_phone0, p_home0, p_phone1, p_home1, cold, oracle, attest, arch) = (
        kp(21),
        kp(22),
        kp(23),
        kp(24),
        kp(25),
        kp(26),
        kp(27),
        kp(28),
        kp(29),
        kp(30),
    );
    let mut fx = setup_2of2_case(
        &rt, 21, &caller, &resp_id, &p_phone0, &p_home0, &cold, &oracle, &attest, &arch,
    );

    let bond_2of2 = Bond::with_policy(
        fx.bond_op,
        fx.bond_value,
        wire::bond_policy_from_fields(
            &fx.bond_desc.scoped_keys[0],
            &fx.bond_desc.scoped_keys,
            Some(2),
        )
        .unwrap(),
        xo(&cold),
        fx.bond_desc.fallback_height,
        fx.payout_spk.clone(),
    );
    let ds = arb::attendee_forfeit_digests_for_case(
        &fx.alerted,
        &bond_2of2,
        &xo(&oracle),
        arb::loser_fee(&fx.alerted),
        &fx.seizure_spk,
    );
    let combined_sigs: Vec<String> = ds
        .iter()
        .map(|d| {
            Bond::encode_policy_sigs(&[
                Some(schnorr_sign(&p_phone0, d)),
                Some(schnorr_sign(&p_home0, d)),
            ])
        })
        .collect();
    let bh = rt.rpc.height() + 1;
    let b_resp = Ballot {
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
    let b_caller = Ballot {
        acts: vec![Act {
            seat: 0,
            class: Class::None,
            footage: None,
        }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let s1 = [0x31u8; 32];
    let s2 = [0x32u8; 32];
    fx.history.push(env_at(
        &resp_id,
        bh - 1,
        Msg::Forfeits {
            case_id: fx.alerted.case_hex.clone(),
            tier: 0,
            stake: fx.bond_op.to_string(),
            value: fx.bond_value,
            sigs: combined_sigs,
            holders: vec![],
            preferred: String::new(),
        },
    ));
    fx.history.push(env_at(
        &resp_id,
        bh,
        Msg::BallotCommit {
            case_id: fx.alerted.case_hex.clone(),
            commitment: hex::encode(b_resp.commitment(&s1, &h32(&resp_id))),
        },
    ));
    fx.history.push(env_at(
        &caller,
        bh,
        Msg::BallotCommit {
            case_id: fx.alerted.case_hex.clone(),
            commitment: hex::encode(b_caller.commitment(&s2, &h32(&caller))),
        },
    ));
    fx.history.push(env_at(
        &resp_id,
        bh + 1,
        Msg::BallotReveal {
            case_id: fx.alerted.case_hex.clone(),
            ballot: b_resp,
            salt: hex::encode(s1),
        },
    ));
    fx.history.push(env_at(
        &caller,
        bh + 1,
        Msg::BallotReveal {
            case_id: fx.alerted.case_hex.clone(),
            ballot: b_caller,
            salt: hex::encode(s2),
        },
    ));
    settle_tier1_fault_ruling(&rt, &mut fx.history, &fx.alerted, &caller, &oracle);

    // Advance past 144-block re-lock cooldown, still inside 12,960-block hold.
    rt.mine(145);
    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&p_phone1), h32(&p_home1)],
        scoped_threshold: 2,
        cold_key: h32(&cold),
        oracle_key: h32(&oracle),
        fallback_height: fx.bond_desc.fallback_height + 20_000,
        sats: fx.bond_value,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (rtx, relock_d, base_req) = prepare_relock_request_with_signers(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.bond_op,
        &fx.bond_desc,
        fx.bond_value,
        &new_desc,
        &[&p_phone1, &p_home1],
        None,
        None,
    )
    .unwrap();

    // Real Bitcoin Core 31.1 blank descriptor wallet (holding ONLY cold's WIF) signs the v3+P2A relock PSBT!
    let psbt_unsigned =
        build_relock_psbt(&fx.bond_desc, fx.bond_op, fx.bond_value, rtx.clone(), None).unwrap();
    let cold_wallet = rt.create_cold_wallet(
        "cold_2of2_b02",
        &fx.bond_desc.public_fallback_descriptor(),
        &cold,
    );
    let proc_res = cold_wallet
        .wcall(
            "walletprocesspsbt",
            json!([psbt_to_base64(&psbt_unsigned), true, "DEFAULT"]),
        )
        .expect("Core walletprocesspsbt on 2-of-2 bond relock PSBT");
    let mut psbt_signed = psbt_from_base64(proc_res["psbt"].as_str().unwrap()).unwrap();
    let cold_sig = extract_cold_sig_from_relock_psbt(&psbt_signed, &fx.bond_desc)
        .unwrap()
        .expect("cold signature from Core wallet");

    let authed_req = match base_req {
        Msg::RelockRequest {
            case_id,
            old_op,
            new_op,
            old_desc,
            new_desc,
            moved_forfeits,
            entry_seizure,
            holders,
            ..
        } => Msg::RelockRequest {
            case_id,
            old_op,
            new_op,
            old_desc,
            new_desc,
            moved_forfeits,
            entry_seizure,
            holders,
            cold_auth_sig: Some(hex::encode(cold_sig.to_vec())),
        },
        _ => unreachable!(),
    };
    let h_req = rt.rpc.height();
    fx.history.push(env_at(&resp_id, h_req, authed_req));
    let (cosign_d, relocked_msg) = verify_relock_cosign(
        &fx.history,
        &rt.rpc,
        &rtx,
        &h32(&oracle),
        &HashMap::new(),
        h_req + 100,
    )
    .unwrap();
    assert_eq!(cosign_d, relock_d);
    fx.history.push(env_at(&oracle, h_req, relocked_msg));
    let osig = schnorr_sign(&oracle, &cosign_d);
    attach_oracle_sig_to_relock_psbt(&mut psbt_signed, &fx.bond_desc, &osig).unwrap();

    let finalized_rust = finalize_relock_psbt(&psbt_signed, &fx.bond_desc).unwrap();
    let fin_core = cold_wallet
        .call("finalizepsbt", json!([psbt_to_base64(&psbt_signed)]))
        .unwrap();
    assert_eq!(fin_core["complete"], json!(true));
    assert_eq!(
        serialize_hex(&finalized_rust),
        fin_core["hex"].as_str().unwrap()
    );

    rt.rpc
        .package(&finalized_rust)
        .expect("broadcast 2-of-2 bond relock package");
    rt.mine(1);
    let new_op = OutPoint::new(finalized_rust.compute_txid(), 0);
    assert!(rt.rpc.confirmed_utxo(&new_op).is_some());

    // Moved 2-of-2 forfeiture resolves onto new_op and confirms on regtest!
    let rp_after = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let pens = rp_after.penalties();
    assert_eq!(pens.len(), 1);
    assert_eq!(pens[0].bond.op, new_op);
    assert_eq!(pens[0].bond.scoped_threshold, 2);
    assert_eq!(pens[0].bond.scoped_keys.len(), 2);
    let mut pen_tx = pens[0].tx.clone();
    assert!(pens[0].bond.witness_from_pre(
        &xo(&oracle),
        &mut pen_tx,
        &pens[0].pre,
        &schnorr_sign(&oracle, &pens[0].digest)
    ));
    let pen_txid = rt
        .rpc
        .package(&pen_tx)
        .expect("broadcast moved 2-of-2 forfeiture on new_op");
    rt.mine(1);
    assert!(rt.rpc.tx_height(&pen_txid.to_string()).is_some());
    assert!(rt.rpc.received(&fx.seizure_spk) >= pens[0].amount);
}
