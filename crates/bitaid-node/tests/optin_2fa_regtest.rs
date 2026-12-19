//! End-to-end Bitcoin Core 31.1 regtest suite for opt-in network 2FA (Spec Appendix B.4, PR #62).
//!
//! Covers:
//! - `t01`: Enrolled responder `Accept` without or with invalid `twofa_sig` is rejected by
//!   `twofa::verify_envelope` and `case::check_roster`; valid `twofa_sig` is seated and settles;
//!   non-enrolled responder is unaffected.
//! - `t02`: Enrolled arbitrator `SeatOffer` and `VerdictCommit` without or with invalid `twofa_sig`
//!   are excluded by `arb::Replay::build` (including from the verdict tally); valid `twofa_sig`
//!   seats and counts; non-enrolled arbitrators are unaffected.
//! - `t03`: Malware holding identity key cannot overwrite via bare `TwoFaEnrol` or remove via
//!   `TwoFaRemove`; replay of old `TwoFaRemove` after re-enrolment is ignored; removal by active
//!   2FA key or registered cold key (`W_op`) succeeds.

use bitaid_core::outputs::{bond, funding, funding_leaf};
use bitaid_core::txbuild;
use bitaid_node::arb::{self, Replay};
use bitaid_node::case::{self, AcceptInfo, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::twofa;
use bitaid_node::twofa_signer::{self, SignerPayload, SignerRequest};
use bitaid_node::wire::{self, Act, Ballot, Class, Envelope, Fault, Msg, Severity, Template};
use bitcoin::secp256k1::{Keypair, PublicKey, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::{Address, CompressedPublicKey, Network, OutPoint, ScriptBuf, Witness};
use ed25519_dalek::SigningKey as EdSigningKey;
use h3o::{LatLng, Resolution};
use p256::ecdsa::SigningKey as P256SigningKey;
use serde_json::json;
use std::collections::HashMap;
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
            "bitaid-2fa-net-{}-{}-{}",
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
    let sig = secp.sign_schnorr(&bitcoin::secp256k1::Message::from_digest(*d), k);
    *sig.as_ref()
}

fn p2tr_spk(k: &Keypair) -> ScriptBuf {
    ScriptBuf::new_p2tr(&Secp256k1::verification_only(), xo(k), None)
}

fn env_at(k: &Keypair, h: u32, msg: Msg) -> Envelope {
    wire::verify(&wire::sign(k, h, msg)).unwrap()
}

fn test_template() -> Template {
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
        refund_xpub: "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string(),
        stepdown_if_unfilled: false,
        service_offer: None,
        seat_classes: vec![],
        stall: None,
    }
}

struct CaseSetup {
    case_id: [u8; 32],
    case_hex: String,
    alerted: Alerted,
    rostered: Rostered,
    history: Vec<Envelope>,
    payout_spks: HashMap<String, ScriptBuf>,
}

fn setup_case_with_accepts(
    rt: &RegtestNode,
    caller: &Keypair,
    resp1: &Keypair,
    r1_bond_kp: &Keypair,
    r1_cold: &Keypair,
    r1_twofa: Option<&Keypair>,
    resp2: &Keypair,
    r2_bond_kp: &Keypair,
    r2_cold: &Keypair,
    oracle: &Keypair,
    attest: &Keypair,
    arch: &Keypair,
) -> CaseSetup {
    let secp = Secp256k1::new();
    let tip = rt.rpc.height();
    let fb = tip + 20_000;
    let oracle_id = case::pool_id(&h32(oracle), &h32(attest));
    let caller_wallet_kp = kp(0x70);
    let caller_scoped_kp = kp(0x71);

    let f_tree = funding(
        &secp,
        &xo(&caller_wallet_kp),
        &xo(&caller_scoped_kp),
        &xo(oracle),
        fb,
    );
    let reg_rec =
        bitaid_node::ledger::register_record(&xo(&caller_scoped_kp), &xo(&caller_wallet_kp), fb, 0);
    let f_op = rt
        .rpc
        .fund_with_record(&f_tree.script_pubkey(), 250_000, &reg_rec)
        .expect("fund caller");

    let r1_tree = bond(&secp, &xo(r1_bond_kp), &xo(r1_cold), &xo(oracle), fb);
    let r1_op = rt
        .rpc
        .fund(&r1_tree.script_pubkey(), 1_000_000)
        .expect("fund r1 bond");
    let r2_tree = bond(&secp, &xo(r2_bond_kp), &xo(r2_cold), &xo(oracle), fb);
    let r2_op = rt
        .rpc
        .fund(&r2_tree.script_pubkey(), 1_000_000)
        .expect("fund r2 bond");
    rt.mine(1);

    let mut history = Vec::new();
    let reg = arb::registry_case();
    let h_enrol = rt.rpc.height();
    if let Some(tkp) = r1_twofa {
        history.push(env_at(
            resp1,
            h_enrol,
            Msg::TwoFaEnrol {
                case_id: reg.clone(),
                scheme: "bip340".into(),
                twofa_pubkey: h32(tkp),
                credential_id: None,
                rp_id: None,
                derivation_path: None,
                proof: twofa::sign_enrol(tkp, &xo(resp1), Some(&xo(r1_cold))),
                cold_key: Some(h32(r1_cold)),
            },
        ));
    }

    let case_id = [0x62u8; 32];
    let case_hex = hex::encode(case_id);
    let cell = LatLng::new(13.6929, -89.2182)
        .unwrap()
        .to_cell(Resolution::Eight)
        .to_string();
    let tpl = test_template();
    let digest = case::registration_digest(&h32(&caller_scoped_kp), &tpl, &f_op.to_string());
    let reg_bytes = wire::sign(
        caller,
        h_enrol,
        Msg::Registration {
            funding: f_op.to_string(),
            funding_value: 250_000,
            wallet_key: h32(&caller_wallet_kp),
            scoped_key: h32(&caller_scoped_kp),
            oracle_key: h32(oracle),
            attest_key: h32(attest),
            preferred_key: String::new(),
            fallback_height: fb,
            template: tpl.clone(),
            wallet_sig: hex::encode(schnorr_sign(&caller_wallet_kp, &digest)),
        },
    );
    let alert_msg = Msg::Alert {
        case_id: case_hex.clone(),
        cell,
        registration: wire::b64(&reg_bytes),
        template: tpl.clone(),
        pre_trigger: hex::encode([0xabu8; 32]),
        place: case::place_commitment(&case_hex, 13.6929, -89.2182, "salt"),
        sent_ms: 0,
    };
    let h_alert = rt.mine(1);
    history.push(env_at(caller, h_alert, alert_msg.clone()));
    let alerted =
        Alerted::check(&h32(caller), &alert_msg, |op| rt.rpc.output(op), &oracle_id).unwrap();

    let (r1_mk, r2_mk, c_mk) = (kp(0x81), kp(0x82), kp(0x83));
    let p1 = p2tr_spk(resp1);
    let p2 = p2tr_spk(resp2);

    let acc1_unsigned = Msg::Accept {
        case_id: case_hex.clone(),
        musig_key: hex::encode(r1_mk.public_key().serialize()),
        bond: r1_op.to_string(),
        bond_scoped: h32(r1_bond_kp),
        bond_cold: h32(r1_cold),
        bond_fallback: fb,
        bond_scoped_keys: vec![],
        bond_scoped_threshold: None,
        payout_spk: p1.to_hex_string(),
        mode: "walk".into(),
        claimed_eta_secs: 60,
        lat: Some(13.6930),
        lon: Some(-89.2182),
        accuracy_m: Some(10.0),
        offered_packages: vec![],
        twofa_sig: None,
    };
    let acc1 = match r1_twofa {
        Some(tkp) => twofa::attach_sig(
            acc1_unsigned.clone(),
            twofa::sign_msg(tkp, &acc1_unsigned).unwrap(),
        ),
        None => acc1_unsigned,
    };
    let acc2 = Msg::Accept {
        case_id: case_hex.clone(),
        musig_key: hex::encode(r2_mk.public_key().serialize()),
        bond: r2_op.to_string(),
        bond_scoped: h32(r2_bond_kp),
        bond_cold: h32(r2_cold),
        bond_fallback: fb,
        bond_scoped_keys: vec![],
        bond_scoped_threshold: None,
        payout_spk: p2.to_hex_string(),
        mode: "walk".into(),
        claimed_eta_secs: 80,
        lat: Some(13.6931),
        lon: Some(-89.2182),
        accuracy_m: Some(10.0),
        offered_packages: vec![],
        twofa_sig: None,
    };

    let nonces = vec![
        hex::encode(kp(0x91).public_key().serialize()),
        hex::encode(kp(0x92).public_key().serialize()),
        hex::encode(kp(0x93).public_key().serialize()),
    ];
    let caller_musig_hex = hex::encode(c_mk.public_key().serialize());
    let roster_prelim = Msg::Roster {
        case_id: case_hex.clone(),
        set_version: 0,
        seats: vec![h32(resp1), h32(resp2)],
        musig_keys: vec![
            hex::encode(r1_mk.public_key().serialize()),
            hex::encode(r2_mk.public_key().serialize()),
        ],
        payout_spks: vec![p1.to_hex_string(), p2.to_hex_string()],
        oracle_nonces: nonces.clone(),
        refund_height: rt.rpc.height() + tpl.refund_delay,
        incident_txid: format!("{:064x}", 0),
        sealed_keys: vec![],
        archivists: vec![h32(arch)],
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
    rostered.incident_txid = case::incident_tx(&alerted, &rostered).compute_txid();
    let roster_final = Msg::Roster {
        case_id: case_hex.clone(),
        set_version: 0,
        seats: vec![h32(resp1), h32(resp2)],
        musig_keys: vec![
            hex::encode(r1_mk.public_key().serialize()),
            hex::encode(r2_mk.public_key().serialize()),
        ],
        payout_spks: vec![p1.to_hex_string(), p2.to_hex_string()],
        oracle_nonces: nonces,
        refund_height: rostered.refund_height,
        incident_txid: rostered.incident_txid.to_string(),
        sealed_keys: vec![],
        archivists: vec![h32(arch)],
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

    let h_acc = rt.mine(1);
    history.push(env_at(resp1, h_acc, acc1));
    history.push(env_at(resp2, h_acc, acc2));
    history.push(env_at(caller, h_acc, roster_final));

    let inc_tx = case::incident_tx(&alerted, &rostered);
    let sig_c = schnorr_sign(
        &caller_scoped_kp,
        &txbuild::scriptspend_digest(
            &inc_tx,
            0,
            &[txbuild::txout(250_000, f_tree.script_pubkey())],
            &f_tree.scripts[funding_leaf::ACCEPT],
        ),
    );
    let sig_o = schnorr_sign(
        oracle,
        &txbuild::scriptspend_digest(
            &inc_tx,
            0,
            &[txbuild::txout(250_000, f_tree.script_pubkey())],
            &f_tree.scripts[funding_leaf::ACCEPT],
        ),
    );
    let mut signed_inc = inc_tx;
    let inc_script = &f_tree.scripts[funding_leaf::ACCEPT];
    let cb = f_tree.control(funding_leaf::ACCEPT);
    signed_inc.input[0].witness = Witness::from_slice(&[
        sig_o.to_vec(),
        sig_c.to_vec(),
        inc_script.to_bytes(),
        cb.serialize(),
    ]);
    let inc_txid = rt.rpc.package(&signed_inc).expect("broadcast incident");
    let h_inc = rt.mine(1);
    history.push(env_at(
        caller,
        h_inc,
        Msg::Incident {
            case_id: case_hex.clone(),
            txid: inc_txid.to_string(),
        },
    ));

    let payout_spks = HashMap::from([(h32(resp1), p1), (h32(resp2), p2)]);
    CaseSetup {
        case_id,
        case_hex,
        alerted,
        rostered,
        history,
        payout_spks,
    }
}

#[test]
fn t01_enrolled_responder_accept_requires_valid_2fa_sig() {
    let rt = RegtestNode::start("t01");
    let (caller, r1, r1_b, r1_c, r1_2fa, r2, r2_b, r2_c, oracle, attest, arch) = (
        kp(1),
        kp(2),
        kp(3),
        kp(4),
        kp(5),
        kp(6),
        kp(7),
        kp(8),
        kp(9),
        kp(10),
        kp(11),
    );
    let fx = setup_case_with_accepts(
        &rt,
        &caller,
        &r1,
        &r1_b,
        &r1_c,
        Some(&r1_2fa),
        &r2,
        &r2_b,
        &r2_c,
        &oracle,
        &attest,
        &arch,
    );
    let tip = rt.rpc.height();
    let twofa_keys = twofa::active_keys_at(&fx.history, tip);
    assert_eq!(twofa_keys.len(), 1);

    // Valid 2FA signature on r1 + unsigned r2 (not enrolled) -> roster passes.
    let valid_accepts: HashMap<String, AcceptInfo> = fx
        .history
        .iter()
        .filter_map(|e| {
            if matches!(e.msg, Msg::Accept { .. }) {
                twofa::verify_envelope(&fx.history, e, tip).ok()?;
                AcceptInfo::from_msg(&e.msg).map(|info| (e.sender.clone(), info))
            } else {
                None
            }
        })
        .collect();
    assert_eq!(valid_accepts.len(), 2);
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &valid_accepts,
        |op| rt.rpc.utxo(op),
        tip,
        1_000_000,
        100,
        &twofa_keys,
    )
    .is_ok());

    // 1. Enrolled responder Accept WITHOUT twofa_sig -> refused!
    let r1_env_valid = fx
        .history
        .iter()
        .find(|e| e.sender == h32(&r1) && matches!(e.msg, Msg::Accept { .. }))
        .unwrap();
    let unsigned_msg = match &r1_env_valid.msg {
        Msg::Accept {
            case_id,
            musig_key,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            mode,
            claimed_eta_secs,
            lat,
            lon,
            accuracy_m,
            offered_packages,
            ..
        } => Msg::Accept {
            case_id: case_id.clone(),
            musig_key: musig_key.clone(),
            bond: bond.clone(),
            bond_scoped: bond_scoped.clone(),
            bond_cold: bond_cold.clone(),
            bond_fallback: *bond_fallback,
            bond_scoped_keys: bond_scoped_keys.clone(),
            bond_scoped_threshold: *bond_scoped_threshold,
            payout_spk: payout_spk.clone(),
            mode: mode.clone(),
            claimed_eta_secs: *claimed_eta_secs,
            lat: *lat,
            lon: *lon,
            accuracy_m: *accuracy_m,
            offered_packages: offered_packages.clone(),
            twofa_sig: None,
        },
        _ => unreachable!(),
    };
    let unsigned_env = env_at(&r1, tip, unsigned_msg.clone());
    assert!(twofa::verify_envelope(&fx.history, &unsigned_env, tip).is_err());
    let mut missing_sig_accepts = valid_accepts.clone();
    missing_sig_accepts.insert(h32(&r1), AcceptInfo::from_msg(&unsigned_msg).unwrap());
    let err_missing = case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &missing_sig_accepts,
        |op| rt.rpc.utxo(op),
        tip,
        1_000_000,
        100,
        &twofa_keys,
    )
    .unwrap_err();
    assert!(
        err_missing.contains("2FA signature"),
        "unexpected err: {err_missing}"
    );

    // 2. Enrolled responder Accept WITH wrong-key twofa_sig -> refused!
    let bad_sig_msg = twofa::attach_sig(
        unsigned_msg.clone(),
        twofa::sign_msg(&r2, &unsigned_msg).unwrap(),
    );
    let bad_env = env_at(&r1, tip, bad_sig_msg.clone());
    assert!(twofa::verify_envelope(&fx.history, &bad_env, tip).is_err());
    let mut bad_sig_accepts = valid_accepts.clone();
    bad_sig_accepts.insert(h32(&r1), AcceptInfo::from_msg(&bad_sig_msg).unwrap());
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &bad_sig_accepts,
        |op| rt.rpc.utxo(op),
        tip,
        1_000_000,
        100,
        &twofa_keys,
    )
    .is_err());

    // 3. Spare-phone offline Signer Mode (`bip340`): recomputes digest from displayed fields,
    //    refuses tampered digest, and valid response passes check_roster & verify_envelope.
    let signer_digest = twofa::action_digest(&unsigned_msg).unwrap();
    let mut bad_req = SignerRequest {
        v: 1,
        kind: "accept".into(),
        case_id: fx.case_hex.clone(),
        digest: "00".repeat(32),
        payload: SignerPayload::Accept {
            msg: unsigned_msg.clone(),
            dist_m: Some(12),
            reward_sats: 100_000,
            bond_sats: 1_000_000,
            lat: Some(13.6930),
            lon: Some(-89.2182),
            cell: None,
        },
    };
    assert!(twofa_signer::sign_verified_request(&r1_2fa, &bad_req).is_err());
    bad_req.digest = hex::encode(signer_digest);
    let signer_resp = twofa_signer::sign_verified_request(&r1_2fa, &bad_req).unwrap();
    let signer_frames = twofa_signer::encode_response_qr(&signer_resp, 180).unwrap();
    let signer_decoded = twofa_signer::decode_response_qr(&signer_frames).unwrap();
    let acc_via_signer = twofa::attach_sig(unsigned_msg.clone(), signer_decoded.sig_hex);
    assert!(twofa::verify_envelope(&fx.history, &env_at(&r1, tip, acc_via_signer), tip).is_ok());

    // 4. Enrolled YubiKey responder (`fido2-es256`) on the same live regtest roster:
    //    missing User-Presence (UP) flag & wrong RP ID are refused; valid WebAuthn & CTAP2 pass!
    let p256_sk = P256SigningKey::from_slice(&[0x55u8; 32]).unwrap();
    let sec1_65: [u8; 65] = p256_sk
        .verifying_key()
        .to_encoded_point(false)
        .as_bytes()
        .try_into()
        .unwrap();
    let cose_es256 = hex::encode(twofa::encode_cose_es256(&sec1_65));
    let fido_key = twofa::TwoFaKey::from_wire(
        "fido2-es256",
        &cose_es256,
        Some("cred-t01"),
        Some("bitaid"),
        None,
    )
    .unwrap();
    let d_enrol_r2 = twofa::enrol_digest_key(&xo(&r2), &fido_key, Some(&xo(&r2_c)));
    let fido_enrol = env_at(
        &r2,
        tip,
        Msg::TwoFaEnrol {
            case_id: arb::registry_case(),
            scheme: "fido2-es256".into(),
            twofa_pubkey: cose_es256,
            credential_id: Some("cred-t01".into()),
            rp_id: Some("bitaid".into()),
            derivation_path: None,
            proof: twofa::sign_fido2_es256_ctap(&p256_sk, "bitaid", &d_enrol_r2, 0x01),
            cold_key: Some(h32(&r2_c)),
        },
    );
    let mut fido_hist = fx.history.clone();
    fido_hist.push(fido_enrol);
    let fido_keys = twofa::active_keys_at(&fido_hist, tip);
    assert!(matches!(
        fido_keys.get(&h32(&r2)),
        Some(twofa::TwoFaKey::Fido2Es256 { .. })
    ));

    let r2_unsigned = match &valid_accepts[&h32(&r2)] {
        AcceptInfo {
            musig_key,
            bond,
            bond_scoped,
            bond_cold,
            bond_fallback,
            bond_scoped_keys,
            bond_scoped_threshold,
            payout_spk,
            ..
        } => Msg::Accept {
            case_id: fx.case_hex.clone(),
            musig_key: musig_key.clone(),
            bond: bond.clone(),
            bond_scoped: bond_scoped.clone(),
            bond_cold: bond_cold.clone(),
            bond_fallback: *bond_fallback,
            bond_scoped_keys: bond_scoped_keys.clone(),
            bond_scoped_threshold: *bond_scoped_threshold,
            payout_spk: payout_spk.clone(),
            mode: "walk".into(),
            claimed_eta_secs: 80,
            lat: Some(13.6931),
            lon: Some(-89.2182),
            accuracy_m: Some(10.0),
            offered_packages: vec![],
            twofa_sig: None,
        },
    };
    let r2_digest = twofa::action_digest(&r2_unsigned).unwrap();

    // Missing UP flag -> refused
    let r2_no_up = twofa::attach_sig(
        r2_unsigned.clone(),
        twofa::sign_fido2_es256_ctap(&p256_sk, "bitaid", &r2_digest, 0x00),
    );
    assert!(twofa::verify_envelope(&fido_hist, &env_at(&r2, tip, r2_no_up), tip).is_err());

    // Wrong RP ID -> refused
    let r2_wrong_rp = twofa::attach_sig(
        r2_unsigned.clone(),
        twofa::sign_fido2_es256_webauthn(&p256_sk, "phishing.example", &r2_digest, 0x01),
    );
    assert!(twofa::verify_envelope(&fido_hist, &env_at(&r2, tip, r2_wrong_rp), tip).is_err());

    // Valid CTAP2 assertion -> verify_envelope AND case::check_roster pass!
    let r2_ok = twofa::attach_sig(
        r2_unsigned,
        twofa::sign_fido2_es256_ctap(&p256_sk, "bitaid", &r2_digest, 0x01),
    );
    assert!(twofa::verify_envelope(&fido_hist, &env_at(&r2, tip, r2_ok.clone()), tip).is_ok());
    let mut fido_accepts = valid_accepts;
    fido_accepts.insert(h32(&r2), AcceptInfo::from_msg(&r2_ok).unwrap());
    assert!(case::check_roster(
        &fx.alerted,
        &fx.rostered,
        &fido_accepts,
        |op| rt.rpc.utxo(op),
        tip,
        1_000_000,
        100,
        &fido_keys,
    )
    .is_ok());
}

#[test]
fn t02_enrolled_arbitrator_seat_offer_and_verdict_commit_require_valid_2fa_sig() {
    let rt = RegtestNode::start("t02");
    let (caller, r1, r1_b, r1_c, r2, r2_b, r2_c, oracle, attest, arch) = (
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
    let mut fx = setup_case_with_accepts(
        &rt, &caller, &r1, &r1_b, &r1_c, None, &r2, &r2_b, &r2_c, &oracle, &attest, &arch,
    );

    let secp = Secp256k1::new();
    let tip = rt.rpc.height();
    let reg = arb::registry_case();
    let arb_enrolled = kp(31);
    let hww_sk = SecretKey::from_slice(&[0x32u8; 32]).unwrap();
    let hww_pk = PublicKey::from_secret_key(&secp, &hww_sk);
    let hww_addr = Address::p2wpkh(&CompressedPublicKey(hww_pk), Network::Regtest).to_string();
    let arb_plain1 = kp(33);
    let arb_plain2 = kp(34);
    let arbs = [&arb_enrolled, &arb_plain1, &arb_plain2];

    let h_enrol = rt.rpc.height();
    let btc_key = twofa::TwoFaKey::from_wire(
        "btc-message",
        &hww_addr,
        None,
        None,
        Some("m/84'/1'/0'/0/0"),
    )
    .unwrap();
    let d_enrol = twofa::enrol_digest_key(&xo(&arb_enrolled), &btc_key, None);
    let enrol_text = twofa::btc_enrol_text(&xo(&arb_enrolled), None, &d_enrol);
    let enrol_sig = twofa::sign_btc_message(&hww_sk, &enrol_text, twofa::BtcMsgAddrKind::P2wpkh);
    fx.history.push(env_at(
        &arb_enrolled,
        h_enrol,
        Msg::TwoFaEnrol {
            case_id: reg.clone(),
            scheme: "btc-message".into(),
            twofa_pubkey: hww_addr,
            credential_id: None,
            rp_id: None,
            derivation_path: Some("m/84'/1'/0'/0/0".into()),
            proof: enrol_sig,
            cold_key: None,
        },
    ));

    let fee = arb::seat_fee(fx.alerted.template.arb_fee, 1);
    let esc_amt = arb::panel_size(1) as u64 * fee;
    let lock = tip + arb::post_lock() + 100;
    let esc_spk = arb::escrow(&xo(&caller), lock, OutPoint::default(), 0, ScriptBuf::new())
        .tree(&xo(&oracle))
        .script_pubkey();
    let post_rec = bitaid_node::ledger::post_record(&fx.case_id, 1, fee as u32, &xo(&caller), lock);
    let post_op = rt
        .rpc
        .fund_with_record(&esc_spk, esc_amt, &post_rec)
        .unwrap();
    let h_open = rt.mine(1);
    fx.history.push(env_at(
        &caller,
        h_open,
        Msg::Escalate {
            case_id: fx.case_hex.clone(),
            tier: 1,
            reason: "dispute".into(),
            post: post_op.txid.to_string(),
        },
    ));

    let mut payouts = HashMap::new();
    let mut offers = Vec::new();
    let mut enrolled_offer_unsigned = None;
    for (idx, &akp) in arbs.iter().enumerate() {
        let ab = kp(40 + idx as u8);
        let ac = kp(50 + idx as u8);
        let fb = tip + 20_000;
        let desc = bond(&secp, &xo(&ab), &xo(&ac), &xo(&oracle), fb);
        let reg_rec = bitaid_node::ledger::register_record(&xo(&ab), &xo(&ac), fb, 0);
        let b_op = rt
            .rpc
            .fund_with_record(
                &desc.script_pubkey(),
                bitaid_node::sats(arb::ENTRY_BOND),
                &reg_rec,
            )
            .unwrap();
        let h_off = rt.mine(1);
        let pspk = p2tr_spk(akp);
        payouts.insert(h32(akp), pspk.clone());
        let unsigned = Msg::SeatOffer {
            case_id: fx.case_hex.clone(),
            tier: 1,
            bond: b_op.to_string(),
            bond_scoped: h32(&ab),
            bond_cold: h32(&ac),
            bond_fallback: fb,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: bitaid_node::sats(arb::ENTRY_BOND),
            payout_spk: pspk.to_hex_string(),
            twofa_sig: None,
        };
        if idx == 0 {
            enrolled_offer_unsigned = Some((h_off, unsigned));
        } else {
            fx.history.push(env_at(akp, h_off, unsigned));
        }
        offers.push(h32(akp));
    }

    // 1. Enrolled btc-message arbitrator SeatOffer WITHOUT valid 2FA signature is ignored.
    let (h_off0, off0_unsigned) = enrolled_offer_unsigned.unwrap();
    let mut hist_bad_offer = fx.history.clone();
    hist_bad_offer.push(env_at(&arb_enrolled, h_off0, off0_unsigned.clone()));
    let rp_bad = Replay::build(&hist_bad_offer, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert!(!rp_bad.tiers[&1].offers.contains_key(&h32(&arb_enrolled)));
    assert_eq!(rp_bad.tiers[&1].offers.len(), 2);

    // 2. Enrolled btc-message arbitrator SeatOffer WITH signed text IS counted & seated!
    let d_off0 = twofa::action_digest(&off0_unsigned).unwrap();
    let off0_text =
        twofa::btc_seat_text(&fx.case_hex, 1, bitaid_node::sats(arb::ENTRY_BOND), &d_off0);
    let off0_sig = serde_json::to_string(&twofa::BtcMessagePayload {
        text: off0_text.clone(),
        sig: twofa::sign_btc_message(&hww_sk, &off0_text, twofa::BtcMsgAddrKind::P2wpkh),
    })
    .unwrap();
    let off0_signed = twofa::attach_sig(off0_unsigned, off0_sig);
    fx.history.push(env_at(&arb_enrolled, h_off0, off0_signed));

    let draw_h = h_open + bitaid_node::draw_blocks();
    let h_draw = rt.mine(bitaid_node::draw_blocks() + bitaid_node::draw_depth() + 1);
    let hash = rt.rpc.block_hash(draw_h).unwrap();
    let seats = arb::draw(&hash, &fx.case_hex, 1, &offers, arb::panel_size(1));
    fx.history.push(env_at(
        &caller,
        h_draw,
        Msg::Seated {
            case_id: fx.case_hex.clone(),
            tier: 1,
            height: draw_h,
            block_hash: hash,
            offers,
            seats: seats.clone(),
            refund_spk: p2tr_spk(&caller).to_hex_string(),
            sealed_keys: vec![],
        },
    ));
    for s in &seats {
        let f_op = rt.rpc.fund(&payouts[s], fee).unwrap();
        let h_fee = rt.mine(1);
        fx.history.push(env_at(
            &caller,
            h_fee,
            Msg::FeePaid {
                case_id: fx.case_hex.clone(),
                tier: 1,
                txid: f_op.txid.to_string(),
            },
        ));
    }

    // 3. Malware sends a fake 65B BIP-137 VerdictCommit first (signed by attacker's key);
    //    VerdictCommit stays BLIND on wire (no ballot text), and reveal-time btc-message
    //    verification rejects the fake commit AND STILL lets the honest commit+reveal count!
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
    let clean_ballot = Ballot {
        acts: vec![Act {
            seat: 0,
            class: Class::Intervention,
            footage: None,
        }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let commit_h = rt.rpc.height() + 1;

    let bad_salt = [0x99u8; 32];
    let bad_comm = hex::encode(clean_ballot.commitment(&bad_salt, &h32(&arb_enrolled)));
    let bad_vc_unsigned = Msg::VerdictCommit {
        case_id: fx.case_hex.clone(),
        tier: 1,
        commitment: bad_comm,
        twofa_sig: None,
    };
    let attacker_sk = SecretKey::from_slice(&[0x77u8; 32]).unwrap();
    let d_bad = twofa::action_digest(&bad_vc_unsigned).unwrap();
    let fake_sig = twofa::sign_btc_message(
        &attacker_sk,
        &twofa::btc_verdict_text(&fx.case_hex, 1, &clean_ballot, &d_bad),
        twofa::BtcMsgAddrKind::P2wpkh,
    );
    let bad_vc_signed = twofa::attach_sig(bad_vc_unsigned, fake_sig);
    fx.history
        .push(env_at(&arb_enrolled, commit_h, bad_vc_signed));
    fx.history.push(env_at(
        &arb_enrolled,
        commit_h + 1,
        Msg::VerdictReveal {
            case_id: fx.case_hex.clone(),
            tier: 1,
            verdict: clean_ballot,
            salt: hex::encode(bad_salt),
        },
    ));

    let mut reveals_vec = Vec::new();
    for (i, &akp) in [&arb_plain1, &arb_plain2].iter().enumerate() {
        let salt = [0x41 + i as u8; 32];
        let comm = hex::encode(fault_ballot.commitment(&salt, &h32(akp)));
        fx.history.push(env_at(
            akp,
            commit_h,
            Msg::VerdictCommit {
                case_id: fx.case_hex.clone(),
                tier: 1,
                commitment: comm,
                twofa_sig: None,
            },
        ));
        fx.history.push(env_at(
            akp,
            commit_h + 1,
            Msg::VerdictReveal {
                case_id: fx.case_hex.clone(),
                tier: 1,
                verdict: fault_ballot.clone(),
                salt: hex::encode(salt),
            },
        ));
        reveals_vec.push((h32(akp), fault_ballot.clone()));
    }
    let rp_before_signed = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(
        rp_before_signed.tiers[&1].reveals.len(),
        2,
        "forged btc-message VerdictCommit must NOT count"
    );
    assert!(
        !rp_before_signed.tiers[&1]
            .committers
            .contains(&h32(&arb_enrolled)),
        "forged btc-message VerdictCommit must NOT shadow or count"
    );

    // 4. Honest HWW-signed blind VerdictCommit + VerdictReveal counts in tally!
    let good_salt = [0x43u8; 32];
    let good_comm = hex::encode(fault_ballot.commitment(&good_salt, &h32(&arb_enrolled)));
    let vc_unsigned = Msg::VerdictCommit {
        case_id: fx.case_hex.clone(),
        tier: 1,
        commitment: good_comm,
        twofa_sig: None,
    };
    let d_vc = twofa::action_digest(&vc_unsigned).unwrap();
    let v_text = twofa::btc_verdict_text(&fx.case_hex, 1, &fault_ballot, &d_vc);
    assert!(v_text.contains("R1:doc+lapse out:no caller:none"));
    let v_sig = twofa::sign_btc_message(&hww_sk, &v_text, twofa::BtcMsgAddrKind::P2wpkh);
    // Blind commit invariant: twofa_sig on wire is bare BIP-137 signature, never contains ballot words.
    assert!(!v_sig.contains("BITAID VERDICT"));
    let vc_signed = twofa::attach_sig(vc_unsigned, v_sig);
    fx.history.push(env_at(&arb_enrolled, commit_h, vc_signed));
    fx.history.push(env_at(
        &arb_enrolled,
        commit_h + 1,
        Msg::VerdictReveal {
            case_id: fx.case_hex.clone(),
            tier: 1,
            verdict: fault_ballot.clone(),
            salt: hex::encode(good_salt),
        },
    ));
    reveals_vec.push((h32(&arb_enrolled), fault_ballot.clone()));

    let comm_hash = arb::tier_commitment(&fx.case_hex, 1, &seats, &reveals_vec);
    let tc_op = rt
        .rpc
        .fund_with_record(
            &p2tr_spk(&caller),
            1_000,
            &bitaid_node::ledger::tier_record(&fx.case_hex, 1, &comm_hash),
        )
        .unwrap();
    let h_commit = rt.mine(1);
    fx.history.push(env_at(
        &caller,
        h_commit,
        Msg::TierCommitted {
            case_id: fx.case_hex.clone(),
            tier: 1,
            txid: tc_op.txid.to_string(),
            revealed: arbs.iter().map(|k| h32(k)).collect(),
            committed: vec![],
        },
    ));
    let rp_after = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp_after.tiers[&1].reveals.len(), 3);
    assert!(rp_after.tiers[&1].committed);
    assert_eq!(fx.payout_spks.len(), 2);
}

#[test]
fn t03_malware_cannot_remove_or_overwrite_2fa_key_cold_and_2fa_keys_can() {
    let rt = RegtestNode::start("t03");
    let reg = arb::registry_case();
    let id = kp(61);
    let cold = kp(62);
    let secp = Secp256k1::new();
    let ed_sk = EdSigningKey::from_bytes(&[0x63u8; 32]);
    let cose_ed = hex::encode(twofa::encode_cose_eddsa(&ed_sk.verifying_key().to_bytes()));
    let ed_key = twofa::TwoFaKey::from_wire(
        "fido2-eddsa",
        &cose_ed,
        Some("cred-ed"),
        Some("bitaid"),
        None,
    )
    .unwrap();
    let hww_sk = SecretKey::from_slice(&[0x64u8; 32]).unwrap();
    let hww_addr = Address::p2wpkh(
        &CompressedPublicKey(PublicKey::from_secret_key(&secp, &hww_sk)),
        Network::Regtest,
    )
    .to_string();
    let btc_key = twofa::TwoFaKey::from_wire(
        "btc-message",
        &hww_addr,
        None,
        None,
        Some("m/84'/1'/0'/0/0"),
    )
    .unwrap();
    let attacker = kp(65);
    let id_xo = xo(&id);
    let cold_xo = xo(&cold);
    let mut history = Vec::new();

    let h0 = rt.rpc.height();
    let d_enrol_ed = twofa::enrol_digest_key(&id_xo, &ed_key, Some(&cold_xo));
    history.push(env_at(
        &id,
        h0,
        Msg::TwoFaEnrol {
            case_id: reg.clone(),
            scheme: "fido2-eddsa".into(),
            twofa_pubkey: cose_ed.clone(),
            credential_id: Some("cred-ed".into()),
            rp_id: Some("bitaid".into()),
            derivation_path: None,
            proof: twofa::sign_fido2_eddsa_ctap(&ed_sk, "bitaid", &d_enrol_ed, 0x01),
            cold_key: Some(h32(&cold)),
        },
    ));
    let h1 = rt.mine(1);

    // Malware holding id overwrites with bare TwoFaEnrol -> ignored.
    history.push(env_at(
        &id,
        h1,
        Msg::TwoFaEnrol {
            case_id: reg.clone(),
            scheme: "bip340".into(),
            twofa_pubkey: h32(&attacker),
            credential_id: None,
            rp_id: None,
            derivation_path: None,
            proof: twofa::sign_enrol(&attacker, &id_xo, None),
            cold_key: None,
        },
    ));
    // Malware holding id tries TwoFaRemove signed by id -> ignored.
    let d_rm_bad = twofa::remove_digest_key(&id_xo, &ed_key, None, h0);
    history.push(env_at(
        &id,
        h1,
        Msg::TwoFaRemove {
            case_id: reg.clone(),
            new_scheme: None,
            new_twofa_pubkey: None,
            new_credential_id: None,
            new_rp_id: None,
            new_derivation_path: None,
            enrol_height: h0,
            auth: twofa::sign_digest_hex(&id, &d_rm_bad),
            new_proof: None,
        },
    ));
    assert_eq!(
        twofa::active_key_at(&history, &h32(&id), h1)
            .unwrap()
            .scheme,
        twofa::TwoFaScheme::Fido2Eddsa
    );

    // Removal signed by FIDO2 YubiKey works.
    let h2 = rt.mine(1);
    let rm1 = Msg::TwoFaRemove {
        case_id: reg.clone(),
        new_scheme: None,
        new_twofa_pubkey: None,
        new_credential_id: None,
        new_rp_id: None,
        new_derivation_path: None,
        enrol_height: h0,
        auth: twofa::sign_fido2_eddsa_webauthn(&ed_sk, "bitaid", &d_rm_bad, 0x01),
        new_proof: None,
    };
    history.push(env_at(&id, h2, rm1.clone()));
    assert!(twofa::active_key_at(&history, &h32(&id), h2).is_none());

    // Re-enrol at h3, then replay old rm1 -> ignored; cold key W_op cross-scheme replacement works!
    let h3 = rt.mine(1);
    history.push(env_at(
        &id,
        h3,
        Msg::TwoFaEnrol {
            case_id: reg.clone(),
            scheme: "fido2-eddsa".into(),
            twofa_pubkey: cose_ed,
            credential_id: Some("cred-ed".into()),
            rp_id: Some("bitaid".into()),
            derivation_path: None,
            proof: twofa::sign_fido2_eddsa_ctap(&ed_sk, "bitaid", &d_enrol_ed, 0x01),
            cold_key: Some(h32(&cold)),
        },
    ));
    history.push(env_at(&id, h3 + 1, rm1));
    assert_eq!(
        twofa::active_key_at(&history, &h32(&id), h3 + 1)
            .unwrap()
            .enrol_height,
        h3
    );

    let h4 = rt.mine(2);
    let d_replace = twofa::remove_digest_key(&id_xo, &ed_key, Some(&btc_key), h3);
    let d_new_btc = twofa::enrol_digest_key(&id_xo, &btc_key, Some(&cold_xo));
    let new_btc_proof = twofa::sign_btc_message(
        &hww_sk,
        &twofa::btc_enrol_text(&id_xo, Some(&cold_xo), &d_new_btc),
        twofa::BtcMsgAddrKind::P2wpkh,
    );
    history.push(env_at(
        &id,
        h4,
        Msg::TwoFaRemove {
            case_id: reg,
            new_scheme: Some("btc-message".into()),
            new_twofa_pubkey: Some(hww_addr.clone()),
            new_credential_id: None,
            new_rp_id: None,
            new_derivation_path: Some("m/84'/1'/0'/0/0".into()),
            enrol_height: h3,
            auth: twofa::sign_digest_hex(&cold, &d_replace),
            new_proof: Some(new_btc_proof),
        },
    ));
    let cur = twofa::active_key_at(&history, &h32(&id), h4).unwrap();
    assert_eq!(cur.scheme, twofa::TwoFaScheme::BtcMessage);
    assert_eq!(cur.pubkey_raw, hww_addr);
    assert_eq!(cur.enrol_height, h4);
}
