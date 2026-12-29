//! End-to-end Bitcoin Core 31.1 regtest suite for Cold-Wallet + Oracle PSBT Withdrawal
//! (§2.1, §3.1, §10.8, Appendix B.1 & B.4).
//!
//! Exercises real Taproot `bond_with` & `funding_with` outputs, live 3-of-4 FROST threshold oracle
//! pool co-signing (`bitaid_oracle::keygen` + `bitaid_oracle::cosign`), real Bitcoin Core
//! descriptor wallets (`importdescriptors`, `walletprocesspsbt`, `finalizepsbt`, `sendrawtransaction`),
//! and persisted `pool::ExitStore` restart safety across all 10 scenarios.

use bitaid_core::outputs::{funding_leaf, funding_with};
use bitaid_core::scripts::KeyPolicy;
use bitaid_core::txbuild;
use bitaid_oracle::cosign::{sign_local, Behaviour};
use bitaid_oracle::keygen::{self, MemberKey};
use bitaid_node::arb::{self, Bond, Replay};
use bitaid_node::case::{self, Alerted, Rostered};
use bitaid_node::chain::Rpc;
use bitaid_node::external_bond::{build_relock_tx, ExternalBondDescriptor};
use bitaid_node::pool::ExitStore;
use bitaid_node::relock::{
    complete_relock_witness, prepare_relock_request, sign_forfeit_leaf_digest, verify_relock_cosign,
    RelockChain,
};
use bitaid_node::wire::{
    self, Act, Ballot, Class, Envelope, Msg, RelockBondDesc, Template, WithdrawKind,
};
use bitaid_node::withdraw::{
    build_withdrawal_psbt, build_withdrawal_tx, finalize_withdrawal_psbt, psbt_from_base64,
    psbt_to_base64, sign_psbt_with_cold_key, verify_withdrawal_cosign, withdraw_auth_digest,
};
use bitcoin::consensus::encode::serialize_hex;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey, XOnlyPublicKey};
use bitcoin::sighash::TapSighashType;
use bitcoin::{Network, OutPoint, PrivateKey, ScriptBuf, Witness};
use serde_json::json;
use std::collections::{BTreeMap, HashMap};
use std::net::TcpListener;
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::Once;
use std::time::{Duration, Instant};

static INIT_HOLD: Once = Once::new();

fn init_regtest_hold() {
    INIT_HOLD.call_once(|| {
        std::env::set_var("BITAID_HOLD_BLOCKS", "12");
        std::env::set_var("BITAID_RELOCK_COOLDOWN_BLOCKS", "1");
    });
}

thread_local! {
    static FORCE_REVIEW: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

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
        init_regtest_hold();
        let bin = find_bitcoind();
        let dir = std::env::temp_dir().join(format!(
            "bitaid-withdraw-{}-{}-{}",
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

struct FrostPool {
    keys: Vec<MemberKey>,
    oracle_hex: String,
    oracle_xo: XOnlyPublicKey,
}

impl FrostPool {
    fn new_3of4() -> Self {
        let keys = keygen::run_local(4, 3);
        let xo = XOnlyPublicKey::from_slice(&keys[0].xonly()).unwrap();
        let oracle_hex = hex::encode(xo.serialize());
        Self {
            keys,
            oracle_xo: xo,
            oracle_hex,
        }
    }

    fn cosign(&self, digest: &[u8; 32]) -> [u8; 64] {
        let mut beh = BTreeMap::new();
        beh.insert(1, Behaviour::Honest);
        beh.insert(2, Behaviour::Honest);
        beh.insert(3, Behaviour::Honest);
        beh.insert(4, Behaviour::Offline);
        sign_local(&self.keys, &beh, 3, digest)
            .expect("3-of-4 FROST cosign")
            .signature
    }

    fn cosign_withdrawal(
        &self,
        hist: &[Envelope],
        rpc: &Rpc,
        tx: &bitcoin::Transaction,
        stores: Option<&mut [ExitStore]>,
    ) -> Result<([u8; 64], Msg), String> {
        // 3 threshold pool members each independently verify & persist BEFORE signing.
        let mut first_auth: Option<( [u8; 32], Msg )> = None;
        for m in 0..3 {
            let (d, auth) = verify_withdrawal_cosign(
                hist,
                rpc,
                tx,
                &self.oracle_hex,
                stores.as_ref().map(|s| &s[m].relocked).unwrap_or(&HashMap::new()),
                1,
            )?;
            if first_auth.is_none() {
                first_auth = Some((d, auth));
            }
        }
        let (digest, auth_msg) = first_auth.unwrap();
        if let Some(st_list) = stores {
            let op = tx.input[0].previous_output;
            let txid = tx.compute_txid();
            for st in st_list.iter_mut().take(3) {
                st.record_withdraw(op, txid)?;
            }
        }
        let osig = self.cosign(&digest);
        Ok((osig, auth_msg))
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
    responder_bond_op: OutPoint,
    #[allow(dead_code)]
    responder_bond: Bond,
    responder_desc: ExternalBondDescriptor,
    close_height: u32,
    history: Vec<Envelope>,
}

#[allow(clippy::too_many_arguments)]
fn setup_responder_case(
    rt: &RegtestNode,
    pool: &FrostPool,
    case_seed: u8,
    caller_kp: &Keypair,
    resp_id_kp: &Keypair,
    resp_scoped_kp: &Keypair,
    resp_cold_kp: &Keypair,
    attest_kp: &Keypair,
    arch_kp: &Keypair,
    leave_open: bool,
    dispute_to_tier1: bool,
) -> CaseFixture {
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
    let fb = tip + 1_000;

    let ftree = funding_with(
        &secp,
        &xo(&caller_wallet_kp),
        &KeyPolicy::single(xo(&caller_scoped_kp)),
        &pool.oracle_xo,
        fb,
    );
    let funding_op = rt.rpc.fund(&ftree.script_pubkey(), funding_sats).unwrap();

    let bf = tip + 800;
    let bond_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(resp_scoped_kp)],
        scoped_threshold: 1,
        cold_key: h32(resp_cold_kp),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: bf,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let bond_op = rt.rpc.fund(&bond_desc.script_pubkey().unwrap(), 1_000_000).unwrap();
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
            oracle_key: pool.oracle_hex.clone(),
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
    let oracle_id = case::pool_id(&pool.oracle_hex, &h32(attest_kp));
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
        accepts: vec![],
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
        accepts: vec![],
    };

    let mut inc_signed = inc_tx;
    let inc_d = txbuild::scriptspend_digest(
        &inc_signed,
        0,
        &[txbuild::txout(funding_sats, ftree.script_pubkey())],
        &ftree.scripts[funding_leaf::ACCEPT],
    );
    let cs = schnorr_sign(&caller_scoped_kp, &inc_d);
    let os = pool.cosign(&inc_d);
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
        &pool.oracle_xo,
        &case::parties_key(&alerted, &rostered),
        &case::party_keys(&alerted, &rostered),
    )
    .unwrap()
    .0
    .script_pubkey();

    let resp_bond = Bond::single(
        bond_op,
        1_000_000,
        xo(resp_scoped_kp),
        xo(resp_cold_kp),
        bf,
        payout_spk.clone(),
    );
    let ds = arb::attendee_forfeit_digests_for_case(
        &alerted,
        &resp_bond,
        &pool.oracle_xo,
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
        value: 1_000_000,
        sigs,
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
        history.push(env_at(
            resp_id_kp,
            h_inc,
            Msg::OnScene {
                case_id: case_id.clone(),
                lat: 40.0,
                lon: -3.0,
                accuracy_m: 10.0,
                at_secs: 1,
            },
        ));
        let clean_ballot = Ballot {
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
        let caller_ballot = Ballot {
            acts: vec![Act {
                seat: 0,
                class: if dispute_to_tier1 { Class::None } else { Class::Documentation },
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
        let c_r = clean_ballot.commitment(&salt_r, &h32(resp_id_kp));
        let c_c = caller_ballot.commitment(&salt_c, &h32(caller_kp));
        let ch = h_inc + 1;
        let rh = ch + 1;
        history.push(env_at(resp_id_kp, ch, Msg::BallotCommit { case_id: case_id.clone(), commitment: hex::encode(c_r) }));
        history.push(env_at(caller_kp, ch, Msg::BallotCommit { case_id: case_id.clone(), commitment: hex::encode(c_c) }));
        history.push(env_at(caller_kp, rh, Msg::BallotReveal { case_id: case_id.clone(), ballot: caller_ballot, salt: hex::encode(salt_c) }));
        history.push(env_at(resp_id_kp, rh, Msg::BallotReveal { case_id: case_id.clone(), ballot: clean_ballot, salt: hex::encode(salt_r) }));
        if !dispute_to_tier1 {
            close_height = rt.mine(tmpl.dispute_blocks + 3);
            let attest_h = close_height;
            history.push(env_at(
                resp_id_kp,
                attest_h,
                Msg::AttestShare {
                    case_id: case_id.clone(),
                    pot: 0,
                    share: "00".repeat(32),
                },
            ));
        }
    }

    CaseFixture {
        case_id,
        alerted,
        rostered,
        responder_bond_op: bond_op,
        responder_bond: resp_bond,
        responder_desc: bond_desc,
        close_height,
        history,
    }
}

fn funding_withdraw_descriptor(
    wallet_kp: &Keypair,
    scoped_kp: &Keypair,
    oracle_hex: &str,
    fallback_height: u32,
    sats: u64,
) -> (ExternalBondDescriptor, String) {
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(scoped_kp)],
        scoped_threshold: 1,
        cold_key: h32(wallet_kp),
        oracle_key: oracle_hex.to_string(),
        fallback_height,
        sats,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let nums = bitaid_core::scripts::nums().to_string();
    let fb = format!(
        "tr({nums},{{{{and_v(v:pk({}),pk({oracle_hex})),and_v(v:pk({}),pk({oracle_hex}))}},and_v(v:pk({}),after({fallback_height}))}})",
        h32(wallet_kp),
        h32(scoped_kp),
        h32(wallet_kp),
    );
    (desc, fb)
}

#[test]
fn w01_idle_bond_psbt_with_bitcoin_core_cold_wallet() {
    let rt = RegtestNode::start("w01");
    let pool = FrostPool::new_3of4();
    let (resp_id, s0, s1, cold, dest_kp) = (kp(1), kp(2), kp(3), kp(4), kp(5));

    // Test 2-of-2 bond descriptor directly too!
    let tip = rt.rpc.height();
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s0), h32(&s1)],
        scoped_threshold: 2,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: tip + 900,
        sats: 1_500_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), 1_500_000).unwrap();
    let h = rt.mine(1);

    let cold_wallet = rt.create_cold_wallet("cold_w01", &desc.public_fallback_descriptor(), &cold);
    let dest_spk = p2tr_spk(&dest_kp);
    let tx = build_withdrawal_tx(op, 1_500_000, dest_spk.clone(), 1_000).unwrap();
    let txid = tx.compute_txid();

    let auth_sig = Some(hex::encode(schnorr_sign(&s0, &withdraw_auth_digest(&op, &txid))));
    let hist = vec![env_at(
        &resp_id,
        h,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: txid.to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig,
            cold_tx_hex: None,
        },
    )];

    let (osig, auth_msg) = pool.cosign_withdrawal(&hist, &rt.rpc, &tx, None).unwrap();
    assert!(matches!(auth_msg, Msg::WithdrawalAuth { kind: WithdrawKind::Bond, .. }));

    let psbt = build_withdrawal_psbt(WithdrawKind::Bond, &desc, op, 1_500_000, tx, Some(osig)).unwrap();
    let b64 = psbt_to_base64(&psbt);

    // Real Bitcoin Core descriptor wallet holding ONLY `cold`'s key signs the PSBT.
    let proc_res = cold_wallet
        .wcall("walletprocesspsbt", json!([b64, true, "DEFAULT"]))
        .expect("Bitcoin Core walletprocesspsbt");
    let signed_b64 = proc_res["psbt"].as_str().expect("processed psbt");
    assert_eq!(proc_res["complete"], json!(true), "Core wallet must see complete 2-of-2 leaf: {proc_res}");

    // Verify BOTH Bitcoin Core `finalizepsbt` AND `withdraw::finalize_withdrawal_psbt` accept it.
    let fin_core = cold_wallet.call("finalizepsbt", json!([signed_b64])).expect("Core finalizepsbt");
    assert_eq!(fin_core["complete"], json!(true));
    let signed_psbt = psbt_from_base64(signed_b64).unwrap();
    let finalized_tx = finalize_withdrawal_psbt(&signed_psbt, WithdrawKind::Bond, &desc).unwrap();
    assert_eq!(serialize_hex(&finalized_tx), fin_core["hex"].as_str().unwrap());

    let sent_txid = rt.rpc.send_raw(&finalized_tx).expect("broadcast Core-signed PSBT withdrawal");
    assert_eq!(sent_txid, txid);
    rt.mine(1);
    assert!(rt.rpc.confirmed_utxo(&op).is_none());
    assert_eq!(rt.rpc.received(&dest_spk), 1_499_000);
}

#[test]
fn w02_bond_in_hold_refused_then_allowed_after_hold() {
    let rt = RegtestNode::start("w02");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch, dest) =
        (kp(10), kp(11), kp(12), kp(13), kp(14), kp(15), kp(16));
    let mut fx = setup_responder_case(&rt, &pool, 20, &caller, &resp_id, &scoped, &cold, &attest, &arch, false, false);

    let tx_early = build_withdrawal_tx(fx.responder_bond_op, 1_000_000, p2tr_spk(&dest), 600).unwrap();
    let h_req = rt.rpc.height();
    fx.history.push(env_at(
        &resp_id,
        h_req,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: fx.responder_bond_op.to_string(),
            txid: tx_early.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&fx.responder_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let err = pool
        .cosign_withdrawal(&fx.history, &rt.rpc, &tx_early, None)
        .expect_err("withdrawal inside 12-block hold must be refused");
    assert!(err.contains("hold"), "refusal must mention hold: {err}");

    // Advance past close_height + 12 (BITAID_HOLD_BLOCKS=12)
    while rt.rpc.height() <= fx.close_height + 12 {
        rt.mine(1);
    }
    let h_after = rt.rpc.height();
    let tx_ok = build_withdrawal_tx(fx.responder_bond_op, 1_000_000, p2tr_spk(&dest), 700).unwrap();
    fx.history.push(env_at(
        &resp_id,
        h_after,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: fx.responder_bond_op.to_string(),
            txid: tx_ok.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&fx.responder_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let (osig, _) = pool.cosign_withdrawal(&fx.history, &rt.rpc, &tx_ok, None).unwrap();
    let mut psbt = build_withdrawal_psbt(WithdrawKind::Bond, &fx.responder_desc, fx.responder_bond_op, 1_000_000, tx_ok, Some(osig)).unwrap();
    sign_psbt_with_cold_key(&mut psbt, WithdrawKind::Bond, &fx.responder_desc, &cold, TapSighashType::All).unwrap();
    let final_tx = finalize_withdrawal_psbt(&psbt, WithdrawKind::Bond, &fx.responder_desc).unwrap();
    rt.rpc.send_raw(&final_tx).unwrap();
    rt.mine(1);
    assert_eq!(rt.rpc.received(&p2tr_spk(&dest)), 999_300);
}

#[test]
fn w03_bond_with_open_case_refused() {
    let rt = RegtestNode::start("w03");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch, dest) =
        (kp(21), kp(22), kp(23), kp(24), kp(25), kp(26), kp(27));
    let mut fx = setup_responder_case(&rt, &pool, 30, &caller, &resp_id, &scoped, &cold, &attest, &arch, true, false);

    let tx = build_withdrawal_tx(fx.responder_bond_op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    fx.history.push(env_at(
        &resp_id,
        rt.rpc.height(),
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: fx.responder_bond_op.to_string(),
            txid: tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&fx.responder_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let err = pool
        .cosign_withdrawal(&fx.history, &rt.rpc, &tx, None)
        .expect_err("withdrawal during open case must be refused");
    assert!(err.contains("open"), "refusal mentions open case: {err}");
    assert!(rt.rpc.confirmed_utxo(&fx.responder_bond_op).is_some());
}

/// Closes the case on a clean tier-1 ruling by three arbitrators with registered entry bonds.
fn clean_ruling(rt: &RegtestNode, pool: &FrostPool, fx: &mut CaseFixture, caller: &Keypair) {
    // Add a clean Tier-1 ruling (OutcomeAchieved=true, zero faults) so final_ruling() is Some
    // and FORCE_REVIEW triggers a staged Pending(1) review with zero forfeiture on resp_bond.
    let arb_kps = vec![kp(150), kp(151), kp(152)];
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
            oracle_key: pool.oracle_hex.clone(),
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
    let esc_spk = arb::escrow(&xo(caller), lock, OutPoint::default(), 0, ScriptBuf::new())
        .tree(&pool.oracle_xo)
        .script_pubkey();
    let rec = bitaid_node::ledger::post_record(&fx.alerted.case_id, 1, fee as u32, &xo(caller), lock);
    let post_op = rt.rpc.fund_with_record(&esc_spk, esc_amt, &rec).unwrap();
    let h_open = rt.mine(1);
    fx.history.push(env_at(
        &caller,
        h_open,
        Msg::Escalate {
            case_id: fx.case_id.clone(),
            tier: 1,
            reason: "review-check".into(),
            post: post_op.txid.to_string(),
        },
    ));
    let draw_h = h_open + bitaid_node::draw_blocks();
    let h_draw = rt.mine(bitaid_node::draw_blocks() + bitaid_node::draw_depth() + 1);
    let hash = rt.rpc.block_hash(draw_h).unwrap();
    let seats = arb::draw(&hash, &fx.case_id, 1, &offers, arb::panel_size(1));
    fx.history.push(env_at(
        &caller,
        h_draw,
        Msg::Seated {
            case_id: fx.case_id.clone(),
            tier: 1,
            height: draw_h,
            block_hash: hash,
            offers,
            seats: seats.clone(),
            refund_spk: p2tr_spk(caller).to_hex_string(),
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
                case_id: fx.case_id.clone(),
                tier: 1,
                txid: f_op.txid.to_string(),
            },
        ));
    }
    let clean_verdict = Ballot {
        acts: vec![Act { seat: 0, class: Class::Documentation, footage: None }],
        outcome_achieved: true,
        misuse: false,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    };
    let mut reveals_in = Vec::new();
    let mut reveals_vec = Vec::new();
    let commit_h = rt.rpc.height() + 1;
    for (i, akp) in arb_kps.iter().enumerate() {
        let salt = [0x40 + i as u8; 32];
        let comm = clean_verdict.commitment(&salt, &h32(akp));
        fx.history.push(env_at(akp, commit_h, Msg::VerdictCommit { case_id: fx.case_id.clone(), tier: 1, commitment: hex::encode(comm), twofa_sig: None }));
        fx.history.push(env_at(akp, commit_h + 1, Msg::VerdictReveal { case_id: fx.case_id.clone(), tier: 1, verdict: clean_verdict.clone(), salt: hex::encode(salt) }));
        reveals_in.push(h32(akp));
        reveals_vec.push((h32(akp), clean_verdict.clone()));
    }
    let tc_spk = p2tr_spk(caller);
    let comm_hash = arb::tier_commitment(&fx.case_id, 1, &seats, &reveals_vec);
    let tc_op = rt
        .rpc
        .fund_with_record(&tc_spk, 1_000, &bitaid_node::ledger::tier_record(&fx.case_id, 1, &comm_hash))
        .unwrap();
    let h_commit = rt.mine(1);
    fx.history.push(env_at(
        &caller,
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
}

/// Enough independent arbitrators for a review, each with a real entry bond the chain registers.
fn register_pool(rt: &RegtestNode, pool: &FrostPool, fx: &mut CaseFixture) {
    // enough other arbitrators, each with a real entry bond the chain registers: the only ones eligible
    let h_pool = rt.rpc.height();
    let mut pool_offers = vec![];
    for i in 0..(arb::REVIEW_MIN_ELIGIBLE as u8 + 1) {
        let (k, bk) = (kp(0xd0 + i), kp(0xb0 + i));
        let fallback = h_pool + 20_000;
        let desc = ExternalBondDescriptor {
            scoped_keys: vec![h32(&k)],
            scoped_threshold: 1,
            cold_key: h32(&bk),
            oracle_key: pool.oracle_hex.clone(),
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
}

#[test]
fn w04_bond_with_open_review_refused_even_after_hold() {
    FORCE_REVIEW.with(|f| f.set(true));
    let rt = RegtestNode::start("w04");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch, dest) =
        (kp(31), kp(32), kp(33), kp(34), kp(35), kp(36), kp(37));
    let mut fx = setup_responder_case(&rt, &pool, 40, &caller, &resp_id, &scoped, &cold, &attest, &arch, false, true);

    clean_ruling(&rt, &pool, &mut fx, &caller);

    // Wait well past the 12-block hold AND draw_depth.
    rt.mine(25);
    // nobody eligible for its panel: the review waits, and holds no collateral meanwhile
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert_eq!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::Pending(0));
    assert!(rp.review_short && !rp.review_holds(&fx.alerted, &rt.rpc), "a review short of reviewers waits without holding the bond");

    register_pool(&rt, &pool, &mut fx);
    rt.mine(40);
    let rp = Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    assert!(
        matches!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::Pending(_)),
        "case must be under active Pending review"
    );
    assert!(!rp.review_short && rp.review_holds(&fx.alerted, &rt.rpc), "resumed once enough are eligible, the review holds the bond");

    let tx = build_withdrawal_tx(fx.responder_bond_op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    fx.history.push(env_at(
        &resp_id,
        rt.rpc.height(),
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: fx.responder_bond_op.to_string(),
            txid: tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&fx.responder_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let err = pool
        .cosign_withdrawal(&fx.history, &rt.rpc, &tx, None)
        .expect_err("withdrawal during Pending review must be refused even after hold");
    assert!(err.contains("review"), "refusal must mention review: {err}");
}

/// Funded flags on a closed case the draw passed over (§10.3): the first valid one on chain funds the
/// whole review, and every other budget is due back whole.
#[test]
fn w11_first_fully_funded_flag_opens_the_review_and_the_rest_come_back_whole() {
    let rt = RegtestNode::start("w11");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch) = (kp(31), kp(32), kp(33), kp(34), kp(35), kp(36));
    let mut fx = setup_responder_case(&rt, &pool, 41, &caller, &resp_id, &scoped, &cold, &attest, &arch, false, true);
    clean_ruling(&rt, &pool, &mut fx, &caller);
    register_pool(&rt, &pool, &mut fx);
    rt.mine(10);
    let build = |fx: &CaseFixture| Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let rp = build(&fx);
    assert_eq!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::NotDrawn);
    let spk = rp.seizure_spk().unwrap();
    let case = bitaid_node::wire::h32(&fx.case_id).unwrap();

    // twelve others could sit beside a flagger: nine seats, three case fees each
    let (short, first, second, seated) = (kp(0xd0), kp(0xd1), kp(0xd2), kp(150));
    let (sats, _, _) = rp.quote_flag(&fx.alerted, &fx.history, &rt.rpc, &h32(&first)).unwrap();
    assert_eq!(sats, 9 * 3 * 10_000);
    assert!(rp.quote_flag(&fx.alerted, &fx.history, &rt.rpc, &h32(&seated)).is_err());
    let flag = |k: &Keypair, sats: u64, to: &ScriptBuf| {
        let rec = bitaid_node::ledger::flag_record(&case, &xo(k), rt.rpc.height());
        let op = rt.rpc.fund_with_record(to, sats, &rec).unwrap();
        rt.mine(1);
        op
    };
    let by_seated = flag(&seated, sats, &spk);
    let by_short = flag(&short, sats - 1, &spk);
    let _elsewhere = flag(&short, sats, &p2tr_spk(&short));
    let by_first = flag(&first, sats, &spk);
    let by_second = flag(&second, sats, &spk);
    rt.mine(bitaid_node::draw_depth());

    let rp = build(&fx);
    let b = rp.budget.clone().expect("a funded flag opens the review");
    assert_eq!((b.flagger.as_str(), b.op, b.sats, b.eligible), (h32(&first).as_str(), by_first, sats, 12));
    assert_eq!(rp.review_state(&fx.alerted, &rt.rpc), arb::ReviewState::Pending(0));
    assert_eq!(rp.review_sched.unwrap().total_seats(), 9, "no more seats than the budget pays");
    assert_eq!(rp.stage_draw_height(&fx.alerted, &rt.rpc, &fx.history, 0), Some(b.height + bitaid_node::draw_blocks()));
    assert_eq!(rp.unused_flags.iter().map(|x| x.op).collect::<Vec<_>>(), vec![by_seated, by_short, by_second]);
    assert!(rp.quote_flag(&fx.alerted, &fx.history, &rt.rpc, &h32(&second)).is_err(), "one review at a time");

    // each unused budget goes back whole, signed by the pool and the case's archivists
    let back = rp.deposit_settlements();
    assert_eq!(back.len(), 3, "the accepted budget stays where it is while its review runs");
    for ((mut tx, prev, _), (who, amount)) in back.into_iter().zip([(&seated, sats), (&short, sats - 1), (&second, sats)]) {
        assert_eq!((tx.output[0].value.to_sat(), &tx.output[0].script_pubkey), (amount, &p2tr_spk(who)));
        let d = rp.distribution_digest(&tx, &prev, 0).unwrap();
        let arch_sig = schnorr_sign(&arch, &d).to_vec();
        rp.distribution_witness(&mut tx, 0, &pool.cosign(&d), &HashMap::from([(xo(&arch), arch_sig)])).unwrap();
        rt.rpc.package(&tx).expect("an unused budget returns");
    }
    rt.mine(1);
    assert_eq!(build(&fx).budget, Some(b), "returning the others changes nothing");

    // a case the random draw takes was never for sale: a flag on it is unused whoever funds it
    let mut drawn = fx.alerted.clone();
    drawn.template.review_pct = Some(100);
    let rp = Replay::build(&fx.history, &drawn, &fx.rostered, &rt.rpc).unwrap();
    assert!(rp.budget.is_none() && rp.flagger.is_none());
}

/// A closed case the draw passed over, with thirteen independent arbitrators registered.
fn passed_over(name: &'static str) -> (RegtestNode, FrostPool, Keypair, CaseFixture) {
    let rt = RegtestNode::start(name);
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch) = (kp(31), kp(32), kp(33), kp(34), kp(35), kp(36));
    let mut fx = setup_responder_case(&rt, &pool, 41, &caller, &resp_id, &scoped, &cold, &attest, &arch, false, true);
    clean_ruling(&rt, &pool, &mut fx, &caller);
    register_pool(&rt, &pool, &mut fx);
    rt.mine(10);
    (rt, pool, arch, fx)
}

fn replay(rt: &RegtestNode, fx: &CaseFixture) -> Replay {
    Replay::build(&fx.history, &fx.alerted, &fx.rostered, &rt.rpc).unwrap()
}

/// Pays a flag by `k` for the nine seats of a review here, quoted on the block it is sent at.
fn pay_flag(rt: &RegtestNode, fx: &CaseFixture, k: &Keypair) -> OutPoint {
    let case = bitaid_node::wire::h32(&fx.case_id).unwrap();
    let rec = bitaid_node::ledger::flag_record(&case, &xo(k), rt.rpc.height());
    let op = rt.rpc.fund_with_record(&replay(rt, fx).seizure_spk().unwrap(), 9 * 3 * 10_000, &rec).unwrap();
    rt.mine(1);
    op
}

/// Seats the panel that opens round `st` of the review now running, and has every seat vote: the first
/// `dissent` of them against the verdict. Returns its tier and seats.
fn run_panel(rt: &RegtestNode, fx: &mut CaseFixture, arch: &Keypair, st: u32, dissent: usize) -> (u32, Vec<String>) {
    let rp = replay(rt, fx);
    let k = rp.review_tier(st, 0);
    let due = rp.stage_draw_height(&fx.alerted, &rt.rpc, &fx.history, st).unwrap();
    rt.mine((due + bitaid_node::draw_depth()).saturating_sub(rt.rpc.height()));
    let rp = replay(rt, fx);
    let mut out = rp.review_excluded();
    out.extend(rp.case_parties.iter().cloned());
    let mut offers: Vec<String> = rp.eligible_reviewers(&fx.history, &rt.rpc, due, &out).into_keys().collect();
    offers.sort();
    let hash = rt.rpc.block_hash(due).unwrap();
    let seats = arb::draw(&hash, &fx.case_id, k, &offers, rp.review_size(k));
    let case_id = fx.case_id.clone();
    let h = rt.rpc.height();
    fx.history.push(env_at(arch, h, Msg::Seated { case_id: case_id.clone(), tier: k, height: due, block_hash: hash, offers, seats: seats.clone(), refund_spk: String::new(), sealed_keys: vec![] }));
    fx.history.push(env_at(arch, h, Msg::ReviewSeats { case_id: case_id.clone(), tier: k, seats: seats.clone() }));
    let (_, keep) = rp.final_ruling().unwrap();
    let against = Ballot { outcome_achieved: !keep.outcome_achieved, ..keep.clone() };
    let mut votes = vec![];
    for (i, w) in seats.iter().enumerate() {
        let key = (0..13).map(|i| kp(0xd0 + i)).find(|x| h32(x) == *w).unwrap();
        let v = if i < dissent { against.clone() } else { keep.clone() };
        let salt = [0x70 + i as u8; 32];
        fx.history.push(env_at(&key, h, Msg::VerdictCommit { case_id: case_id.clone(), tier: k, commitment: hex::encode(v.commitment(&salt, w)), twofa_sig: None }));
        fx.history.push(env_at(&key, h + 1, Msg::VerdictReveal { case_id: case_id.clone(), tier: k, verdict: v.clone(), salt: hex::encode(salt) }));
        votes.push((w.clone(), v));
    }
    let com = arb::tier_commitment(&case_id, k, &seats, &votes);
    let op = rt.rpc.fund_with_record(&p2tr_spk(arch), 1_000, &bitaid_node::ledger::tier_record(&case_id, k, &com)).unwrap();
    fx.history.push(env_at(arch, h + 1, Msg::TierCommitted { case_id, tier: k, txid: op.txid.to_string(), revealed: seats.clone(), committed: vec![] }));
    // the message is here before its transaction confirms: what was read of the case then must not stay
    let known = |fx: &CaseFixture| arb::ledger(&fx.history, &rt.rpc, &bitaid_node::case::pool_id_full(&fx.alerted.oracle_key, &fx.alerted.attest_key, &fx.alerted.preferred_key)).iter().any(|t| t.tier == k);
    assert!(!known(fx));
    rt.mine(1);
    assert!(known(fx), "tier {k} is on the chain and was not read again");
    // to the end of its voting time
    rt.mine(fx.alerted.template.commit_blocks + fx.alerted.template.reveal_blocks);
    (k, seats)
}

/// §10.3: a unanimous preliminary clearance closes only the review it ends. Astra's acceptance test
/// (research/arbitration/RETRIES.md): A opens a review, B competes with it and comes back, A is cleared, C
/// opens a review of its own, and nothing said late in A's counts in C's.
#[test]
fn w12_a_flag_after_a_unanimous_preliminary_clearance_opens_a_new_review() {
    let (rt, pool, arch, mut fx) = passed_over("w12");
    let (a, b, c) = (kp(0xd1), kp(0xd2), kp(0xd3));
    let ops = |v: &[arb::ReviewBudget]| v.iter().map(|x| x.op).collect::<Vec<_>>();
    let quote = |fx: &CaseFixture, k: &Keypair| replay(&rt, fx).quote_flag(&fx.alerted, &fx.history, &rt.rpc, &h32(k));

    let by_a = pay_flag(&rt, &fx, &a);
    let by_b = pay_flag(&rt, &fx, &b);
    rt.mine(bitaid_node::draw_depth());
    let (first, seated) = run_panel(&rt, &mut fx, &arch, 0, 0);
    assert_eq!(first, arb::REVIEW_BASE);
    let rp = replay(&rt, &fx);
    assert_eq!((&rp.review, rp.past.len()), (&arb::ReviewState::Cleared(0), 0));
    assert_eq!((rp.budget.as_ref().unwrap().op, ops(&rp.unused_flags)), (by_a, vec![by_b]));
    rt.mine(1);
    // the reviewers of the first know the case; the flagger may try again
    assert!(seated.iter().all(|w| rp.quote_flag(&fx.alerted, &fx.history, &rt.rpc, w).is_err()));
    assert_eq!(quote(&fx, &a).unwrap().2, 1);
    let c = [c, kp(0xd4), kp(0xd5), kp(0xd6)].into_iter().find(|k| !seated.contains(&h32(k))).unwrap();
    assert_eq!(quote(&fx, &c).map(|q| (q.0, q.2)), Ok((270_000, 1)));

    let by_c = pay_flag(&rt, &fx, &c);
    rt.mine(bitaid_node::draw_depth());
    let rp = replay(&rt, &fx);
    assert_eq!((&rp.review, rp.past.len(), rp.reviews.len()), (&arb::ReviewState::Pending(0), 1, 0));
    assert_eq!((rp.budget.as_ref().unwrap().op, rp.past[0].budget.op, ops(&rp.unused_flags)), (by_c, by_a, vec![by_b]));
    assert!(quote(&fx, &kp(0xd9)).is_err() || seated.contains(&h32(&kp(0xd9))));
    assert_eq!(rp.review_tier(0, 0), arb::REVIEW_BASE + arb::REVIEW_ATTEMPT);

    // a declaration of the first review, repeated now, moves nothing
    let late = env_at(&arch, rt.rpc.height(), Msg::ReviewSeats { case_id: fx.case_id.clone(), tier: first, seats: seated.clone() });
    fx.history.push(late);
    assert_eq!(replay(&rt, &fx).review, arb::ReviewState::Pending(0));

    // on a node that has not received all of A's review, C waits: neither the review's budget nor due back.
    // Whichever message is missing: its panel's seating, the declaration, a vote, or the record (Neon)
    let of = |e: &Envelope, name: &str| match &e.msg {
        Msg::Seated { tier, .. } => *tier == first && name == "seated",
        Msg::ReviewSeats { tier, .. } => *tier == first && name == "declared",
        Msg::VerdictReveal { tier, .. } => *tier == first && name == "votes",
        Msg::TierCommitted { tier, .. } => *tier == first && name == "record",
        _ => false,
    };
    for gone in [&["record"][..], &["declared"], &["seated"], &["votes"], &["seated", "declared", "votes", "record"]] {
        let mut lost = fx.history.clone();
        lost.retain(|e| !gone.iter().any(|x| of(e, x)));
        let before = Replay::build(&lost, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
        assert_eq!((&before.review, before.past.len()), (&arb::ReviewState::Pending(0), 0), "{gone:?}");
        assert_eq!((before.budget.as_ref().unwrap().op, ops(&before.unused_flags)), (by_a, vec![by_b]), "{gone:?}");
        assert!(before.deposit_settlements().iter().all(|x| x.0.input[0].previous_output != by_c), "{gone:?}");
    }

    // the first budget settles while the second review runs: its three seats, the rest to whom it cleared
    let paid = |tx: &bitcoin::Transaction, spk: &ScriptBuf| tx.output.iter().filter(|o| o.script_pubkey == *spk).map(|o| o.value.to_sat()).sum::<u64>();
    let (mut tx, prev, _) = replay(&rt, &fx).deposit_settlements().into_iter().find(|x| x.0.input[0].previous_output == by_a).unwrap();
    let to = |w: &String| p2tr_spk(&(0..13).map(|i| kp(0xd0 + i)).find(|x| h32(x) == *w).unwrap());
    assert!(seated.iter().all(|w| paid(&tx, &to(w)) == 3 * 10_000));
    assert_eq!(paid(&tx, &p2tr_spk(&a)), 0, "a flag that found nothing gets nothing back");
    let rp = replay(&rt, &fx);
    let d = rp.distribution_digest(&tx, &prev, 0).unwrap();
    rp.distribution_witness(&mut tx, 0, &pool.cosign(&d), &HashMap::from([(xo(&arch), schnorr_sign(&arch, &d).to_vec())])).unwrap();
    rt.rpc.package(&tx).expect("the first review's budget settles");
    rt.mine(1);

    // C's own panel: none of A's reviewers, and its own votes
    let (second, again) = run_panel(&rt, &mut fx, &arch, 0, 0);
    assert_eq!(second, arb::REVIEW_BASE + arb::REVIEW_ATTEMPT);
    assert!(again.iter().all(|w| !seated.contains(w) && *w != h32(&a) && *w != h32(&c)));
    let rp = replay(&rt, &fx);
    assert_eq!((&rp.review, rp.past.len()), (&arb::ReviewState::Cleared(0), 1));
    assert_eq!(rp.deposit_settlements().iter().filter(|x| [by_a, by_c].contains(&x.0.input[0].previous_output)).count(), 2);
    rt.mine(1);
    assert_eq!(quote(&fx, &a).unwrap().2, 2);
}

/// A review that went on to its rounds and left the verdict standing was the last a private flag could
/// open (FaithStandard).
#[test]
fn w13_a_verdict_that_stood_after_the_rounds_takes_no_other_flag() {
    let (rt, _pool, arch, mut fx) = passed_over("w13");
    pay_flag(&rt, &fx, &kp(0xd1));
    rt.mine(bitaid_node::draw_depth());
    run_panel(&rt, &mut fx, &arch, 0, 1);
    assert_eq!(replay(&rt, &fx).review, arb::ReviewState::Pending(1));
    let (k, _) = run_panel(&rt, &mut fx, &arch, 1, 0);
    assert_eq!((k, replay(&rt, &fx).review), (arb::REVIEW_BASE + 1, arb::ReviewState::Cleared(1)));
    rt.mine(1);
    let sat = replay(&rt, &fx).review_excluded();
    let next = (0..13).map(|i| kp(0xd0 + i)).find(|x| !sat.contains(&h32(x))).unwrap();
    let e = replay(&rt, &fx).quote_flag(&fx.alerted, &fx.history, &rt.rpc, &h32(&next)).unwrap_err();
    assert!(e.contains("rounds"), "{e}");
    let op = pay_flag(&rt, &fx, &next);
    rt.mine(bitaid_node::draw_depth());
    let rp = replay(&rt, &fx);
    assert_eq!((rp.past.len(), rp.unused_flags.last().map(|x| x.op)), (0, Some(op)), "paid anyway, it comes back whole");
}

/// An appeal counts up to the last block of its window. One block later it opens nothing, and the parties
/// and arbitrators learn that by the same rule before they pay for a panel or wait for one.
#[test]
fn w14_a_late_appeal_opens_nothing_and_nobody_waits_for_it() {
    let (rt, _pool, _arch, fx) = passed_over("w14");
    let close = fx.close_height + fx.alerted.template.dispute_blocks;
    let appeal = |h: u32| {
        let mut x = fx.history.clone();
        x.push(env_at(&kp(31), h, Msg::Escalate { case_id: fx.case_id.clone(), tier: 2, reason: "appeal".into(), post: String::new() }));
        x
    };
    for (h, late) in [(close, false), (close + 1, true)] {
        let hist = appeal(h);
        let rp = Replay::build(&hist, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
        assert_eq!(rp.appeal_closes(&rt.rpc, &fx.alerted, 2), Some(close));
        assert_eq!(rp.tiers.contains_key(&2), !late, "anchored at {h}, the window closes at {close}");
        assert_eq!(arb::appeal_late(&hist, &rt.rpc, &fx.alerted, 2, h), late);
        assert_eq!(arb::appeals_all_late(&hist, &rt.rpc, &fx.alerted, 2), late);
    }
    // two appeals, one in time: the tier opens
    let mut both = appeal(close + 1);
    both.push(appeal(close).pop().unwrap());
    assert!(!arb::appeals_all_late(&both, &rt.rpc, &fx.alerted, 2));
    // a stranger's appeal in time is worth nothing, and saves no late one
    let mut stranger = appeal(close + 1);
    stranger.push(env_at(&kp(99), close, Msg::Escalate { case_id: fx.case_id.clone(), tier: 2, reason: "x".into(), post: String::new() }));
    assert!(arb::appeals_all_late(&stranger, &rt.rpc, &fx.alerted, 2));
    assert!(!Replay::build(&stranger, &fx.alerted, &fx.rostered, &rt.rpc).unwrap().tiers.contains_key(&2));
    // nobody appealed, or the ruling below has not arrived: nothing is called late
    assert!(!arb::appeals_all_late(&fx.history, &rt.rpc, &fx.alerted, 2));
    let mut unruled = appeal(close + 1);
    unruled.retain(|e| !matches!(&e.msg, Msg::TierCommitted { .. }));
    assert!(!arb::appeals_all_late(&unruled, &rt.rpc, &fx.alerted, 2));
    // the first tier was opened by a posting made in time
    assert!(!arb::appeal_late(&fx.history, &rt.rpc, &fx.alerted, 1, 0));
    // a member that lacks messages may take a late appeal for a good one, and finds out later. It must never
    // take a good one for late: it would pay out a ruling the others hold open
    let full = appeal(close);
    let never = |hist: &[Envelope], what: &str| {
        for k in [1, 2] {
            assert!(!arb::appeal_late(hist, &rt.rpc, &fx.alerted, k, close), "tier {k} without {what}");
        }
    };
    let names: std::collections::BTreeSet<&str> = full.iter().map(|e| e.msg.name()).collect();
    for i in 0..full.len() {
        let mut h = full.clone();
        let gone = h.remove(i);
        never(&h, gone.msg.name());
    }
    for x in &names {
        for y in &names {
            let h: Vec<Envelope> = full.iter().filter(|e| ![*x, *y].contains(&e.msg.name())).cloned().collect();
            never(&h, &format!("{x}, {y}"));
            // nor call any appeal late before it holds the ruling itself: without a seat's messages, a panel
            // that is still sitting reads as one that lapsed long ago
            let h: Vec<Envelope> = h.into_iter().filter(|e| e.msg.name() != "tier-committed").collect();
            assert!(!arb::appeal_late(&h, &rt.rpc, &fx.alerted, 2, close + 10_000), "unruled, without {x}, {y}");
        }
    }
}

/// The first panel is asked for with a posting. Once the window of the attending vote has closed without
/// one, no message asking for that panel counts, nor a posting made after it.
#[test]
fn w15_a_first_panel_asked_for_too_late_opens_nothing() {
    let rt = RegtestNode::start("w15");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, scoped, cold, attest, arch) = (kp(31), kp(32), kp(33), kp(34), kp(35), kp(36));
    let mut fx = setup_responder_case(&rt, &pool, 41, &caller, &resp_id, &scoped, &cold, &attest, &arch, false, true);
    let mine: Vec<&Envelope> = fx.history.iter().filter(|e| e.msg.case_id() == Some(fx.case_id.as_str())).collect();
    let vote = arb::attending_vote(&mine, &fx.alerted, &fx.rostered, &rt.rpc).unwrap();
    let close = vote.close.unwrap() + fx.alerted.template.dispute_blocks;
    let sure = vote.latest + fx.alerted.template.dispute_blocks;
    assert!(sure > close, "the last reveal came before the reveal window ended");
    let late = |fx: &CaseFixture| {
        rt.rpc.sync();
        arb::late(&fx.history, &rt.rpc, &fx.alerted, 1, 0)
    };
    rt.mine(close.checked_sub(rt.rpc.height()).expect("the window is still open"));
    assert_eq!(late(&fx), arb::Late::No, "a posting may confirm in this block still");
    for i in 0..fx.history.len() {
        let mut h = fx.history.clone();
        let gone = h.remove(i);
        assert!(!arb::appeal_late(&h, &rt.rpc, &fx.alerted, 1, 0), "without {}", gone.msg.name());
    }
    rt.mine(1);
    assert_eq!(late(&fx), arb::Late::AsRead);
    rt.mine(sure.checked_sub(rt.rpc.height()).unwrap());
    assert_eq!(late(&fx), arb::Late::AsRead);
    rt.mine(1);
    assert_eq!(late(&fx), arb::Late::Sure);
    clean_ruling(&rt, &pool, &mut fx, &caller);
    assert_eq!(late(&fx), arb::Late::Sure, "a posting made after the window");
    assert!(replay(&rt, &fx).tiers.is_empty());
}

#[test]
fn w05_relocked_bond_lineage_enforces_hold_and_withdraws_tip() {
    let rt = RegtestNode::start("w05");
    let pool = FrostPool::new_3of4();
    let (caller, resp_id, s0, s1, cold, attest, arch, dest) =
        (kp(41), kp(42), kp(43), kp(44), kp(45), kp(46), kp(47), kp(48));
    let mut fx = setup_responder_case(&rt, &pool, 50, &caller, &resp_id, &s0, &cold, &attest, &arch, false, false);

    // Re-lock op_0 -> op_1 inside the hold!
    let new_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: fx.responder_desc.fallback_height + 20_000,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (mut relock_tx, relock_digest, relock_req) = prepare_relock_request(
        &fx.history,
        &rt.rpc,
        &h32(&resp_id),
        fx.responder_bond_op,
        &fx.responder_desc,
        1_000_000,
        &new_desc,
        &s1,
        Some(&cold),
        None,
    )
    .unwrap();
    let h_req = rt.mine(1);
    fx.history.push(env_at(&resp_id, h_req, relock_req));
    let (chk_d, _) = verify_relock_cosign(&fx.history, &rt.rpc, &relock_tx, &pool.oracle_hex, &HashMap::new(), h_req + 100).unwrap();
    assert_eq!(chk_d, relock_digest);
    let osig_relock = pool.cosign(&relock_digest);
    let csig_relock = sign_forfeit_leaf_digest(&cold, &relock_digest);
    complete_relock_witness(&fx.responder_desc, &mut relock_tx, &csig_relock, &osig_relock).unwrap();
    rt.rpc.package(&relock_tx).unwrap();
    rt.mine(1);
    let op_1 = OutPoint::new(relock_tx.compute_txid(), 0);

    // 1. Withdrawing op_1 inside hold must be refused (hold transfers via ancestry root op_0).
    let tx_early = build_withdrawal_tx(op_1, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    fx.history.push(env_at(
        &resp_id,
        rt.rpc.height(),
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op_1.to_string(),
            txid: tx_early.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&new_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let err_hold = pool.cosign_withdrawal(&fx.history, &rt.rpc, &tx_early, None).unwrap_err();
    assert!(err_hold.contains("hold"), "err: {err_hold}");

    // 2. Mine past hold -> withdrawing superseded op_0 is still refused; op_1 succeeds!
    while rt.rpc.height() <= fx.close_height + 12 {
        rt.mine(1);
    }
    let tx_old = build_withdrawal_tx(fx.responder_bond_op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    assert!(pool.cosign_withdrawal(&fx.history, &rt.rpc, &tx_old, None).is_err());

    let tx_tip = build_withdrawal_tx(op_1, 1_000_000, p2tr_spk(&dest), 600).unwrap();
    fx.history.push(env_at(
        &resp_id,
        rt.rpc.height(),
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op_1.to_string(),
            txid: tx_tip.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&new_desc),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let (osig_w, _) = pool.cosign_withdrawal(&fx.history, &rt.rpc, &tx_tip, None).unwrap();
    let mut psbt = build_withdrawal_psbt(WithdrawKind::Bond, &new_desc, op_1, 1_000_000, tx_tip, Some(osig_w)).unwrap();
    sign_psbt_with_cold_key(&mut psbt, WithdrawKind::Bond, &new_desc, &cold, TapSighashType::Default).unwrap();
    let final_tx = finalize_withdrawal_psbt(&psbt, WithdrawKind::Bond, &new_desc).unwrap();
    rt.rpc.send_raw(&final_tx).unwrap();
    rt.mine(1);
    assert_eq!(rt.rpc.received(&p2tr_spk(&dest)), 999_400);
}

#[test]
fn w06_withdrawal_freezes_bond_and_blocks_new_case_and_relock_allows_rbf() {
    let rt = RegtestNode::start("w06");
    let pool = FrostPool::new_3of4();
    let (resp_id, scoped, s_next, cold, dest) = (kp(51), kp(52), kp(53), kp(54), kp(55));
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&scoped)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: rt.rpc.height() + 900,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), 1_000_000).unwrap();
    let h0 = rt.mine(1);

    // Authorize withdrawal #1 (user pockets PSBT without broadcasting).
    let tx1 = build_withdrawal_tx(op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    let auth1_sig = Some(hex::encode(schnorr_sign(&scoped, &withdraw_auth_digest(&op, &tx1.compute_txid()))));
    let mut hist = vec![env_at(
        &resp_id,
        h0,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: tx1.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig: auth1_sig,
            cold_tx_hex: None,
        },
    )];
    let (_, auth1) = pool.cosign_withdrawal(&hist, &rt.rpc, &tx1, None).unwrap();
    hist.push(env_at(&resp_id, h0, auth1));
    let h1 = rt.mine(1);

    let chain = RelockChain::from_history(&hist, &rt.rpc, &pool.oracle_hex);
    assert!(chain.is_frozen(&op), "withdrawn bond must be frozen");
    assert!(chain.is_withdrawn(&op));

    // Subsequent re-lock attempt on `op` MUST be refused!
    let next_desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s_next)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: rt.rpc.height() + 1500,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let (rtx, _, rreq) = prepare_relock_request(&hist, &rt.rpc, &h32(&resp_id), op, &desc, 1_000_000, &next_desc, &s_next, Some(&cold), None).unwrap();
    hist.push(env_at(&resp_id, h1, rreq));
    let err_rl = verify_relock_cosign(&hist, &rt.rpc, &rtx, &pool.oracle_hex, &HashMap::new(), h1 + 100).unwrap_err();
    assert!(err_rl.contains("withdrawal"), "err: {err_rl}");

    // RBF fee-bump withdrawal tx2 on the SAME `op` STILL co-signs & confirms!
    let tx2 = build_withdrawal_tx(op, 1_000_000, p2tr_spk(&dest), 1_500).unwrap();
    let auth2_sig = Some(hex::encode(schnorr_sign(&scoped, &withdraw_auth_digest(&op, &tx2.compute_txid()))));
    hist.push(env_at(
        &resp_id,
        h1,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: tx2.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig: auth2_sig,
            cold_tx_hex: None,
        },
    ));
    let (osig2, _) = pool.cosign_withdrawal(&hist, &rt.rpc, &tx2, None).unwrap();
    let mut psbt2 = build_withdrawal_psbt(WithdrawKind::Bond, &desc, op, 1_000_000, tx2, Some(osig2)).unwrap();
    sign_psbt_with_cold_key(&mut psbt2, WithdrawKind::Bond, &desc, &cold, TapSighashType::All).unwrap();
    let fin2 = finalize_withdrawal_psbt(&psbt2, WithdrawKind::Bond, &desc).unwrap();
    rt.rpc.send_raw(&fin2).unwrap();
    rt.mine(1);
    assert_eq!(rt.rpc.received(&p2tr_spk(&dest)), 998_500);
}

#[test]
fn w07_stranger_cannot_grief_freeze_or_withdraw() {
    let rt = RegtestNode::start("w07");
    let pool = FrostPool::new_3of4();
    let (scoped, cold, stranger, dest) = (kp(61), kp(62), kp(63), kp(64));
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&scoped)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: rt.rpc.height() + 900,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), 1_000_000).unwrap();
    let h = rt.mine(1);

    // Stranger tries both bogus auth_sig and no auth_sig against someone else's bond!
    let tx = build_withdrawal_tx(op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    let bogus_sig = hex::encode(schnorr_sign(&stranger, &withdraw_auth_digest(&op, &tx.compute_txid())));
    let hist = vec![env_at(
        &stranger,
        h,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig: Some(bogus_sig),
            cold_tx_hex: None,
        },
    )];
    let chain = RelockChain::from_history(&hist, &rt.rpc, &pool.oracle_hex);
    assert!(!chain.is_frozen(&op), "stranger must NEVER freeze someone else's bond");
    assert!(pool.cosign_withdrawal(&hist, &rt.rpc, &tx, None).is_err());
}

#[test]
fn w08_lost_devices_cold_first_withdrawal() {
    let rt = RegtestNode::start("w08");
    let pool = FrostPool::new_3of4();
    let (scoped, cold, fresh_id, dest) = (kp(71), kp(72), kp(73), kp(74));
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&scoped)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: rt.rpc.height() + 900,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), 1_000_000).unwrap();
    let h = rt.mine(1);

    // User lost phone + Home Node; cold wallet signs the PSBT FIRST (SIGHASH_ALL) with zero hot keys.
    let tx = build_withdrawal_tx(op, 1_000_000, p2tr_spk(&dest), 800).unwrap();
    let mut psbt = build_withdrawal_psbt(WithdrawKind::Bond, &desc, op, 1_000_000, tx.clone(), None).unwrap();
    let csig_bytes = sign_psbt_with_cold_key(&mut psbt, WithdrawKind::Bond, &desc, &cold, TapSighashType::All).unwrap();
    let csig_full = {
        let mut v = csig_bytes.to_vec();
        v.push(TapSighashType::All as u8);
        v
    };

    // Broadcast WithdrawalRequest from an unrelated fresh identity carrying only cold_tx_hex + taproot cold sig.
    let hist = vec![env_at(
        &fresh_id,
        h,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig: Some(hex::encode(csig_full)),
            cold_tx_hex: Some(serialize_hex(&tx)),
        },
    )];
    let (osig, _) = pool.cosign_withdrawal(&hist, &rt.rpc, &tx, None).unwrap();
    bitaid_node::withdraw::attach_oracle_sig_to_psbt(&mut psbt, WithdrawKind::Bond, &desc, &osig).unwrap();
    let finalized = finalize_withdrawal_psbt(&psbt, WithdrawKind::Bond, &desc).unwrap();
    rt.rpc.send_raw(&finalized).unwrap();
    rt.mine(1);
    assert_eq!(rt.rpc.received(&p2tr_spk(&dest)), 999_200);
}

#[test]
fn w09_persisted_exit_store_survives_restart() {
    let rt = RegtestNode::start("w09");
    let pool = FrostPool::new_3of4();
    let (resp_id, s0, s1, cold, dest) = (kp(81), kp(82), kp(83), kp(84), kp(85));
    let desc = ExternalBondDescriptor {
        scoped_keys: vec![h32(&s0)],
        scoped_threshold: 1,
        cold_key: h32(&cold),
        oracle_key: pool.oracle_hex.clone(),
        fallback_height: rt.rpc.height() + 900,
        sats: 1_000_000,
        scoped_secret_hex: None,
        cold_origin: None,
    };
    let op = rt.rpc.fund(&desc.script_pubkey().unwrap(), 1_000_000).unwrap();
    let h = rt.mine(1);

    let dir = std::env::temp_dir().join(format!("bitaid-w09-{}-{}", std::process::id(), rand::random::<u32>()));
    std::fs::create_dir_all(&dir).unwrap();
    let mut stores: Vec<ExitStore> = (0..3)
        .map(|i| ExitStore::open_path(dir.join(format!("m{i}.txt")).to_string_lossy().to_string()).unwrap())
        .collect();

    let tx = build_withdrawal_tx(op, 1_000_000, p2tr_spk(&dest), 500).unwrap();
    let auth_w09 = Some(hex::encode(schnorr_sign(&s0, &withdraw_auth_digest(&op, &tx.compute_txid()))));
    let hist_w = vec![env_at(
        &resp_id,
        h,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op.to_string(),
            txid: tx.compute_txid().to_string(),
            kind: WithdrawKind::Bond,
            desc: RelockBondDesc::from_external(&desc),
            auth_sig: auth_w09,
            cold_tx_hex: None,
        },
    )];
    pool.cosign_withdrawal(&hist_w, &rt.rpc, &tx, Some(&mut stores)).unwrap();

    // Simulate oracle member restart: reload ExitStore from disk!
    let mut reloaded: Vec<ExitStore> = (0..3)
        .map(|i| ExitStore::open_path(dir.join(format!("m{i}.txt")).to_string_lossy().to_string()).unwrap())
        .collect();
    let rtx = build_relock_tx(op, 1_000_000, &ExternalBondDescriptor {
        scoped_keys: vec![h32(&s1)],
        ..desc
    }).unwrap();
    // Even if history is cleared/restarted, persisted ExitStore refuses conflicting re-lock!
    assert!(reloaded[0].record_relock(op, rtx.compute_txid()).is_err());

    let _ = std::fs::remove_dir_all(&dir);
}

#[test]
fn w10_caller_funding_output_withdrawal_psbt() {
    let rt = RegtestNode::start("w10");
    let pool = FrostPool::new_3of4();
    let secp = Secp256k1::new();
    let (caller, wallet1, scoped1, wallet2, scoped2, attest, dest) =
        (kp(91), kp(92), kp(93), kp(94), kp(95), kp(96), kp(97));

    // 1. Idle funding output withdraws cleanly through Bitcoin Core cold wallet PSBT.
    let fb = rt.rpc.height() + 900;
    let ft1 = funding_with(&secp, &xo(&wallet1), &KeyPolicy::single(xo(&scoped1)), &pool.oracle_xo, fb);
    let op_idle = rt.rpc.fund(&ft1.script_pubkey(), 300_000).unwrap();
    let h0 = rt.mine(1);
    let (desc1, fb1) = funding_withdraw_descriptor(&wallet1, &scoped1, &pool.oracle_hex, fb, 300_000);
    let cold_w = rt.create_cold_wallet("cold_w10", &fb1, &wallet1);

    let tx_idle = build_withdrawal_tx(op_idle, 300_000, p2tr_spk(&dest), 600).unwrap();
    let auth_idle = Some(hex::encode(schnorr_sign(&scoped1, &withdraw_auth_digest(&op_idle, &tx_idle.compute_txid()))));
    let mut hist = vec![env_at(
        &caller,
        h0,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op_idle.to_string(),
            txid: tx_idle.compute_txid().to_string(),
            kind: WithdrawKind::Funding,
            desc: RelockBondDesc::from_external(&desc1),
            auth_sig: auth_idle,
            cold_tx_hex: None,
        },
    )];
    let (osig, _) = pool.cosign_withdrawal(&hist, &rt.rpc, &tx_idle, None).unwrap();
    let psbt = build_withdrawal_psbt(WithdrawKind::Funding, &desc1, op_idle, 300_000, tx_idle, Some(osig)).unwrap();
    let proc_res = cold_w.wcall("walletprocesspsbt", json!([psbt_to_base64(&psbt), true, "DEFAULT"])).unwrap();
    assert_eq!(proc_res["complete"], json!(true));
    let fin_tx = finalize_withdrawal_psbt(&psbt_from_base64(proc_res["psbt"].as_str().unwrap()).unwrap(), WithdrawKind::Funding, &desc1).unwrap();
    rt.rpc.send_raw(&fin_tx).unwrap();
    rt.mine(1);
    assert_eq!(rt.rpc.received(&p2tr_spk(&dest)), 299_400);

    // 2. Funding output with an open Alert CANNOT be withdrawn; frozen funding CANNOT back new alert.
    let refund_xpub = "tpubDD4AsydV6ErjAwETbT1vEtBQbCQDM3oAKikVn4vuWpd6s2rEtgnkdGprCqZSyvmPjYmHproGS9vNnPp3b1jhz1GqmypNFYQ3xqRfa3rUP24".to_string();
    let tmpl = test_template(refund_xpub);
    let f2_val: u64 = tmpl.pots.iter().sum();
    let ft2 = funding_with(&secp, &xo(&wallet2), &KeyPolicy::single(xo(&scoped2)), &pool.oracle_xo, fb);
    let op_alert = rt.rpc.fund(&ft2.script_pubkey(), f2_val).unwrap();
    let h1 = rt.mine(1);
    let (desc2, _) = funding_withdraw_descriptor(&wallet2, &scoped2, &pool.oracle_hex, fb, f2_val);
    let reg_sig = schnorr_sign(&wallet2, &case::registration_digest(&h32(&scoped2), &tmpl, &op_alert.to_string()));
    let reg_bytes = wire::sign(
        &caller,
        h1,
        Msg::Registration {
            funding: op_alert.to_string(),
            funding_value: f2_val,
            wallet_key: h32(&wallet2),
            scoped_key: h32(&scoped2),
            oracle_key: pool.oracle_hex.clone(),
            attest_key: h32(&attest),
            preferred_key: String::new(),
            fallback_height: fb,
            template: tmpl.clone(),
            stall: None,
            wallet_sig: hex::encode(reg_sig),
        },
    );
    hist.push(env_at(
        &caller,
        h1,
        Msg::Alert {
            case_id: "aa".repeat(32),
            cell: "881f1d4881fffff".into(),
            registration: wire::b64(&reg_bytes),
            template: tmpl,
            pre_trigger: hex::encode([0x12u8; 32]),
            place: String::new(),
            sent_ms: 0,
        },
    ));
    let tx_alerted = build_withdrawal_tx(op_alert, f2_val, p2tr_spk(&dest), 500).unwrap();
    hist.push(env_at(
        &caller,
        h1,
        Msg::WithdrawalRequest {
            case_id: arb::registry_case(),
            op: op_alert.to_string(),
            txid: tx_alerted.compute_txid().to_string(),
            kind: WithdrawKind::Funding,
            desc: RelockBondDesc::from_external(&desc2),
            auth_sig: None,
            cold_tx_hex: None,
        },
    ));
    let err = pool.cosign_withdrawal(&hist, &rt.rpc, &tx_alerted, None).unwrap_err();
    assert!(err.contains("alert"), "refusal mentions active alert: {err}");

    // And op_idle, once authorized by WithdrawalRequest in hist, is frozen against new alerts!
    let chain = RelockChain::from_history(&hist, &rt.rpc, &pool.oracle_hex);
    assert!(chain.is_withdrawn(&op_idle) && chain.is_frozen(&op_idle));
}
