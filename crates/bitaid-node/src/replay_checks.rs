// Compiled inside stall_live::tests. Every trial is reproducible from its seed.
mod replay_checks {
    use super::*;
    use rand::{rngs::StdRng, seq::SliceRandom, Rng, SeedableRng};

    #[test]
    fn intake_survives_reordering_duplicates_and_late_delivery() {
        for seed in 0..512u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut events = Vec::new();
            for member in pool() {
                let h = rng.gen_range(100..=128);
                let mut entries = vec![("a", "1")];
                if rng.gen_bool(0.7) {
                    entries.push(("b", "2"));
                }
                events.push(list(&member, h, &entries));
                entries.reverse();
                events.push(list(&member, h, &entries));
                // Some members disagree with themselves in their first block.
                if rng.gen_bool(0.2) {
                    events.push(list(&member, h, &[]));
                }
            }
            events.push(list("outsider", 1, &[("x", "9")]));
            events.push(env("b", rng.gen_range(120..=141), Msg::IntakeRelease { case_id: "c".into() }));
            let expected = intake(&events, "c", &pool());
            let repeats: Vec<_> = events.choose_multiple(&mut rng, 4).cloned().collect();
            events.extend(repeats);
            events.shuffle(&mut rng);
            let mut partial = events.split_off(rng.gen_range(1..events.len()));
            let _ = intake(&partial, "c", &pool());
            partial.extend(events);
            assert_eq!(intake(&partial, "c", &pool()), expected, "seed {seed}");
        }
    }

    #[test]
    fn hold_uses_chain_anchors_and_recovers_after_lookup_errors() {
        for seed in 0..512u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let hold = rng.gen_range(100..100_000u32);
            let mut events = vec![
                env("reveal", hold + 9, Msg::VerdictReveal {
                    case_id: "c".into(), tier: 1, verdict: verdict(&[wire::Class::Intervention], true), salt: "00".repeat(32),
                }),
                env("key", hold + 5, Msg::UploadKey { case_id: "c".into(), uploader: "a".into(), to: vec![] }),
                env("other", hold + 1, Msg::FeePaid { case_id: "d".into(), tier: 1, txid: "foreign".into() }),
                env("on", hold, Msg::IntakeRelease { case_id: "c".into() }),
                env("late", hold + 1, Msg::IntakeRelease { case_id: "c".into() }),
                env("fee", hold + 3, Msg::FeePaid { case_id: "c".into(), tier: 1, txid: "f".into() }),
                env("tier", hold - 3, Msg::TierCommitted {
                    case_id: "c".into(), tier: 1, txid: "t".into(), revealed: vec![], committed: vec![],
                }),
            ];
            events.shuffle(&mut rng);
            let at = |id: &str| -> Result<Option<u32>, String> {
                assert!(id == "t" || id == "f");
                Ok(Some(hold))
            };
            let unavailable = |_: &str| Err("retry".to_string());
            assert!(as_of(&events, "c", hold, &at, &unavailable).is_err(), "seed {seed}");
            assert!(as_of(&events, "c", hold, &unavailable, &at).is_err(), "seed {seed}");
            let states = [Some(hold - 1), Some(hold), Some(hold + 1), None];
            let f = *states.choose(&mut rng).unwrap();
            let t = *states.choose(&mut rng).unwrap();
            // The same envelopes are replayed under a changed chain view, then the original.
            for (fee, tier) in [(f, t), (None, Some(hold + 1)), (Some(hold), None), (f, t)] {
                let actual = as_of(&events, "c", hold,
                    &|id| { assert_eq!(id, "t"); Ok(tier) },
                    &|id| { assert_eq!(id, "f"); Ok(fee) }).unwrap();
                let mut names: Vec<_> = actual.iter().map(|e| e.sender.as_str()).collect();
                names.sort_unstable();
                let mut want = vec!["key", "on", "other", "reveal"];
                if fee.is_some_and(|h| h <= hold) { want.push("fee"); }
                if tier.is_some_and(|h| h <= hold) { want.push("tier"); }
                want.sort_unstable();
                assert_eq!(names, want, "seed {seed}, fee {fee:?}, tier {tier:?}");
            }
        }
    }

    #[test]
    fn a_failed_lookup_cannot_return_a_partial_penalty_set() {
        use wire::{Class, Fault, Severity};
        let a = alert();
        let mut v = verdict(&[Class::Intervention, Class::Documentation, Class::Documentation], true);
        v.faults = [0, 1].map(|seat| Fault { seat, severity: Severity::Misconduct, harmed: Some(2) }).into();
        let rp = replayed(&a, false, &[(23, v)]);
        let all = rp.penalties();
        assert_eq!(all.len(), 2);
        let ids = [all[0].tx.compute_txid(), all[1].tx.compute_txid()];
        assert_ne!(ids[0], ids[1]);
        // 0 = available, 1 = spent elsewhere, 2 = temporarily unknown.
        for left in 0..3 {
            for right in 0..3 {
                for reverse in [false, true] {
                    let mut pens = rp.penalties();
                    if reverse { pens.reverse(); }
                    let lookup = |id| if id == ids[0] { left } else { assert_eq!(id, ids[1]); right };
                    let want: Vec<_> = pens.iter().map(|p| p.tx.compute_txid()).filter(|id| lookup(*id) == 0).collect();
                    let got = crate::arb::keep_live(pens, |_, id| match lookup(*id) {
                        2 => Err("retry".into()),
                        status => Ok(status == 1),
                    });
                    if left == 2 || right == 2 {
                        assert!(got.is_err());
                    } else {
                        let found: Vec<_> = got.unwrap().iter().map(|p| p.tx.compute_txid()).collect();
                        assert_eq!(found, want);
                    }
                }
            }
        }
    }

    #[test]
    fn fee_market_catchup_matches_blockwise_replay() {
        use crate::market::{Bid, Market};
        for seed in 0..128u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut batch = Market::new(1_000, 0);
            let mut live = batch.clone();
            let mut height = 0u32;
            for step in 0..64 {
                let next = height + rng.gen_range(1..=90);
                let capacity = rng.gen_range(1..=12);
                let mut expected = Vec::new();
                for h in height + 1..=next {
                    expected.extend(live.advance(h, capacity));
                }
                assert_eq!(batch.advance(next, capacity), expected, "seed {seed} step {step}");
                height = next;
                let id = rng.gen_range(0..8).to_string();
                let amount = rng.gen_range(500..=1500);
                let op = rng.gen_range(0..5);
                let bid = Bid { case: id.clone(), fee: amount, weight: rng.gen_range(1..=4),
                    posted_at: height, last_hearing: height + rng.gen_range(1..=300) };
                for m in [&mut live, &mut batch] {
                    match op {
                        0 => m.withdraw(&id),
                        1 => m.clear(&id),
                        2 => { m.top_up(&id, amount); }
                        _ => { m.post(bid.clone()); }
                    }
                }
                assert_eq!((batch.fee, batch.backlog(), batch.reference()), (live.fee, live.backlog(), live.reference()), "seed {seed} step {step}");
                for i in 0..8 {
                    let case = i.to_string();
                    let state = |m: &Market| (m.is_active(&case), m.is_standby(&case), m.activated(&case), m.bid(&case));
                    assert_eq!(state(&live), state(&batch), "seed {seed} step {step}");
                    assert_eq!(live.is_active(&case) as u8 + live.is_standby(&case) as u8, live.bid(&case).is_some() as u8);
                }
            }
        }
    }

    // -------------------------------------------------------------------------
    // In-memory JSON-RPC mock chain for full Replay::build fuzzing (no bitcoind)
    // -------------------------------------------------------------------------
    use bitcoin::TxOut;
    use crate::wire::Ballot;
    use std::io::{Read, Write};
    use std::net::TcpListener;
    use std::sync::{atomic::{AtomicBool, Ordering}, Arc, Mutex};

    fn keypair(n: u8) -> bitcoin::secp256k1::Keypair {
        bitcoin::secp256k1::Keypair::from_seckey_slice(&Secp256k1::new(), &[n; 32]).unwrap()
    }

    struct MockBlock {
        hash: String,
        time: u64,
        txs: Vec<Transaction>,
    }

    struct MockState {
        blocks: Vec<MockBlock>, // 1-indexed: blocks[h - 1] is height h
        tx_loc: HashMap<String, (u32, usize)>,
        spent: HashMap<OutPoint, (String, u32)>,
        next_seed: u8,
    }

    struct MockChain {
        state: Arc<Mutex<MockState>>,
        stop: Arc<AtomicBool>,
        addr: std::net::SocketAddr,
        rpc: Rpc,
    }

    impl Drop for MockChain {
        fn drop(&mut self) {
            self.stop.store(true, Ordering::SeqCst);
            let _ = std::net::TcpStream::connect(self.addr);
        }
    }

    fn op_return_script(data: &[u8]) -> ScriptBuf {
        let mut bytes = Vec::with_capacity(data.len() + 4);
        bytes.push(0x6a);
        if data.len() <= 75 {
            bytes.push(data.len() as u8);
        } else if data.len() <= 255 {
            bytes.push(0x4c);
            bytes.push(data.len() as u8);
        } else {
            bytes.push(0x4d);
            bytes.extend_from_slice(&(data.len() as u16).to_le_bytes());
        }
        bytes.extend_from_slice(data);
        ScriptBuf::from_bytes(bytes)
    }

    fn block_hash_for(h: u32) -> String {
        hex::encode(sha256(format!("bitaid-mock-block-{h}").as_bytes()))
    }

    fn tx_to_verbose(st: &MockState, tx: &Transaction, h: u32) -> serde_json::Value {
        let txid = tx.compute_txid().to_string();
        let tip = st.blocks.len() as u32;
        let bh = st.blocks[h as usize - 1].hash.clone();
        let vin: Vec<serde_json::Value> = tx
            .input
            .iter()
            .map(|inp| {
                let mut obj = serde_json::json!({
                    "txid": inp.previous_output.txid.to_string(),
                    "vout": inp.previous_output.vout,
                });
                if !inp.witness.is_empty() {
                    let wit: Vec<String> = inp.witness.iter().map(hex::encode).collect();
                    obj["txinwitness"] = serde_json::json!(wit);
                }
                if let Some((ph, pi)) = st.tx_loc.get(&inp.previous_output.txid.to_string()) {
                    let prev_tx = &st.blocks[*ph as usize - 1].txs[*pi];
                    if let Some(po) = prev_tx.output.get(inp.previous_output.vout as usize) {
                        obj["prevout"] = serde_json::json!({
                            "value": po.value.to_sat() as f64 / 1e8,
                            "height": ph,
                            "scriptPubKey": { "hex": po.script_pubkey.to_hex_string() },
                        });
                    }
                }
                obj
            })
            .collect();
        let vout: Vec<serde_json::Value> = tx
            .output
            .iter()
            .enumerate()
            .map(|(n, o)| {
                serde_json::json!({
                    "n": n,
                    "value": o.value.to_sat() as f64 / 1e8,
                    "scriptPubKey": { "hex": o.script_pubkey.to_hex_string() },
                })
            })
            .collect();
        serde_json::json!({
            "txid": txid,
            "hex": bitcoin::consensus::encode::serialize_hex(tx),
            "blockhash": bh,
            "confirmations": tip.saturating_sub(h) + 1,
            "vin": vin,
            "vout": vout,
        })
    }

    fn handle_rpc(st: &MockState, method: &str, params: &[serde_json::Value]) -> serde_json::Value {
        let tip = st.blocks.len() as u32;
        match method {
            "getblockcount" => serde_json::json!(tip),
            "getblockhash" => {
                let h = params.first().and_then(|v| v.as_u64()).unwrap_or(0) as usize;
                if h >= 1 && h <= st.blocks.len() {
                    serde_json::json!(st.blocks[h - 1].hash)
                } else {
                    serde_json::Value::Null
                }
            }
            "getblockheader" => {
                let bh = params.first().and_then(|v| v.as_str()).unwrap_or("");
                let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(true);
                let Some(pos) = st.blocks.iter().position(|b| b.hash == bh) else {
                    return serde_json::Value::Null;
                };
                if !verbose {
                    return serde_json::json!("00".repeat(80));
                }
                let h = (pos + 1) as u32;
                let prev = if pos > 0 { st.blocks[pos - 1].hash.clone() } else { "00".repeat(32) };
                serde_json::json!({
                    "hash": st.blocks[pos].hash,
                    "height": h,
                    "confirmations": tip.saturating_sub(h) + 1,
                    "time": st.blocks[pos].time,
                    "previousblockhash": prev,
                })
            }
            "getblock" => {
                let bh = params.first().and_then(|v| v.as_str()).unwrap_or("");
                let Some(pos) = st.blocks.iter().position(|b| b.hash == bh) else {
                    return serde_json::Value::Null;
                };
                let h = (pos + 1) as u32;
                let txs: Vec<_> = st.blocks[pos].txs.iter().map(|t| tx_to_verbose(st, t, h)).collect();
                serde_json::json!({
                    "hash": st.blocks[pos].hash,
                    "height": h,
                    "confirmations": tip.saturating_sub(h) + 1,
                    "time": st.blocks[pos].time,
                    "tx": txs,
                })
            }
            "getrawtransaction" => {
                let txid = params.first().and_then(|v| v.as_str()).unwrap_or("");
                let verbose = params.get(1).and_then(|v| v.as_bool()).unwrap_or(false);
                let Some((h, idx)) = st.tx_loc.get(txid).copied() else {
                    return serde_json::Value::Null;
                };
                let tx = &st.blocks[h as usize - 1].txs[idx];
                if verbose {
                    tx_to_verbose(st, tx, h)
                } else {
                    serde_json::json!(bitcoin::consensus::encode::serialize_hex(tx))
                }
            }
            "gettxout" => {
                let txid = params.first().and_then(|v| v.as_str()).unwrap_or("");
                let vout = params.get(1).and_then(|v| v.as_u64()).unwrap_or(0) as u32;
                let Some((h, idx)) = st.tx_loc.get(txid).copied() else {
                    return serde_json::Value::Null;
                };
                let op = OutPoint::new(txid.parse().unwrap(), vout);
                if st.spent.contains_key(&op) {
                    return serde_json::Value::Null;
                }
                let Some(o) = st.blocks[h as usize - 1].txs[idx].output.get(vout as usize) else {
                    return serde_json::Value::Null;
                };
                serde_json::json!({
                    "bestblock": st.blocks.last().unwrap().hash,
                    "confirmations": tip.saturating_sub(h) + 1,
                    "value": o.value.to_sat() as f64 / 1e8,
                    "scriptPubKey": { "hex": o.script_pubkey.to_hex_string() },
                })
            }
            _ => serde_json::Value::Null,
        }
    }

    impl MockChain {
        fn start() -> Self {
            let listener = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = listener.local_addr().unwrap();
            let state = Arc::new(Mutex::new(MockState {
                blocks: vec![MockBlock { hash: block_hash_for(1), time: 1_700_000_000, txs: vec![] }],
                tx_loc: HashMap::new(),
                spent: HashMap::new(),
                next_seed: 1,
            }));
            let stop = Arc::new(AtomicBool::new(false));
            let st_srv = state.clone();
            let stop_srv = stop.clone();
            std::thread::spawn(move || {
                for stream in listener.incoming() {
                    if stop_srv.load(Ordering::SeqCst) {
                        break;
                    }
                    let Ok(mut sock) = stream else { continue };
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let header_end = loop {
                        let Ok(n) = sock.read(&mut chunk) else { break None };
                        if n == 0 {
                            break None;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                        if let Some(pos) = buf.windows(4).position(|w| w == b"\r\n\r\n") {
                            break Some(pos + 4);
                        }
                    };
                    let Some(hdr_end) = header_end else { continue };
                    let hdr = String::from_utf8_lossy(&buf[..hdr_end]);
                    let cl: usize = hdr
                        .lines()
                        .find_map(|l| {
                            let (k, v) = l.split_once(':')?;
                            k.eq_ignore_ascii_case("content-length").then(|| v.trim().parse().ok())?
                        })
                        .unwrap_or(0);
                    while buf.len() < hdr_end + cl {
                        let Ok(n) = sock.read(&mut chunk) else { break };
                        if n == 0 {
                            break;
                        }
                        buf.extend_from_slice(&chunk[..n]);
                    }
                    let req: serde_json::Value = match serde_json::from_slice(&buf[hdr_end..hdr_end + cl]) {
                        Ok(v) => v,
                        Err(_) => continue,
                    };
                    let method = req["method"].as_str().unwrap_or("");
                    let params = req["params"].as_array().map(|v| v.as_slice()).unwrap_or(&[]);
                    let res = handle_rpc(&st_srv.lock().unwrap(), method, params);
                    let resp_body = if res.is_null() && method == "getrawtransaction" {
                        serde_json::json!({
                            "result": null,
                            "error": { "code": -5, "message": "No such mempool or blockchain transaction" },
                            "id": req["id"]
                        })
                    } else {
                        serde_json::json!({ "result": res, "error": null, "id": req["id"] })
                    }
                    .to_string();
                    let http = format!(
                        "HTTP/1.1 200 OK\r\nContent-Type: application/json\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
                        resp_body.len(),
                        resp_body
                    );
                    let _ = sock.write_all(http.as_bytes());
                }
            });
            let rpc = Rpc::new(&format!("http://u:p@{addr}"), "mock");
            // Latch index start at block 1 so full history is always visible regardless of chain length.
            rpc.sync_force();
            Self { state, stop, addr, rpc }
        }

        fn height(&self) -> u32 {
            self.state.lock().unwrap().blocks.len() as u32
        }

        fn hash_at(&self, h: u32) -> String {
            self.state.lock().unwrap().blocks[h as usize - 1].hash.clone()
        }

        fn mine(&self, n: u32) -> u32 {
            let mut st = self.state.lock().unwrap();
            for _ in 0..n {
                let h = st.blocks.len() as u32 + 1;
                let time = 1_700_000_000 + h as u64 * 600;
                st.blocks.push(MockBlock { hash: block_hash_for(h), time, txs: vec![] });
            }
            st.blocks.len() as u32
        }

        fn add_tx(&self, outs: Vec<(u64, ScriptBuf)>, record: Option<&[u8]>) -> OutPoint {
            let mut st = self.state.lock().unwrap();
            let seed = st.next_seed;
            st.next_seed = st.next_seed.wrapping_add(1);
            let h = st.blocks.len() as u32;
            let mut output: Vec<TxOut> = outs
                .into_iter()
                .map(|(v, s)| TxOut { value: bitcoin::Amount::from_sat(v), script_pubkey: s })
                .collect();
            if let Some(rec) = record {
                output.push(TxOut { value: bitcoin::Amount::ZERO, script_pubkey: op_return_script(rec) });
            }
            let tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([seed; 32]), h),
                    ..Default::default()
                }],
                output,
            };
            let txid = tx.compute_txid();
            let idx = st.blocks[h as usize - 1].txs.len();
            st.tx_loc.insert(txid.to_string(), (h, idx));
            st.blocks[h as usize - 1].txs.push(tx);
            OutPoint::new(txid, 0)
        }

        fn fund_with_record(&self, spk: ScriptBuf, sats: u64, rec: &[u8]) -> OutPoint {
            self.add_tx(vec![(sats, spk)], Some(rec))
        }

        /// Records a confirmed `KIND_INCIDENT` tx with a tapscript witness closing on `oracle`.
        fn add_incident(&self, case_id: &[u8; 32], oracle: &XOnlyPublicKey) -> bitcoin::Txid {
            let mut st = self.state.lock().unwrap();
            let seed = st.next_seed;
            st.next_seed = st.next_seed.wrapping_add(1);
            let h = st.blocks.len() as u32;
            let mut script = vec![0x20];
            script.extend_from_slice(&oracle.serialize());
            script.push(0xac);
            let mut ctrl = vec![0xc0];
            ctrl.extend_from_slice(&oracle.serialize());
            let mut wit = bitcoin::Witness::new();
            wit.push([0u8; 64]);
            wit.push(script);
            wit.push(ctrl);
            let tx = Transaction {
                version: bitcoin::transaction::Version::TWO,
                lock_time: bitcoin::absolute::LockTime::ZERO,
                input: vec![bitcoin::TxIn {
                    previous_output: OutPoint::new(bitcoin::Txid::from_byte_array([seed; 32]), h),
                    witness: wit,
                    ..Default::default()
                }],
                output: vec![TxOut {
                    value: bitcoin::Amount::ZERO,
                    script_pubkey: op_return_script(&crate::ledger::incident_record(case_id)),
                }],
            };
            let txid = tx.compute_txid();
            let idx = st.blocks[h as usize - 1].txs.len();
            st.tx_loc.insert(txid.to_string(), (h, idx));
            st.blocks[h as usize - 1].txs.push(tx);
            txid
        }
    }

    type TxShape = (Vec<OutPoint>, Vec<(u64, ScriptBuf)>);

    fn tx_shape(tx: &bitcoin::Transaction) -> TxShape {
        let mut ins: Vec<OutPoint> = tx.input.iter().map(|i| i.previous_output).collect();
        ins.sort();
        let mut outs: Vec<(u64, ScriptBuf)> = tx
            .output
            .iter()
            .map(|o| (o.value.to_sat(), o.script_pubkey.clone()))
            .collect();
        outs.sort_by(|a, b| (a.0, a.1.as_bytes()).cmp(&(b.0, b.1.as_bytes())));
        (ins, outs)
    }

    fn all_payments(rp: &crate::arb::Replay) -> Vec<TxShape> {
        let mut out = Vec::new();
        for (tx, _, _) in rp.deposit_settlements() {
            out.push(tx_shape(&tx));
        }
        for p in rp.penalties() {
            out.push(tx_shape(&p.tx));
        }
        out.sort_by(|a, b| {
            let ka = (&a.0, a.1.iter().map(|x| (x.0, x.1.as_bytes())).collect::<Vec<_>>());
            let kb = (&b.0, b.1.iter().map(|x| (x.0, x.1.as_bytes())).collect::<Vec<_>>());
            ka.cmp(&kb)
        });
        out
    }

    fn assert_no_double_spend(shapes: &[TxShape], ctx: &str) {
        let mut seen = std::collections::BTreeSet::new();
        for (ins, _) in shapes {
            for op in ins {
                assert!(seen.insert(*op), "double-spent input {op} ({ctx})");
            }
        }
    }

    fn mk_arb_bond(
        mc: &MockChain,
        oracle: &XOnlyPublicKey,
        n: u8,
        fallback: u32,
    ) -> (crate::arb::Bond, String) {
        let scoped = kp(n).1;
        let cold = kp(n.wrapping_add(100)).1;
        let sats = crate::sats(crate::arb::ENTRY_BOND);
        let dummy = crate::arb::Bond::single(OutPoint::default(), sats, scoped, cold, fallback, spk(n));
        let b_spk = dummy.tree(oracle).script_pubkey();
        let rec = crate::ledger::register_record(&scoped, &cold, fallback, 0);
        let op = mc.fund_with_record(b_spk, sats, &rec);
        let bond = crate::arb::Bond::single(op, sats, scoped, cold, fallback, spk(n));
        (bond, op.to_string())
    }

    fn seat_offer_env(n: u8, h: u32, case_id: &str, tier: u32, bond: &crate::arb::Bond) -> Envelope {
        env(
            &hx(n),
            h,
            Msg::SeatOffer {
                case_id: case_id.into(),
                tier,
                bond: bond.op.to_string(),
                bond_scoped: hex::encode(bond.scoped.serialize()),
                bond_cold: hex::encode(bond.cold.serialize()),
                bond_fallback: bond.fallback,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                bond_value: bond.value,
                payout_spk: bond.payout.to_hex_string(),
                twofa_sig: None,
            },
        )
    }

    #[test]
    fn flags_and_reviews_survive_reordering_and_message_loss() {
        let mc = MockChain::start();
        // Move past block 1 (already indexed empty by MockChain::start so ix.0 == 1).
        mc.mine(1);
        let mut a = alert();
        a.stall = None;
        a.template.commit_blocks = 1;
        a.template.reveal_blocks = 1;
        a.template.review_delay = 1;
        a.template.review_pct = Some(0); // passed over by random draw -> open to flags
        a.template.arb_fee = 10_000;
        let oracle = wire::xonly(&a.oracle_key).unwrap();
        let arch = hx(31);
        let r = roster(&a, &[21, 22, 23], true);
        let mut hist: Vec<Envelope> = Vec::new();
        let fallback = 50_000;

        // Tier-1 panel (3 arbitrators)
        let mut t1_offers = Vec::new();
        let mut t1_bonds = HashMap::new();
        for n in [150u8, 151, 152] {
            let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
            t1_offers.push(hx(n));
            t1_bonds.insert(hx(n), (n, b));
        }
        // Pool of 13 independent arbitrators for reviews
        let mut pool_keys: Vec<(u8, String, crate::arb::Bond)> = Vec::new();
        for i in 0..(crate::arb::REVIEW_MIN_ELIGIBLE as u8 + 1) {
            let n = 0x80 + i;
            let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
            pool_keys.push((n, hx(n), b));
        }
        let h_offer = mc.mine(1);
        for (_, (_, b)) in &t1_bonds {
            hist.push(seat_offer_env(
                t1_bonds.values().find(|x| x.1.op == b.op).unwrap().0,
                h_offer,
                &a.case_hex,
                1,
                b,
            ));
        }
        for (n, _, b) in &pool_keys {
            hist.push(seat_offer_env(*n, h_offer, &"ee".repeat(32), 1, b));
        }

        // Confirm incident record signed by the pool before Tier 1's posting.
        mc.add_incident(&a.case_id, &oracle);
        // Open and close Tier 1 with a clean unanimous verdict
        let fee = crate::arb::seat_fee(a.template.arb_fee, 1);
        let h_open = mc.mine(1);
        let lock = h_open + crate::arb::post_lock() + 100;
        let esc_spk = crate::arb::escrow(&kp(1).1, lock, OutPoint::default(), 0, ScriptBuf::new())
            .tree(&oracle)
            .script_pubkey();
        let post_rec = crate::ledger::post_record(&a.case_id, 1, fee as u32, &kp(1).1, lock);
        let post_op = mc.fund_with_record(esc_spk, crate::arb::panel_size(1) as u64 * fee, &post_rec);
        hist.push(env(
            &a.caller,
            h_open,
            Msg::Escalate {
                case_id: a.case_hex.clone(),
                tier: 1,
                reason: "fuzz".into(),
                post: post_op.txid.to_string(),
            },
        ));
        let draw_h = h_open + crate::draw_blocks();
        let h_draw = mc.mine(crate::draw_blocks() + crate::draw_depth() + 1);
        let t1_hash = mc.hash_at(draw_h);
        let t1_seats = crate::arb::draw(&t1_hash, &a.case_hex, 1, &t1_offers, crate::arb::panel_size(1));
        hist.push(env(
            &a.caller,
            h_draw,
            Msg::Seated {
                case_id: a.case_hex.clone(),
                tier: 1,
                height: draw_h,
                block_hash: t1_hash.clone(),
                offers: t1_offers.clone(),
                seats: t1_seats.clone(),
                sealed_keys: vec![],
                refund_spk: spk(1).to_hex_string(),
            },
        ));
        let fee_outs: Vec<_> = t1_seats.iter().map(|w| (fee, t1_bonds[w].1.payout.clone())).collect();
        let fee_op = mc.add_tx(fee_outs, None);
        mc.mine(1);
        hist.push(env(
            &a.caller,
            mc.height(),
            Msg::FeePaid { case_id: a.case_hex.clone(), tier: 1, txid: fee_op.txid.to_string() },
        ));
        let keep = verdict(&[wire::Class::Intervention], true);
        let against = Ballot { outcome_achieved: false, ..keep.clone() };
        let mut t1_votes = Vec::new();
        for (i, w) in t1_seats.iter().enumerate() {
            let salt = [0x10 + i as u8; 32];
            hist.push(env(
                w,
                mc.height(),
                Msg::VerdictCommit {
                    case_id: a.case_hex.clone(),
                    tier: 1,
                    commitment: hex::encode(keep.commitment(&salt, w)),
                    twofa_sig: None,
                },
            ));
            hist.push(env(
                w,
                mc.height() + 1,
                Msg::VerdictReveal { case_id: a.case_hex.clone(), tier: 1, verdict: keep.clone(), salt: hex::encode(salt) },
            ));
            t1_votes.push((w.clone(), keep.clone()));
        }
        let com1 = crate::arb::tier_commitment(&a.case_hex, 1, &t1_seats, &t1_votes);
        let com1_op = mc.fund_with_record(
            spk(31),
            1_000,
            &crate::ledger::tier_record(&a.case_hex, 1, &com1),
        );
        mc.mine(1);
        hist.push(env(
            &arch,
            mc.height(),
            Msg::TierCommitted {
                case_id: a.case_hex.clone(),
                tier: 1,
                txid: com1_op.txid.to_string(),
                revealed: t1_seats.clone(),
                committed: vec![],
            },
        ));
        mc.mine(a.template.review_delay + crate::draw_depth() + 1);
        mc.rpc.sync_force();

        // Seizure script matches Replay's seizure_spk()
        let base_rp = crate::arb::Replay::build(&hist, &a, &r, &mc.rpc).unwrap();
        assert!(base_rp.final_ruling().is_some(), "Tier 1 did not finalize");
        assert_eq!(base_rp.review_state(&a, &mc.rpc), crate::arb::ReviewState::NotDrawn);
        let seiz_spk = base_rp.seizure_spk().unwrap();
        let flag_sats = 9 * 3 * a.template.arb_fee;

        let pay_flag = |who_n: u8| -> OutPoint {
            // Mine first so the flag tx never lands in a block already indexed by sync_force().
            let h = mc.mine(1);
            let rec = crate::ledger::flag_record(&a.case_id, &kp(who_n).1, h);
            mc.fund_with_record(seiz_spk.clone(), flag_sats, &rec)
        };

        // Flag A opens Review 1; Flag B competes and must be refunded whole.
        let (flagger_a, flagger_b) = (pool_keys[0].0, pool_keys[1].0);
        let op_a = pay_flag(flagger_a);
        let op_b = pay_flag(flagger_b);
        mc.mine(crate::draw_depth());
        mc.rpc.sync_force();

        let run_review_prelim = |hist: &mut Vec<Envelope>, st_dissent: usize| -> Vec<String> {
            mc.rpc.sync_force();
            let rp = crate::arb::Replay::build(hist, &a, &r, &mc.rpc).unwrap();
            assert!(rp.budget.is_some(), "no active budget: review={:?}, unused={:?}, draw={:?}", rp.review, rp.unused_flags, rp.review_draw(&a, &mc.rpc));
            let k = rp.review_tier(0, 0);
            let due = rp.stage_draw_height(&a, &mc.rpc, hist, 0).unwrap();
            if mc.height() < due + crate::draw_depth() {
                mc.mine(due + crate::draw_depth() - mc.height());
            }
            mc.rpc.sync_force();
            let rp = crate::arb::Replay::build(hist, &a, &r, &mc.rpc).unwrap();
            let mut ex = rp.review_excluded();
            ex.extend(rp.case_parties.iter().cloned());
            let mut offers: Vec<String> = rp.eligible_reviewers(hist, &mc.rpc, due, &ex).into_keys().collect();
            offers.sort();
            let hash = mc.hash_at(due);
            let seats = crate::arb::draw(&hash, &a.case_hex, k, &offers, rp.review_size(k));
            let h = mc.height();
            hist.push(env(
                &arch,
                h,
                Msg::Seated {
                    case_id: a.case_hex.clone(),
                    tier: k,
                    height: due,
                    block_hash: hash,
                    offers,
                    seats: seats.clone(),
                    sealed_keys: vec![],
                    refund_spk: String::new(),
                },
            ));
            hist.push(env(
                &arch,
                h,
                Msg::ReviewSeats { case_id: a.case_hex.clone(), tier: k, seats: seats.clone() },
            ));
            let mut votes = Vec::new();
            for (i, w) in seats.iter().enumerate() {
                let v = if i < st_dissent { against.clone() } else { keep.clone() };
                let salt = [0x60 + (k as u8).wrapping_add(i as u8); 32];
                hist.push(env(
                    w,
                    h,
                    Msg::VerdictCommit {
                        case_id: a.case_hex.clone(),
                        tier: k,
                        commitment: hex::encode(v.commitment(&salt, w)),
                        twofa_sig: None,
                    },
                ));
                hist.push(env(
                    w,
                    h + 1,
                    Msg::VerdictReveal { case_id: a.case_hex.clone(), tier: k, verdict: v.clone(), salt: hex::encode(salt) },
                ));
                votes.push((w.clone(), v));
            }
            let com = crate::arb::tier_commitment(&a.case_hex, k, &seats, &votes);
            let com_op = mc.fund_with_record(spk(31), 1_000, &crate::ledger::tier_record(&a.case_hex, k, &com));
            mc.mine(1);
            hist.push(env(
                &arch,
                mc.height(),
                Msg::TierCommitted {
                    case_id: a.case_hex.clone(),
                    tier: k,
                    txid: com_op.txid.to_string(),
                    revealed: seats.clone(),
                    committed: vec![],
                },
            ));
            mc.mine(a.template.commit_blocks + a.template.reveal_blocks);
            seats
        };

        // Review 1 clears unanimously.
        let r1_seats = run_review_prelim(&mut hist, 0);
        mc.mine(1);
        mc.rpc.sync_force();

        // Flag C (from an independent pool arbitrator not on Review 1) opens Review 2; Flag D competes.
        let flagger_c = pool_keys
            .iter()
            .find(|(n, w, _)| !r1_seats.contains(w) && *n != flagger_a && *n != flagger_b)
            .unwrap()
            .0;
        let flagger_d = pool_keys
            .iter()
            .find(|(n, w, _)| !r1_seats.contains(w) && *n != flagger_c && *n != flagger_a && *n != flagger_b)
            .unwrap()
            .0;
        let op_c = pay_flag(flagger_c);
        let op_d = pay_flag(flagger_d);
        mc.mine(crate::draw_depth());
        mc.rpc.sync_force();

        // Review 2 preliminary panel has 1 dissent -> advances to round 1.
        // Repeat late Review 1 messages (seated, declared, commit, reveal, record) both before and after
        // Review 2's preliminary panel: none may leak into or disturb Review 2 (catches missing REVIEW_ATTEMPT).
        let r1_tier = crate::arb::REVIEW_BASE;
        let r1_msgs: Vec<Envelope> = hist
            .iter()
            .filter(|e| matches!(&e.msg,
                Msg::Seated { tier, .. }
                | Msg::ReviewSeats { tier, .. }
                | Msg::VerdictCommit { tier, .. }
                | Msg::VerdictReveal { tier, .. }
                | Msg::TierCommitted { tier, .. }
                if *tier == r1_tier))
            .cloned()
            .collect();
        assert!(r1_msgs.len() >= 5, "expected Review 1 messages to replay late");
        for mut late in r1_msgs.clone() {
            late.height = mc.height();
            hist.push(late);
        }
        let _r2_seats = run_review_prelim(&mut hist, 1);
        for mut late in r1_msgs {
            late.height = mc.height();
            hist.push(late);
        }
        mc.rpc.sync_force();

        let full = crate::arb::Replay::build(&hist, &a, &r, &mc.rpc).unwrap();
        let unused_ops: Vec<OutPoint> = full.unused_flags.iter().map(|u| u.op).collect();
        assert_eq!(full.past.len(), 1, "Review 1 must be in past");
        assert_eq!(full.past[0].budget.op, op_a, "op_a={op_a} op_b={op_b} op_c={op_c} op_d={op_d} unused={unused_ops:?} cur={:?}", full.budget);
        assert_eq!(full.budget.as_ref().unwrap().op, op_c);
        assert_eq!(full.review, crate::arb::ReviewState::Pending(1), "late Review 1 messages must not disturb Review 2");
        assert_eq!(unused_ops, vec![op_b, op_d]);
        // Both unused flags (op_b via next_review, op_d via leftover loop) must refund to each flagger's registered payout_spk.
        let settles = full.deposit_settlements();
        for (op, who_n) in [(op_b, flagger_b), (op_d, flagger_d)] {
            let (tx, _, _) = settles.iter().find(|x| x.0.input[0].previous_output == op).expect("unused flag refund tx");
            let want = spk(who_n);
            assert!(
                tx.output.iter().any(|o| o.value.to_sat() == flag_sats && o.script_pubkey == want),
                "unused flag {op} did not refund to registered payout_spk of {who_n}: {:?}",
                tx.output
            );
        }
        let full_pays = all_payments(&full);
        assert!(!full_pays.is_empty());
        assert_no_double_spend(&full_pays, "full review history");
        let p2a = bitaid_core::scripts::p2a();
        for (_, outs) in &full_pays {
            for (v, s) in outs {
                if s != &p2a {
                    assert!(*v >= payouts::DUST, "sub-dust output {v} in full review history");
                }
            }
        }

        // 1. Random order + duplicates (64 seeds): must match full history exactly.
        for seed in 0..64u64 {
            let mut rng = StdRng::seed_from_u64(seed);
            let mut h = hist.clone();
            let extra: Vec<_> = h.choose_multiple(&mut rng, 5).cloned().collect();
            h.extend(extra);
            h.shuffle(&mut rng);
            let got = crate::arb::Replay::build(&h, &a, &r, &mc.rpc).unwrap();
            assert_eq!(got.review, full.review, "shuffle seed {seed}");
            assert_eq!(got.past.len(), full.past.len(), "shuffle seed {seed}");
            assert_eq!(got.budget, full.budget, "shuffle seed {seed}");
            assert_eq!(
                got.unused_flags.iter().map(|u| u.op).collect::<Vec<_>>(),
                unused_ops,
                "shuffle seed {seed}"
            );
            assert_eq!(all_payments(&got), full_pays, "shuffle seed {seed}");
        }

        // 2. Targeted drops of every review message class (keeping SeatOffers): no unauthorized payment!
        let first_rev = crate::arb::REVIEW_BASE;
        let second_rev = crate::arb::REVIEW_BASE + crate::arb::REVIEW_ATTEMPT;
        let drop_classes = [
            ("r1-seated", first_rev, "seated"),
            ("r1-declared", first_rev, "declared"),
            ("r1-commit", first_rev, "commit"),
            ("r1-reveal", first_rev, "reveal"),
            ("r1-record", first_rev, "record"),
            ("r2-seated", second_rev, "seated"),
            ("r2-declared", second_rev, "declared"),
            ("r2-reveal", second_rev, "reveal"),
            ("r2-record", second_rev, "record"),
        ];
        for (label, target_tier, kind) in drop_classes {
            let sub: Vec<Envelope> = hist
                .iter()
                .filter(|e| !matches!((kind, &e.msg),
                    ("seated", Msg::Seated { tier, .. }) if *tier == target_tier)
                    && !matches!((kind, &e.msg), ("declared", Msg::ReviewSeats { tier, .. }) if *tier == target_tier)
                    && !matches!((kind, &e.msg), ("commit", Msg::VerdictCommit { tier, .. }) if *tier == target_tier)
                    && !matches!((kind, &e.msg), ("reveal", Msg::VerdictReveal { tier, .. }) if *tier == target_tier)
                    && !matches!((kind, &e.msg), ("record", Msg::TierCommitted { tier, .. }) if *tier == target_tier))
                .cloned()
                .collect();
            let got = crate::arb::Replay::build(&sub, &a, &r, &mc.rpc).unwrap();
            let pays = all_payments(&got);
            assert_no_double_spend(&pays, label);
            for p in &pays {
                assert!(full_pays.contains(p), "drop {label} produced payment not in full history: {p:?}");
            }
        }

        // 3. Random subset removal (256 seeds, keeping SeatOffers so registry is known):
        //    no node may ever propose a payment the full history does not.
        for seed in 0..256u64 {
            let mut rng = StdRng::seed_from_u64(10_000 + seed);
            let mut sub: Vec<Envelope> = hist
                .iter()
                .filter(|e| matches!(e.msg, Msg::SeatOffer { .. }) || rng.gen_bool(0.65))
                .cloned()
                .collect();
            sub.shuffle(&mut rng);
            let Some(got) = crate::arb::Replay::build(&sub, &a, &r, &mc.rpc) else {
                continue;
            };
            let pays = all_payments(&got);
            assert_no_double_spend(&pays, &format!("subset seed {seed}"));
            for p in &pays {
                assert!(
                    full_pays.contains(p),
                    "subset seed {seed} produced payment not in full history: {p:?} (review={:?}, past={})",
                    got.review,
                    got.past.len()
                );
            }
        }
    }

    #[test]
    fn unsigned_case_survives_reordering_and_message_loss() {
        let mc = MockChain::start();
        // Move past block 1 (already indexed empty by MockChain::start so ix.0 == 1).
        mc.mine(1);
        let mut a = alert();
        a.template.commit_blocks = 1;
        a.template.reveal_blocks = 1;
        a.template.arb_fee = 10_000;
        let oracle = wire::xonly(&a.oracle_key).unwrap();
        let committee_kps = [11u8, 12, 13, 14, 15];
        let committee_xo: [XOnlyPublicKey; 5] = committee_kps.map(|k| kp(k).1);
        let fallback = 50_000;

        // Fund escrow A on MockChain matching a.funding_tree().
        let a_spk = a.funding_tree().script_pubkey();
        let a_op = mc.add_tx(vec![(a.funding_value, a_spk)], None);
        a.funding = a_op;

        // Build 3 signed accepts from responders 21, 22, 23 and list them in IntakeList.
        let mut hist: Vec<Envelope> = Vec::new();
        let mut raw_accepts = Vec::new();
        let mut accept_pairs = Vec::new();
        let mut claim_seats = Vec::new();
        let h_accept = mc.mine(1);
        for n in [21u8, 22, 23] {
            let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
            let (_, info) = staked(&a, n);
            let accept_msg = Msg::Accept {
                case_id: a.case_hex.clone(),
                musig_key: info.musig_key,
                bond: b.op.to_string(),
                bond_scoped: hex::encode(b.scoped.serialize()),
                bond_cold: hex::encode(b.cold.serialize()),
                bond_fallback: b.fallback,
                bond_scoped_keys: vec![],
                bond_scoped_threshold: None,
                payout_spk: spk(n).to_hex_string(),
                mode: "walk".into(),
                claimed_eta_secs: 60,
                lat: None,
                lon: None,
                accuracy_m: None,
                offered_packages: vec![],
                forfeits: info.forfeits,
                twofa_sig: None,
            };
            let raw = wire::sign(&keypair(n), h_accept, accept_msg);
            let ah = case::signed_accept_hash(&raw);
            let ah_bytes: [u8; 32] = hex::decode(&ah).unwrap().try_into().unwrap();
            accept_pairs.push((hx(n), ah));
            raw_accepts.push(wire::b64(&raw));
            claim_seats.push((kp(n).1, ah_bytes));
        }
        for c in committee_kps {
            hist.push(env(
                &hx(c),
                h_accept,
                Msg::IntakeList {
                    case_id: a.case_hex.clone(),
                    accepts: accept_pairs.clone(),
                    raw: raw_accepts.clone(),
                },
            ));
        }

        // Arbitrators for Tier 1
        let mut t1_offers = Vec::new();
        let mut t1_bonds = HashMap::new();
        for n in [150u8, 151, 152] {
            let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
            t1_offers.push(hx(n));
            t1_bonds.insert(hx(n), (n, b));
        }
        let h_deadline = mc.mine(1);
        for (_, (n, b)) in &t1_bonds {
            hist.push(seat_offer_env(*n, h_deadline, &a.case_hex, 1, b));
        }
        let deadline_hash = mc.hash_at(h_deadline);
        let claim = crate::ledger::UnsignedClaim {
            case: a.case_hex.clone(),
            funding: a.funding,
            pool: oracle,
            caller: kp(1).1,
            wallet: kp(2).1,
            scoped: kp(3).1,
            preferred: kp(6).1,
            fallback_height: a.fallback_height,
            committee: committee_xo,
            deadline: h_deadline,
            deadline_hash,
            claim_by: h_deadline + 50,
            passed: [0u8; 32],
            record: [0x42; 32],
            seats: claim_seats,
        };
        let secp = Secp256k1::new();
        let digest = claim.digest().unwrap();
        let sig = secp.sign_schnorr_no_aux_rand(&bitcoin::secp256k1::Message::from_digest(digest), &keypair(4));
        let cert_rec = claim.record(&sig.serialize()).unwrap();
        mc.mine(1);
        mc.add_tx(vec![(1_000, spk(11))], Some(&cert_rec));

        // Seat Tier 1 panel opened by seat 21, with a fault ruling on seat 22 (harming 23).
        let fee = crate::arb::seat_fee(a.template.arb_fee, 1);
        let h_open = mc.mine(1);
        let lock = h_open + crate::arb::post_lock() + 100;
        let esc_spk = crate::arb::escrow(&kp(21).1, lock, OutPoint::default(), 0, ScriptBuf::new())
            .tree(&oracle)
            .script_pubkey();
        let post_rec = crate::ledger::post_record(&a.case_id, 1, fee as u32, &kp(21).1, lock);
        let post_op = mc.fund_with_record(esc_spk, crate::arb::panel_size(1) as u64 * fee, &post_rec);
        hist.push(env(
            &hx(21),
            h_open,
            Msg::Escalate {
                case_id: a.case_hex.clone(),
                tier: 1,
                reason: "fuzz".into(),
                post: post_op.txid.to_string(),
            },
        ));
        let draw_h = h_open + crate::draw_blocks();
        let h_draw = mc.mine(crate::draw_blocks() + crate::draw_depth() + 1);
        let t1_hash = mc.hash_at(draw_h);
        let t1_seats = crate::arb::draw(&t1_hash, &a.case_hex, 1, &t1_offers, crate::arb::panel_size(1));
        hist.push(env(
            &hx(21),
            h_draw,
            Msg::Seated {
                case_id: a.case_hex.clone(),
                tier: 1,
                height: draw_h,
                block_hash: t1_hash.clone(),
                offers: t1_offers.clone(),
                seats: t1_seats.clone(),
                sealed_keys: vec![],
                refund_spk: spk(21).to_hex_string(),
            },
        ));
        let fee_outs: Vec<_> = t1_seats.iter().map(|w| (fee, t1_bonds[w].1.payout.clone())).collect();
        let fee_op = mc.add_tx(fee_outs, None);
        mc.mine(1);
        hist.push(env(
            &hx(21),
            mc.height(),
            Msg::FeePaid { case_id: a.case_hex.clone(), tier: 1, txid: fee_op.txid.to_string() },
        ));
        let mut fault_v = verdict(&[wire::Class::Intervention, wire::Class::Documentation, wire::Class::Documentation], true);
        fault_v.faults = vec![wire::Fault { seat: 1, severity: wire::Severity::Misconduct, harmed: Some(2) }];
        let mut t1_votes = Vec::new();
        for (i, w) in t1_seats.iter().enumerate() {
            let salt = [0x30 + i as u8; 32];
            hist.push(env(
                w,
                mc.height(),
                Msg::VerdictCommit {
                    case_id: a.case_hex.clone(),
                    tier: 1,
                    commitment: hex::encode(fault_v.commitment(&salt, w)),
                    twofa_sig: None,
                },
            ));
            hist.push(env(
                w,
                mc.height() + 1,
                Msg::VerdictReveal { case_id: a.case_hex.clone(), tier: 1, verdict: fault_v.clone(), salt: hex::encode(salt) },
            ));
            t1_votes.push((w.clone(), fault_v.clone()));
        }
        let com = crate::arb::tier_commitment(&a.case_hex, 1, &t1_seats, &t1_votes);
        let com_op = mc.fund_with_record(spk(11), 1_000, &crate::ledger::tier_record(&a.case_hex, 1, &com));
        mc.mine(1);
        hist.push(env(
            &hx(11),
            mc.height(),
            Msg::TierCommitted {
                case_id: a.case_hex.clone(),
                tier: 1,
                txid: com_op.txid.to_string(),
                revealed: t1_seats.clone(),
                committed: vec![],
            },
        ));
        mc.rpc.sync_force();

        let full_r = crate::arb::unsigned_roster(&hist, &a, &mc.rpc).expect("unsigned roster");
        let full = crate::arb::Replay::build(&hist, &a, &full_r, &mc.rpc).expect("unsigned replay");
        let full_pays = all_payments(&full);
        let full_fees = fees_from_deposit(&full);
        let full_ruling = full.final_ruling();
        assert!(full_ruling.is_some());
        assert_no_double_spend(&full_pays, "full unsigned history");

        // 1. Random order + duplicates (64 seeds): must match full history exactly.
        for seed in 0..64u64 {
            let mut rng = StdRng::seed_from_u64(20_000 + seed);
            let mut h = hist.clone();
            let extra: Vec<_> = h.choose_multiple(&mut rng, 4).cloned().collect();
            h.extend(extra);
            h.shuffle(&mut rng);
            let gr = crate::arb::unsigned_roster(&h, &a, &mc.rpc).expect("unsigned roster shuffled");
            let gp = crate::arb::Replay::build(&h, &a, &gr, &mc.rpc).expect("unsigned replay shuffled");
            assert_eq!(gr.seats, full_r.seats, "shuffle seed {seed}");
            assert_eq!(gr.payout_spks, full_r.payout_spks, "shuffle seed {seed}");
            assert_eq!(gp.final_ruling(), full_ruling, "shuffle seed {seed}");
            assert_eq!(fees_from_deposit(&gp), full_fees, "shuffle seed {seed}");
            assert_eq!(all_payments(&gp), full_pays, "shuffle seed {seed}");
        }

        // 2. Random subset removal (256 seeds, keeping IntakeLists/SeatOffers so unsigned roster builds):
        //    no subset may ever call for a payment the full history does not.
        for seed in 0..256u64 {
            let mut rng = StdRng::seed_from_u64(30_000 + seed);
            let mut sub: Vec<Envelope> = hist
                .iter()
                .filter(|e| matches!(e.msg, Msg::SeatOffer { .. } | Msg::IntakeList { .. }) || rng.gen_bool(0.65))
                .cloned()
                .collect();
            sub.shuffle(&mut rng);
            let Some(gr) = crate::arb::unsigned_roster(&sub, &a, &mc.rpc) else { continue };
            let Some(gp) = crate::arb::Replay::build(&sub, &a, &gr, &mc.rpc) else { continue };
            let pays = all_payments(&gp);
            assert_no_double_spend(&pays, &format!("unsigned subset seed {seed}"));
            for p in &pays {
                assert!(
                    full_pays.contains(p),
                    "unsigned subset seed {seed} produced payment not in full history: {p:?}"
                );
            }
        }
    }

    #[test]
    fn payouts_always_conserve_and_respect_caps() {
        const D: u64 = payouts::DUST;
        let a = alert();
        let classes = [wire::Class::Intervention, wire::Class::Documentation];
        for seed in 0..512u64 {
            let mut rng = StdRng::seed_from_u64(40_000 + seed);
            // 1. seizure_outs conservation, dust floor, and bond caps.
            // Half of the trials leave a little more than equal bonds can take: random amounts hardly ever do,
            // and that is where a part too small to relay is left over.
            let tight = seed % 2 == 1;
            let left = rng.gen_range(0..=50_000u64);
            let owed_n = if tight { 0 } else { rng.gen_range(0..=3usize) };
            let owed: Vec<(u64, ScriptBuf)> = (0..owed_n)
                .map(|_| (rng.gen_range(1..=10_000u64), spk(rng.gen_range(1..=5))))
                .collect();
            let node_n = rng.gen_range(0..=30usize);
            let nodes: Vec<(ScriptBuf, u64)> = (0..node_n)
                .map(|i| (spk(40 + i as u8), rng.gen_range(0..=6_000u64)))
                .collect();
            let (left, nodes) = if tight {
                let (n, bond) = (rng.gen_range(1..=20u64), rng.gen_range(2 * D..=6_000));
                (n * bond + rng.gen_range(0..2 * D), (0..n).map(|i| (spk(40 + i as u8), bond)).collect())
            } else {
                (left, nodes)
            };
            let owed_sum: u64 = owed.iter().map(|x| x.0).sum();
            let outs = seizure_outs(left, owed, nodes.clone(), &spk(9));
            assert_eq!(outs.iter().map(|x| x.0).sum::<u64>(), left + owed_sum, "seizure sum seed {seed}");
            if left >= D {
                assert!(outs.iter().all(|x| x.0 >= D), "seizure dust seed {seed}: {outs:?}");
                for (to, bond) in &nodes {
                    let paid: u64 = outs.iter().filter(|x| &x.1 == to).map(|x| x.0).sum();
                    assert!(paid <= *bond, "seizure cap seed {seed}: paid {paid} > bond {bond}");
                }
            }

            // 2. panel_outs conservation and no responder deposit payout on unsigned cases.
            let seat_n = rng.gen_range(1..=5usize);
            let seats: Vec<ScriptBuf> = (0..seat_n).map(|i| spk(10 + i as u8)).collect();
            let wallet = spk(1);
            let v_classes: Vec<wire::Class> = (0..seat_n).map(|_| classes[rng.gen_range(0..classes.len())].clone()).collect();
            let achieved = rng.gen_bool(0.5);
            let v = verdict(&v_classes, achieved);
            let mut fees = Vec::new();
            if rng.gen_bool(0.7) {
                fees.push((rng.gen_range(0..=30_000u64), seats[rng.gen_range(0..seat_n)].clone()));
            }
            let slot_n = rng.gen_range(0..=4usize);
            let slots: Vec<Slot> = (0..slot_n)
                .map(|i| {
                    if rng.gen_bool(0.85) {
                        Some((spk(90 + i as u8), rng.gen_range(0..=30_000u64)))
                    } else {
                        None
                    }
                })
                .collect();
            let dep = rng.gen_range(D..=120_000u64);
            let pots = [dep, 600_000, 300_000];
            if let Ok((_paid_slots, p_outs)) = panel_outs(pots, &a.template, &seats, &wallet, &v, &fees, &slots) {
                let total: u64 = pots.iter().sum();
                assert_eq!(p_outs.iter().map(|x| x.0).sum::<u64>(), total, "panel_outs sum seed {seed}");
                assert!(p_outs.iter().all(|x| x.0 >= D), "panel_outs dust seed {seed}: {p_outs:?}");
                for (to, bond) in slots.iter().flatten() {
                    let got: u64 = p_outs.iter().filter(|x| &x.1 == to).map(|x| x.0).sum();
                    assert!(got <= *bond, "panel_outs slot cap seed {seed}: got {got} > bond {bond}");
                }
            }
        }
    }

    fn sign_forfeits(
        n: u8,
        bond: &crate::arb::Bond,
        stake_op: OutPoint,
        value: u64,
        oracle: &XOnlyPublicKey,
        fee: u64,
        seizure: &ScriptBuf,
        refund: &ScriptBuf,
        max: u64,
        _case_value: u64,
    ) -> Vec<String> {
        let secp = Secp256k1::new();
        let st = bond.stake(stake_op, value);
        let key = keypair(n);
        st.forfeit_digests(oracle, fee, seizure, refund, max)
            .into_iter()
            .map(|d| {
                hex::encode(
                    secp.sign_schnorr_no_aux_rand(&bitcoin::secp256k1::Message::from_digest(d), &key)
                        .serialize(),
                )
            })
            .collect()
    }

    /// Attack `appeal_late` and `appeals_all_late` under reordering and message loss:
    /// a lagging node must NEVER call a valid appeal "late" (which would split the pool).
    #[test]
    fn appeal_late_never_rejects_valid_appeal_under_reordering_and_loss() {
        // ---- Subcase A: Tier 1 (k == 1), 4 seated responders ----
        {
            let mc = MockChain::start();
            mc.mine(1);
            let mut a = alert();
            a.stall = None;
            a.template.endpoint_blocks = 60;
            a.template.commit_blocks = 2;
            a.template.reveal_blocks = 2;
            a.template.dispute_blocks = 3;
            let oracle = wire::xonly(&a.oracle_key).unwrap();
            let inc_h = mc.mine(1);
            let inc_txid = mc.add_incident(&a.case_id, &oracle);
            let mut r = roster(&a, &[21, 22, 23, 24], true);
            r.incident_txid = inc_txid;

            let mut hist: Vec<Envelope> = Vec::new();
            hist.push(env(
                &a.caller,
                inc_h,
                Msg::Roster {
                    case_id: a.case_hex.clone(),
                    set_version: r.set_version,
                    seats: r.seats.clone(),
                    musig_keys: r.musig_keys.iter().map(crate::node::point_hex).collect(),
                    payout_spks: r.payout_spks.iter().map(|s| s.to_hex_string()).collect(),
                    oracle_nonces: r.oracle_nonces.iter().map(crate::node::point_hex).collect(),
                    refund_height: r.refund_height,
                    incident_txid: r.incident_txid.to_string(),
                    sealed_keys: vec![],
                    archivists: r.archivists.clone(),
                    caller_musig: r.caller_musig.as_ref().map(crate::node::point_hex).unwrap_or_default(),
                    pot_slices: None,
                    slice_nonces_reward: vec![],
                    slice_nonces_bounty: vec![],
                    candidates: vec![],
                    reissue: 0,
                    dropped_faults: vec![],
                    dropped_releases: vec![],
                    witness_lists: vec![],
                    answered_omissions: vec![],
                    accepts: vec![],
                },
            ));
            // All 4 arrive on scene (need = (4 / 2 + 1).max(2) = 3).
            for (i, n) in [21u8, 22, 23, 24].iter().enumerate() {
                hist.push(env(
                    &hx(*n),
                    inc_h + 1 + i as u32,
                    Msg::OnScene {
                        case_id: a.case_hex.clone(),
                        lat: 0.0,
                        lon: 0.0,
                        accuracy_m: 5.0,
                        at_secs: 1_700_000_000 + i as u64,
                    },
                ));
            }
            // Seats 21 & 22 resolve early; seat 23 resolves at inc_h + 30 (3rd of 4 -> res_h = inc_h + 30).
            hist.push(env(&hx(21), inc_h + 5, Msg::Resolve { case_id: a.case_hex.clone(), reason: "done".into() }));
            hist.push(env(&hx(22), inc_h + 6, Msg::Resolve { case_id: a.case_hex.clone(), reason: "done".into() }));
            hist.push(env(&hx(23), inc_h + 30, Msg::Resolve { case_id: a.case_hex.clone(), reason: "done".into() }));

            // Caller posts a valid Tier-1 posting at inc_h + 25 (<= close = inc_h + 37).
            mc.mine(25);
            let fee = crate::arb::seat_fee(a.template.arb_fee, 1);
            let lock = mc.height() + crate::arb::post_lock() + 100;
            let esc_spk = crate::arb::escrow(&kp(1).1, lock, OutPoint::default(), 0, ScriptBuf::new())
                .tree(&oracle)
                .script_pubkey();
            let post_rec = crate::ledger::post_record(&a.case_id, 1, fee as u32, &kp(1).1, lock);
            mc.fund_with_record(esc_spk, crate::arb::panel_size(1) as u64 * fee, &post_rec);
            mc.mine(15); // tip = inc_h + 40
            mc.rpc.sync_force();

            let posted = crate::arb::tier1_posted(&mc.rpc, &oracle, &a.case_hex, &[&a.caller, &hx(21), &hx(22), &hx(23), &hx(24)]);
            assert_eq!(posted, Some(inc_h + 25));
            assert!(
                !crate::arb::appeal_late(&hist, &mc.rpc, &a, 1, 0),
                "full history: Tier-1 posting at inc_h+25 <= close=inc_h+37 must not be late"
            );

            // Targeted drop: drop ONLY seat 24's OnScene!
            // Without fixing appeal_late(k==1), on_scene drops 4 -> 3, need drops 3 -> 2,
            // res_h jumps earlier to inc_h+6, close jumps to inc_h+13 < inc_h+25 -> false "late"!
            let without_24: Vec<Envelope> = hist
                .iter()
                .filter(|e| !(e.sender == hx(24) && matches!(e.msg, Msg::OnScene { .. })))
                .cloned()
                .collect();
            assert!(
                !crate::arb::appeal_late(&without_24, &mc.rpc, &a, 1, 0),
                "dropping seat 24's OnScene must NOT make a valid Tier-1 posting appear late"
            );

            // But it is late as that log reads, so a member that finds nothing more in the archive can say so.
            // `No` here would hold the payout for good: that is also the log of a case seat 24 never came to
            use crate::arb::{late, Late};
            assert_eq!(late(&without_24, &mc.rpc, &a, 1, 0), Late::AsRead);
            assert_eq!(late(&hist, &mc.rpc, &a, 1, 0), Late::No);

            // Every seat commits, seat 24 twice, and reveals only its second ballot. Its first commitment is the
            // one that counts, so the vote stays open to the end of the reveal window. A member that lacks
            // that first commitment sees every seat revealed and the vote closed three blocks earlier.
            let ballot = Ballot { outcome_achieved: true, ..Default::default() };
            let salt = [7u8; 32];
            let mut twice: Vec<Envelope> = hist.iter().filter(|e| !matches!(e.msg, Msg::Resolve { .. })).cloned().collect();
            for n in [21u8, 22, 23, 24] {
                let c = hex::encode(ballot.commitment(&salt, &hx(n)));
                let commit = |h: u32, commitment: String| env(&hx(n), h, Msg::BallotCommit { case_id: a.case_hex.clone(), commitment });
                if n == 24 {
                    twice.push(commit(inc_h + 19, "00".repeat(32)));
                }
                twice.push(commit(inc_h + 20, c));
                twice.push(env(&hx(n), inc_h + 20, Msg::BallotReveal { case_id: a.case_hex.clone(), ballot: ballot.clone(), salt: hex::encode(salt) }));
            }
            assert_eq!(late(&twice, &mc.rpc, &a, 1, 0), Late::No, "open until inc_h + 22, so posted in time at inc_h + 25");
            let without_first: Vec<Envelope> =
                twice.iter().filter(|e| !(e.sender == hx(24) && e.height == inc_h + 19)).cloned().collect();
            assert_eq!(late(&without_first, &mc.rpc, &a, 1, 0), Late::AsRead);

            // 128 random subsets + shuffles (keeping Roster): must never falsely say "late".
            for seed in 0..128u64 {
                let mut rng = StdRng::seed_from_u64(50_000 + seed);
                let p = rng.gen_range(0.25..=0.90);
                let mut sub: Vec<Envelope> = hist
                    .iter()
                    .filter(|e| matches!(e.msg, Msg::Roster { .. }) || rng.gen_bool(p))
                    .cloned()
                    .collect();
                sub.shuffle(&mut rng);
                assert!(
                    !crate::arb::appeal_late(&sub, &mc.rpc, &a, 1, 0),
                    "Tier-1 subset seed {seed} (p={p:.2}) falsely called a valid posting late"
                );
            }
        }

        // ---- Subcase B: Tier 1 -> Tier 2 (k == 2) ----
        {
            let mc = MockChain::start();
            mc.mine(1);
            let mut a = alert();
            a.stall = None;
            a.template.commit_blocks = 1;
            a.template.reveal_blocks = 1;
            a.template.dispute_blocks = 3;
            a.template.arb_fee = 10_000;
            let oracle = wire::xonly(&a.oracle_key).unwrap();
            let arch = hx(31);
            let inc_txid = mc.add_incident(&a.case_id, &oracle);
            let mut r = roster(&a, &[21, 22, 23], true);
            r.incident_txid = inc_txid;
            let fallback = 50_000;
            let mut hist: Vec<Envelope> = Vec::new();
            hist.push(env(
                &a.caller,
                mc.height(),
                Msg::Roster {
                    case_id: a.case_hex.clone(),
                    set_version: r.set_version,
                    seats: r.seats.clone(),
                    musig_keys: r.musig_keys.iter().map(crate::node::point_hex).collect(),
                    payout_spks: r.payout_spks.iter().map(|s| s.to_hex_string()).collect(),
                    oracle_nonces: r.oracle_nonces.iter().map(crate::node::point_hex).collect(),
                    refund_height: r.refund_height,
                    incident_txid: r.incident_txid.to_string(),
                    sealed_keys: vec![],
                    archivists: r.archivists.clone(),
                    caller_musig: r.caller_musig.as_ref().map(crate::node::point_hex).unwrap_or_default(),
                    pot_slices: None,
                    slice_nonces_reward: vec![],
                    slice_nonces_bounty: vec![],
                    candidates: vec![],
                    reissue: 0,
                    dropped_faults: vec![],
                    dropped_releases: vec![],
                    witness_lists: vec![],
                    answered_omissions: vec![],
                    accepts: vec![],
                },
            ));
            let mut t1_offers = Vec::new();
            let mut t1_bonds = HashMap::new();
            for n in [150u8, 151, 152] {
                let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
                t1_offers.push(hx(n));
                t1_bonds.insert(hx(n), (n, b));
            }
            let h_offer = mc.mine(1);
            for (_, (n, b)) in &t1_bonds {
                hist.push(seat_offer_env(*n, h_offer, &a.case_hex, 1, b));
            }
            let fee = crate::arb::seat_fee(a.template.arb_fee, 1);
            let h_open = mc.mine(1);
            let lock = h_open + crate::arb::post_lock() + 100;
            let esc_spk = crate::arb::escrow(&kp(1).1, lock, OutPoint::default(), 0, ScriptBuf::new())
                .tree(&oracle)
                .script_pubkey();
            let post_rec = crate::ledger::post_record(&a.case_id, 1, fee as u32, &kp(1).1, lock);
            let post_op = mc.fund_with_record(esc_spk, crate::arb::panel_size(1) as u64 * fee, &post_rec);
            hist.push(env(&a.caller, h_open, Msg::Escalate { case_id: a.case_hex.clone(), tier: 1, reason: "t1".into(), post: post_op.txid.to_string() }));
            let draw_h = h_open + crate::draw_blocks();
            let h_draw = mc.mine(crate::draw_blocks() + crate::draw_depth() + 1);
            let t1_hash = mc.hash_at(draw_h);
            let t1_seats = crate::arb::draw(&t1_hash, &a.case_hex, 1, &t1_offers, crate::arb::panel_size(1));
            hist.push(env(&a.caller, h_draw, Msg::Seated { case_id: a.case_hex.clone(), tier: 1, height: draw_h, block_hash: t1_hash, offers: t1_offers.clone(), seats: t1_seats.clone(), sealed_keys: vec![], refund_spk: spk(1).to_hex_string() }));
            let fee_outs: Vec<_> = t1_seats.iter().map(|w| (fee, t1_bonds[w].1.payout.clone())).collect();
            let fee_op = mc.add_tx(fee_outs, None);
            mc.mine(1);
            hist.push(env(&a.caller, mc.height(), Msg::FeePaid { case_id: a.case_hex.clone(), tier: 1, txid: fee_op.txid.to_string() }));
            let keep = verdict(&[wire::Class::Intervention], true);
            let mut votes = Vec::new();
            for (i, w) in t1_seats.iter().enumerate() {
                let salt = [0x20 + i as u8; 32];
                hist.push(env(w, mc.height(), Msg::VerdictCommit { case_id: a.case_hex.clone(), tier: 1, commitment: hex::encode(keep.commitment(&salt, w)), twofa_sig: None }));
                hist.push(env(w, mc.height() + 1, Msg::VerdictReveal { case_id: a.case_hex.clone(), tier: 1, verdict: keep.clone(), salt: hex::encode(salt) }));
                votes.push((w.clone(), keep.clone()));
            }
            let com1 = crate::arb::tier_commitment(&a.case_hex, 1, &t1_seats, &votes);
            let h_c = mc.mine(1);
            let com1_op = mc.fund_with_record(spk(31), 1_000, &crate::ledger::tier_record(&a.case_hex, 1, &com1));
            hist.push(env(&arch, h_c, Msg::TierCommitted { case_id: a.case_hex.clone(), tier: 1, txid: com1_op.txid.to_string(), revealed: t1_seats.clone(), committed: vec![] }));
            let close = h_c + a.template.dispute_blocks;
            let e_good = env(&a.caller, close, Msg::Escalate { case_id: a.case_hex.clone(), tier: 2, reason: "good".into(), post: String::new() });
            let e_late = env(&hx(21), close + 2, Msg::Escalate { case_id: a.case_hex.clone(), tier: 2, reason: "late".into(), post: String::new() });
            hist.push(e_good.clone());
            hist.push(e_late);
            mc.mine(a.template.dispute_blocks + 3);
            mc.rpc.sync_force();

            let full = crate::arb::Replay::build(&hist, &a, &r, &mc.rpc).unwrap();
            assert!(full.tiers.contains_key(&2), "valid appeal at close must open Tier 2");
            assert!(!crate::arb::appeal_late(&hist, &mc.rpc, &a, 2, close));
            assert!(crate::arb::appeal_late(&hist, &mc.rpc, &a, 2, close + 1));
            assert!(!crate::arb::appeals_all_late(&hist, &mc.rpc, &a, 2));

            // 64 shuffles/dupes + 256 random subset removals across keep probability 0.25..=0.90.
            for seed in 0..64u64 {
                let mut rng = StdRng::seed_from_u64(60_000 + seed);
                let mut h = hist.clone();
                let extra: Vec<_> = h.choose_multiple(&mut rng, 4).cloned().collect();
                h.extend(extra);
                h.shuffle(&mut rng);
                assert!(!crate::arb::appeal_late(&h, &mc.rpc, &a, 2, close), "Tier-2 shuffle seed {seed}");
                assert!(crate::arb::appeal_late(&h, &mc.rpc, &a, 2, close + 1), "Tier-2 shuffle seed {seed}");
                assert!(!crate::arb::appeals_all_late(&h, &mc.rpc, &a, 2), "Tier-2 shuffle seed {seed}");
            }
            for seed in 0..256u64 {
                let mut rng = StdRng::seed_from_u64(70_000 + seed);
                let p = rng.gen_range(0.25..=0.90);
                let mut sub: Vec<Envelope> = hist
                    .iter()
                    .filter(|e| matches!(e.msg, Msg::SeatOffer { .. } | Msg::Roster { .. }) || rng.gen_bool(p))
                    .cloned()
                    .collect();
                sub.shuffle(&mut rng);
                assert!(!crate::arb::appeal_late(&sub, &mc.rpc, &a, 2, close), "Tier-2 subset seed {seed} (p={p:.2}) falsely called close late");
                let has_good = sub.iter().any(|e| matches!(&e.msg, Msg::Escalate { tier: 2, reason, .. } if reason == "good"));
                if has_good {
                    assert!(!crate::arb::appeals_all_late(&sub, &mc.rpc, &a, 2), "Tier-2 subset seed {seed} falsely called appeals_all_late");
                }
            }
        }
    }

    /// Signed case with attending vote, real Msg::Forfeits, unstaked-seat Msg::Reseated replacement,
    /// and a fault ruling producing penalties/distribution: verify exact invariance under shuffles/dupes
    /// and no unauthorized payments under random subset removal.
    #[test]
    fn signed_case_payout_noshows_and_reseat_survive_reordering_and_loss() {
        let mc = MockChain::start();
        mc.mine(1);
        let mut a = alert();
        a.stall = None;
        a.template.commit_blocks = 2;
        a.template.reveal_blocks = 2;
        a.template.dispute_blocks = 3;
        a.template.arb_fee = 10_000;
        let oracle = wire::xonly(&a.oracle_key).unwrap();
        let arch = hx(31);
        let inc_h = mc.mine(1);
        let inc_txid = mc.add_incident(&a.case_id, &oracle);
        let mut r = roster(&a, &[21, 22, 23], true);
        r.incident_txid = inc_txid;
        let fallback = 50_000;
        let case_val: u64 = a.template.pots.iter().sum();

        let mut hist: Vec<Envelope> = Vec::new();
        // Attending vote: 21 and 22 arrive on scene & resolve; 23 is absent (no-show).
        for (i, n) in [21u8, 22].iter().enumerate() {
            hist.push(env(&hx(*n), inc_h + 1 + i as u32, Msg::OnScene { case_id: a.case_hex.clone(), lat: 0.0, lon: 0.0, accuracy_m: 4.0, at_secs: 1_700_000_000 + i as u64 }));
            hist.push(env(&hx(*n), inc_h + 3 + i as u32, Msg::Resolve { case_id: a.case_hex.clone(), reason: "ok".into() }));
        }
        let att_v = verdict(&[wire::Class::Intervention, wire::Class::Documentation, wire::Class::Documentation], true);
        for (i, n) in [21u8, 22].iter().enumerate() {
            let w = hx(*n);
            let salt = [0x90 + i as u8; 32];
            hist.push(env(&w, inc_h + 4, Msg::BallotCommit { case_id: a.case_hex.clone(), commitment: hex::encode(att_v.commitment(&salt, &w)) }));
            hist.push(env(&w, inc_h + 5, Msg::BallotReveal { case_id: a.case_hex.clone(), ballot: att_v.clone(), salt: hex::encode(salt) }));
        }

        // 4 registered Tier-1 arbitrators so 1 unstaked seat is replaced by the 4th offer.
        let mut t1_offers = Vec::new();
        let mut t1_bonds: HashMap<String, (u8, crate::arb::Bond)> = HashMap::new();
        for n in [150u8, 151, 152, 153] {
            let (b, _) = mk_arb_bond(&mc, &oracle, n, fallback);
            t1_offers.push(hx(n));
            t1_bonds.insert(hx(n), (n, b));
        }
        let h_offer = mc.mine(1);
        for (_, (n, b)) in &t1_bonds {
            hist.push(seat_offer_env(*n, h_offer, &a.case_hex, 1, b));
        }

        // Open Tier 1.
        let fee = crate::arb::seat_fee(a.template.arb_fee, 1);
        let h_open = mc.mine(1);
        let lock = h_open + crate::arb::post_lock() + 100;
        let esc_spk = crate::arb::escrow(&kp(1).1, lock, OutPoint::default(), 0, ScriptBuf::new())
            .tree(&oracle)
            .script_pubkey();
        let post_rec = crate::ledger::post_record(&a.case_id, 1, fee as u32, &kp(1).1, lock);
        let post_op = mc.fund_with_record(esc_spk, crate::arb::panel_size(1) as u64 * fee, &post_rec);
        hist.push(env(&a.caller, h_open, Msg::Escalate { case_id: a.case_hex.clone(), tier: 1, reason: "dispute".into(), post: post_op.txid.to_string() }));
        let draw_h = h_open + crate::draw_blocks();
        let h_draw = mc.mine(crate::draw_blocks() + crate::draw_depth() + 1);
        let t1_hash = mc.hash_at(draw_h);
        let init_seats = crate::arb::draw(&t1_hash, &a.case_hex, 1, &t1_offers, crate::arb::panel_size(1));
        let spare = t1_offers.iter().find(|w| !init_seats.contains(*w)).unwrap().clone();
        let refund_spk = spk(1);
        hist.push(env(&a.caller, h_draw, Msg::Seated {
            case_id: a.case_hex.clone(),
            tier: 1,
            height: draw_h,
            block_hash: t1_hash,
            offers: t1_offers.clone(),
            seats: init_seats.clone(),
            sealed_keys: vec![],
            refund_spk: refund_spk.to_hex_string(),
        }));

        // Compute seizure_spk identically to Replay::seizure_spk().
        let parties_xo = crate::case::parties_key(&a, &r);
        let party_keys: Vec<XOnlyPublicKey> = std::iter::once(&a.caller)
            .chain(r.seats.iter())
            .filter_map(|x| wire::xonly(x))
            .collect();
        let seiz_spk = crate::arb::seizure_tree(&r.archivists, &oracle, &parties_xo, &party_keys)
            .unwrap()
            .0
            .script_pubkey();

        // First two drawn seats stake with valid Msg::Forfeits before the deadline (h_draw + commit_blocks);
        // the third drawn seat misses its stake and is replaced via Msg::Reseated from the spare offer.
        let replaced = init_seats[2].clone();
        let mut final_seats = init_seats.clone();
        final_seats[2] = spare.clone();
        let stake_val = 2 * case_val + crate::arb::unit_value(case_val, crate::arb::max_step(0.0), fee);
        for w in [&init_seats[0], &init_seats[1]] {
            let (n, ref b) = t1_bonds[w];
            let st_op = mc.add_tx(vec![(stake_val, b.tree(&oracle).script_pubkey())], None);
            let sigs = sign_forfeits(n, b, st_op, stake_val, &oracle, fee, &seiz_spk, &refund_spk, crate::arb::max_step(0.0), case_val);
            hist.push(env(w, h_draw + 1, Msg::Forfeits {
                case_id: a.case_hex.clone(),
                tier: 1,
                stake: st_op.to_string(),
                value: stake_val,
                sigs,
                holders: vec![],
                preferred: String::new(),
            }));
        }

        // Advance to replacement draw block (d + draw_blocks()) and bury it.
        let d_unstake = h_draw + a.template.commit_blocks;
        let reseat_draw_h = d_unstake + crate::draw_blocks();
        let h_reseat = mc.mine((reseat_draw_h + crate::draw_depth() + 1).saturating_sub(mc.height()));
        let reseat_hash = mc.hash_at(reseat_draw_h);
        assert_eq!(crate::arb::draw(&reseat_hash, &a.case_hex, 1, &[spare.clone()], 1), vec![spare.clone()]);
        hist.push(env(&a.caller, h_reseat, Msg::Reseated {
            case_id: a.case_hex.clone(),
            tier: 1,
            height: reseat_draw_h,
            block_hash: reseat_hash,
            replaced: replaced.clone(),
            seat: spare.clone(),
            sealed_key: String::new(),
            from: vec![],
        }));

        // Replacement seat also stakes so the panel is fully staked.
        {
            let (n, ref b) = t1_bonds[&spare];
            let st_op = mc.add_tx(vec![(stake_val, b.tree(&oracle).script_pubkey())], None);
            let sigs = sign_forfeits(n, b, st_op, stake_val, &oracle, fee, &seiz_spk, &refund_spk, crate::arb::max_step(0.0), case_val);
            hist.push(env(&spare, h_reseat + 1, Msg::Forfeits {
                case_id: a.case_hex.clone(),
                tier: 1,
                stake: st_op.to_string(),
                value: stake_val,
                sigs,
                holders: vec![],
                preferred: String::new(),
            }));
        }

        // Pay fees for the final 3 seats.
        mc.mine(1);
        let fee_outs: Vec<_> = final_seats.iter().map(|w| (fee, t1_bonds[w].1.payout.clone())).collect();
        let fee_op = mc.add_tx(fee_outs, None);
        mc.mine(1);
        hist.push(env(&a.caller, mc.height(), Msg::FeePaid { case_id: a.case_hex.clone(), tier: 1, txid: fee_op.txid.to_string() }));

        // All 3 final seats vote a Misconduct fault on responder seat 1 (harming seat 2) -> triggers penalties/distribution.
        let mut fault_v = verdict(&[wire::Class::Intervention, wire::Class::Documentation, wire::Class::Documentation], true);
        fault_v.faults = vec![wire::Fault { seat: 1, severity: wire::Severity::Misconduct, harmed: Some(2) }];
        let mut votes = Vec::new();
        for (i, w) in final_seats.iter().enumerate() {
            let salt = [0x40 + i as u8; 32];
            hist.push(env(w, mc.height(), Msg::VerdictCommit { case_id: a.case_hex.clone(), tier: 1, commitment: hex::encode(fault_v.commitment(&salt, w)), twofa_sig: None }));
            hist.push(env(w, mc.height() + 1, Msg::VerdictReveal { case_id: a.case_hex.clone(), tier: 1, verdict: fault_v.clone(), salt: hex::encode(salt) }));
            votes.push((w.clone(), fault_v.clone()));
        }
        let com1 = crate::arb::tier_commitment(&a.case_hex, 1, &final_seats, &votes);
        let h_c = mc.mine(1);
        let com1_op = mc.fund_with_record(spk(31), 1_000, &crate::ledger::tier_record(&a.case_hex, 1, &com1));
        hist.push(env(&arch, h_c, Msg::TierCommitted { case_id: a.case_hex.clone(), tier: 1, txid: com1_op.txid.to_string(), revealed: final_seats.clone(), committed: vec![] }));
        mc.mine(a.template.dispute_blocks + 2);
        mc.rpc.sync_force();

        let full = crate::arb::Replay::build(&hist, &a, &r, &mc.rpc).unwrap();
        assert_eq!(full.tiers[&1].seats, final_seats, "replacement seat must be seated in final panel");
        assert!(full.final_ruling().is_some(), "Tier 1 must finalize after reseating");
        let full_pays = all_payments(&full);
        assert_no_double_spend(&full_pays, "full signed history");
        let full_mine: Vec<&Envelope> = hist.iter().filter(|e| e.msg.case_id() == Some(a.case_hex.as_str())).collect();
        let full_vote = crate::arb::attending_vote(&full_mine, &a, &r, &mc.rpc);

        // 1. 64 shuffles + duplicates: exact match.
        for seed in 0..64u64 {
            let mut rng = StdRng::seed_from_u64(80_000 + seed);
            let mut h = hist.clone();
            let extra: Vec<_> = h.choose_multiple(&mut rng, 5).cloned().collect();
            h.extend(extra);
            h.shuffle(&mut rng);
            let got = crate::arb::Replay::build(&h, &a, &r, &mc.rpc).unwrap();
            assert_eq!(got.tiers[&1].seats, final_seats, "signed shuffle seed {seed}");
            assert_eq!(got.final_ruling(), full.final_ruling(), "signed shuffle seed {seed}");
            assert_eq!(all_payments(&got), full_pays, "signed shuffle seed {seed}");
            let gm: Vec<&Envelope> = h.iter().filter(|e| e.msg.case_id() == Some(a.case_hex.as_str())).collect();
            assert_eq!(
                crate::arb::attending_vote(&gm, &a, &r, &mc.rpc).map(|v| (v.commit_by, v.reveal_by, v.close, v.ballots)),
                full_vote.as_ref().map(|v| (v.commit_by, v.reveal_by, v.close, v.ballots.clone())),
                "signed attending_vote shuffle seed {seed}"
            );
        }

        // 2. 256 random subset removals (keeping SeatOffers): no subset may emit a payment not in full_pays.
        for seed in 0..256u64 {
            let mut rng = StdRng::seed_from_u64(90_000 + seed);
            let mut sub: Vec<Envelope> = hist
                .iter()
                .filter(|e| matches!(e.msg, Msg::SeatOffer { .. }) || rng.gen_bool(0.65))
                .cloned()
                .collect();
            sub.shuffle(&mut rng);
            let Some(got) = crate::arb::Replay::build(&sub, &a, &r, &mc.rpc) else { continue };
            let pays = all_payments(&got);
            assert_no_double_spend(&pays, &format!("signed subset seed {seed}"));
            for p in &pays {
                assert!(
                    full_pays.contains(p),
                    "signed subset seed {seed} produced payment not in full history: {p:?}"
                );
            }
        }
    }
}
