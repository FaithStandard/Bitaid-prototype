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
}
