//! Wallet anchoring for the private asset registry (#71/#72): free OpenTimestamps calendars first,
//! the direct BAAR `OP_RETURN` route when the calendars do not deliver in time.
//!
//! A calendar can never backdate a record: the date is the Bitcoin block its proof reaches, checked
//! here against the wallet's own §7.2 headers. What a calendar can do is fail to deliver, which only
//! delays the record. A delay matters when an incident falls inside it (chronology needs inclusion
//! strictly before the incident start), so the wallet does not wait on calendars indefinitely:
//!
//! 1. submit the BAAR payload to every configured calendar (Tor only, see [`OtsTorClient`]);
//! 2. if fewer than `min_calendars` accept, anchor directly at once;
//! 3. otherwise keep upgrading; if no calendar proof verifies against local headers by
//!    `deadline_secs`, anchor directly, once;
//! 4. a direct anchor is tracked until it confirms and its proof verifies against local headers.
//!
//! Whichever proof completes is kept; if both do, both are kept and the earliest inclusion counts
//! (`verify_record_proofs` never multiplies weight). The state serializes, so a restart resumes
//! with the original submission time and never broadcasts a second direct anchor.

use crate::asset_registry::OtsTorClient;
use crate::chain::Rpc;
use bitaid_core::registry::{ots, verify_direct, DirectProof};
use bitcoin::hashes::{sha256d, Hash};
use bitcoin::Txid;
use serde::{Deserialize, Serialize};
use serde_json::json;
use std::collections::BTreeSet;
use std::str::FromStr;

/// Talks to OpenTimestamps calendars. [`OtsTorClient`] is the live implementation.
pub trait CalendarClient {
    /// Submits a BAAR payload; returns the (pending) proof built from the calendars that answered.
    fn submit(&self, payload: &[u8; 37]) -> Result<Vec<u8>, String>;
    /// Fetches completed branches for the pending ones in `ots`; returns the updated proof.
    fn upgrade(&self, payload: &[u8; 37], ots: &[u8]) -> Result<Vec<u8>, String>;
    /// Configured calendar origin URLs when enforced (`Some`), or `None` for open test doubles.
    fn configured_calendars(&self) -> Option<&[String]> {
        None
    }
}

impl CalendarClient for OtsTorClient {
    fn submit(&self, payload: &[u8; 37]) -> Result<Vec<u8>, String> {
        self.submit_baar(payload)
    }
    fn upgrade(&self, payload: &[u8; 37], ots: &[u8]) -> Result<Vec<u8>, String> {
        self.upgrade_ots(payload, ots).map(|(p, _)| p)
    }
    fn configured_calendars(&self) -> Option<&[String]> {
        Some(self.calendars())
    }
}

/// Publishes and locates a direct BAAR anchor. [`Rpc`] is the live implementation.
pub trait DirectAnchorer {
    /// Broadcasts one transaction carrying the 37-byte payload in a single `OP_RETURN`.
    fn broadcast(&self, payload: &[u8; 37]) -> Result<Txid, String>;
    /// The height of the block holding `txid`, once confirmed on the active chain.
    fn confirmed_height(&self, txid: &Txid) -> Option<u32>;
    /// Builds the inclusion proof for a confirmed anchor.
    fn direct_proof(&self, txid: &Txid, height: u32) -> Result<DirectProof, String>;
}

impl DirectAnchorer for Rpc {
    fn broadcast(&self, payload: &[u8; 37]) -> Result<Txid, String> {
        self.op_return(payload)
    }
    fn confirmed_height(&self, txid: &Txid) -> Option<u32> {
        if self.confirmations(txid) == 0 {
            return None;
        }
        self.tx_height(&txid.to_string())
    }
    fn direct_proof(&self, txid: &Txid, height: u32) -> Result<DirectProof, String> {
        let bhash = self
            .block_hash_at(height)
            .ok_or("no block at that height")?;
        let blk = self.call("getblock", json!([bhash, 1]))?;
        let txids: Vec<[u8; 32]> = blk["tx"]
            .as_array()
            .ok_or("getblock: no tx list")?
            .iter()
            .map(|v| {
                v.as_str()
                    .and_then(|s| Txid::from_str(s).ok())
                    .map(|t| t.to_byte_array())
                    .ok_or_else(|| "getblock: bad txid".to_string())
            })
            .collect::<Result<_, _>>()?;
        let tx_index = txids
            .iter()
            .position(|t| *t == txid.to_byte_array())
            .ok_or("anchor not in its block")?;
        let raw_hex = self.call("getrawtransaction", json!([txid.to_string(), false, bhash]))?;
        let raw_tx = hex::decode(raw_hex.as_str().ok_or("getrawtransaction: not hex")?)
            .map_err(|e| e.to_string())?;
        Ok(DirectProof {
            raw_tx,
            height,
            tx_index: tx_index as u32,
            tx_count: txids.len() as u32,
            branch: merkle_branch(&txids, tx_index),
        })
    }
}

/// The transaction Merkle branch for `index`, bottom-up, internal byte order (odd levels duplicate
/// their last node, as Bitcoin does).
pub fn merkle_branch(txids: &[[u8; 32]], mut index: usize) -> Vec<[u8; 32]> {
    let mut level = txids.to_vec();
    let mut branch = Vec::new();
    while level.len() > 1 {
        if level.len() % 2 == 1 {
            level.push(*level.last().expect("non-empty"));
        }
        branch.push(level[index ^ 1]);
        level = level
            .chunks(2)
            .map(|p| {
                let mut b = [0u8; 64];
                b[..32].copy_from_slice(&p[0]);
                b[32..].copy_from_slice(&p[1]);
                sha256d::Hash::hash(&b).to_byte_array()
            })
            .collect();
        index /= 2;
    }
    branch
}

#[derive(Clone, Copy, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct AnchorPolicy {
    /// Calendars that must accept the submission; fewer means anchoring directly at once.
    pub min_calendars: usize,
    /// Seconds to wait for a calendar proof that verifies locally before anchoring directly.
    pub deadline_secs: u64,
}

impl Default for AnchorPolicy {
    /// Two independent calendars, six hours. Public calendars normally complete within a few
    /// hours; registration is slow-paced, so the fee is only paid when they fall behind.
    fn default() -> Self {
        AnchorPolicy {
            min_calendars: 2,
            deadline_secs: 6 * 3600,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub enum AnchorPhase {
    /// Waiting for a calendar proof.
    Calendar,
    /// A direct anchor was broadcast and awaits confirmation (calendars are still upgraded).
    Direct { txid: String, reason: String },
    /// At least one proof verifies against local headers.
    Done,
}

#[derive(Clone, Debug, PartialEq, Eq, Serialize, Deserialize)]
pub struct PendingAnchor {
    /// The 37-byte BAAR v1 payload (`BAAR` ‖ 0x01 ‖ batch root).
    pub payload: Vec<u8>,
    /// Unix time of the calendar submission; the deadline counts from here, across restarts.
    pub submitted_at: u64,
    pub policy: AnchorPolicy,
    /// Distinct top-level calendar branches from configured calendars that accepted the submission.
    pub calendars_accepted: usize,
    /// The OpenTimestamps proof as last upgraded, if any calendar accepted.
    pub ots: Option<Vec<u8>>,
    /// Earliest Bitcoin height the calendar proof verifies at, once it does.
    pub ots_height: Option<u32>,
    /// Broadcast direct-anchor txid, preserved even if an OTS proof finishes while direct confirms.
    #[serde(default)]
    pub direct_txid: Option<String>,
    /// The direct anchor's proof, once confirmed and verified.
    pub direct: Option<DirectProof>,
    pub phase: AnchorPhase,
}

fn payload_of(v: &[u8]) -> Result<[u8; 37], String> {
    v.try_into()
        .map_err(|_| "BAAR payload must be 37 bytes".to_string())
}

fn collect_branch_uris(ts: &ots::Timestamp, out: &mut Vec<String>) {
    for item in &ts.items {
        match item {
            ots::NodeItem::Op { next, .. } => collect_branch_uris(next, out),
            ots::NodeItem::Attestation {
                attestation: ots::RawAttestation::Pending { uri },
                ..
            } => out.push(uri.trim().trim_end_matches('/').to_string()),
            ots::NodeItem::Attestation { .. } => {}
        }
    }
}

fn accepted_calendars(ots_bytes: &[u8], configured: Option<&[String]>) -> usize {
    let Ok(tree) = ots::parse_tree(ots_bytes) else {
        return 0;
    };
    let mut matched = BTreeSet::new();
    let cfg_norm: Option<BTreeSet<String>> = configured.map(|list| {
        list.iter()
            .map(|u| u.trim().trim_end_matches('/').to_string())
            .collect()
    });
    // Count at most one accepted calendar per top-level blinding branch so one calendar
    // cannot fork a subtree with two URIs (or an unconfigured URI) to satisfy `min_calendars`.
    for branch in &tree.timestamp.items {
        let mut uris = Vec::new();
        match branch {
            ots::NodeItem::Op { next, .. } => collect_branch_uris(next, &mut uris),
            ots::NodeItem::Attestation {
                attestation: ots::RawAttestation::Pending { uri },
                ..
            } => uris.push(uri.trim().trim_end_matches('/').to_string()),
            ots::NodeItem::Attestation { .. } => {}
        }
        let picked = match &cfg_norm {
            Some(allow) => uris.into_iter().find(|u| allow.contains(u)),
            None => uris.into_iter().find(|u| !u.is_empty()),
        };
        if let Some(u) = picked {
            matched.insert(u);
        }
    }
    matched.len()
}

fn has_six_confs(height: u32, header_at: &dyn Fn(u32) -> Option<[u8; 80]>) -> bool {
    header_at(height).is_some() && header_at(height.saturating_add(5)).is_some()
}

impl PendingAnchor {
    /// Submits to the calendars and records the result. Never fails: a calendar outage just means
    /// the first [`step`](Self::step) anchors directly.
    pub fn submit(
        payload: &[u8; 37],
        now: u64,
        policy: AnchorPolicy,
        cal: &dyn CalendarClient,
    ) -> Self {
        let ots = cal.submit(payload).ok();
        let calendars_accepted = ots
            .as_deref()
            .map(|b| accepted_calendars(b, cal.configured_calendars()))
            .unwrap_or(0);
        PendingAnchor {
            payload: payload.to_vec(),
            submitted_at: now,
            policy,
            calendars_accepted,
            ots,
            ots_height: None,
            direct_txid: None,
            direct: None,
            phase: AnchorPhase::Calendar,
        }
    }

    /// Advances the anchor: upgrades calendar branches, anchors directly when the policy says so
    /// (at most once), re-checks `< 6`-confirmation inclusions against local headers across
    /// shallow reorgs, keeps polling an in-flight direct tx even if OTS completes first, and
    /// moves to `Done` once a verified proof has reached 6 confirmations against `header_at`.
    pub fn step(
        &mut self,
        now: u64,
        cal: &dyn CalendarClient,
        direct: &dyn DirectAnchorer,
        header_at: &dyn Fn(u32) -> Option<[u8; 80]>,
    ) -> Result<&AnchorPhase, String> {
        let payload = payload_of(&self.payload)?;

        // Backwards compatibility for serialized state created while txid lived only in AnchorPhase::Direct.
        if self.direct_txid.is_none() {
            if let AnchorPhase::Direct { txid, .. } = &self.phase {
                self.direct_txid = Some(txid.clone());
            }
        }

        // Shallow-reorg check: while not yet finalized at 6 confs, re-verify cached inclusions.
        if self.phase != AnchorPhase::Done {
            if self.ots_height.is_some() {
                let valid_h = self
                    .ots
                    .as_deref()
                    .and_then(|p| ots::verify(&payload, p, header_at).ok())
                    .and_then(|(ok, _)| ok.iter().map(|v| v.height).min());
                self.ots_height = valid_h;
            }
            if let Some(d) = &self.direct {
                if verify_direct(&payload, d, header_at).is_err() {
                    self.direct = None;
                }
            }
        }

        // Calendar route: keep upgrading until a branch verifies locally.
        if self.ots_height.is_none() {
            if let Some(cur) = self.ots.clone() {
                if let Ok(next) = cal.upgrade(&payload, &cur) {
                    self.ots = Some(next);
                }
                if let Some(p) = &self.ots {
                    if let Ok((ok, _)) = ots::verify(&payload, p, header_at) {
                        self.ots_height = ok.iter().map(|v| v.height).min();
                    }
                }
            }
        }

        // Fall back to the direct route, at most once.
        if self.phase == AnchorPhase::Calendar
            && self.ots_height.is_none()
            && self.direct_txid.is_none()
        {
            let reason = if self.calendars_accepted < self.policy.min_calendars {
                Some(format!(
                    "{} of {} required calendars accepted",
                    self.calendars_accepted, self.policy.min_calendars
                ))
            } else if now.saturating_sub(self.submitted_at) >= self.policy.deadline_secs {
                Some(format!(
                    "no verified calendar proof after {} s",
                    self.policy.deadline_secs
                ))
            } else {
                None
            };
            if let Some(reason) = reason {
                let txid = direct.broadcast(&payload)?;
                let txid_str = txid.to_string();
                self.direct_txid = Some(txid_str.clone());
                self.phase = AnchorPhase::Direct {
                    txid: txid_str,
                    reason,
                };
            }
        }

        // Direct route: always finish collecting an in-flight direct proof even if OTS arrived later.
        if self.direct.is_none() {
            if let Some(txid_str) = &self.direct_txid {
                let txid = Txid::from_str(txid_str).map_err(|e| e.to_string())?;
                if let Some(h) = direct.confirmed_height(&txid) {
                    let proof = direct.direct_proof(&txid, h)?;
                    if verify_direct(&payload, &proof, header_at).is_ok() {
                        self.direct = Some(proof);
                    }
                }
            }
        }

        let ots_done = self.ots_height.is_some_and(|h| has_six_confs(h, header_at));
        let direct_done = self
            .direct
            .as_ref()
            .is_some_and(|d| has_six_confs(d.height, header_at));
        if ots_done || direct_done {
            self.phase = AnchorPhase::Done;
        }
        Ok(&self.phase)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitaid_core::registry::baar_payload;
    use bitcoin::consensus::encode::serialize;
    use bitcoin::{absolute, transaction, Amount, ScriptBuf, Transaction, TxOut};
    use std::cell::{Cell, RefCell};
    use std::collections::BTreeMap;

    const H: u32 = 800_001;

    /// Calendars that answer `pending` for every name in `up`, and complete when `ready` is set.
    struct MockCal {
        up: Vec<&'static str>,
        ready: Cell<bool>,
    }
    impl CalendarClient for MockCal {
        fn submit(&self, payload: &[u8; 37]) -> Result<Vec<u8>, String> {
            if self.up.is_empty() {
                return Err("all OTS calendar submissions failed".into());
            }
            let branches: Vec<_> = self
                .up
                .iter()
                .enumerate()
                .map(|(i, uri)| {
                    let nonce = [i as u8 + 1; 16];
                    let (_, blinded) = ots::blinded_commitment(payload, &nonce);
                    let ts = ots::Timestamp {
                        items: vec![ots::NodeItem::Attestation {
                            digest: blinded.to_vec(),
                            attestation: ots::RawAttestation::Pending {
                                uri: uri.to_string(),
                            },
                        }],
                    };
                    (nonce, ts)
                })
                .collect();
            ots::build_blinded_proof(payload, &branches).map_err(|e| format!("{e:?}"))
        }
        fn upgrade(&self, _payload: &[u8; 37], cur: &[u8]) -> Result<Vec<u8>, String> {
            if !self.ready.get() {
                return Ok(cur.to_vec());
            }
            let mut tree = ots::parse_tree(cur).map_err(|e| format!("{e:?}"))?;
            for (_, c) in ots::pending_commitments(&tree) {
                let frag = ots::Timestamp {
                    items: vec![ots::NodeItem::Attestation {
                        digest: c.clone(),
                        attestation: ots::RawAttestation::Bitcoin { height: H },
                    }],
                };
                tree = ots::splice_upgrade(&tree, &c, &frag).map_err(|e| format!("{e:?}"))?;
            }
            ots::serialize_proof(&tree).map_err(|e| format!("{e:?}"))
        }
    }

    /// A chain where the anchor confirms when `confirm_at` is set; counts broadcasts.
    struct MockChain {
        broadcasts: Cell<usize>,
        confirm_at: Cell<Option<u32>>,
        tx: RefCell<Option<Transaction>>,
    }
    impl DirectAnchorer for MockChain {
        fn broadcast(&self, payload: &[u8; 37]) -> Result<Txid, String> {
            self.broadcasts.set(self.broadcasts.get() + 1);
            let tx = Transaction {
                version: transaction::Version::TWO,
                lock_time: absolute::LockTime::ZERO,
                input: vec![],
                output: vec![
                    TxOut {
                        value: Amount::ZERO,
                        script_pubkey: ScriptBuf::new_op_return(payload),
                    },
                    TxOut {
                        value: Amount::from_sat(1_000),
                        script_pubkey: ScriptBuf::new(),
                    },
                ],
            };
            let id = tx.compute_txid();
            *self.tx.borrow_mut() = Some(tx);
            Ok(id)
        }
        fn confirmed_height(&self, _txid: &Txid) -> Option<u32> {
            self.confirm_at.get()
        }
        fn direct_proof(&self, txid: &Txid, height: u32) -> Result<DirectProof, String> {
            let tx = self.tx.borrow().clone().ok_or("no tx")?;
            let coinbase = [7u8; 32];
            let ids = vec![coinbase, txid.to_byte_array()];
            Ok(DirectProof {
                raw_tx: serialize(&tx),
                height,
                tx_index: 1,
                tx_count: 2,
                branch: merkle_branch(&ids, 1),
            })
        }
    }

    fn mock_chain() -> MockChain {
        MockChain {
            broadcasts: Cell::new(0),
            confirm_at: Cell::new(None),
            tx: RefCell::new(None),
        }
    }

    /// Headers whose Merkle roots make the mock proofs verify, plus 5 more blocks so 6 confirmations settle.
    fn headers(anchor: &PendingAnchor, chain: &MockChain) -> BTreeMap<u32, [u8; 80]> {
        let mut m = BTreeMap::new();
        if let Some(p) = &anchor.ots {
            if let Ok(t) = ots::parse_tree(p) {
                if let Some((_, c)) = ots::pending_commitments(&t).first() {
                    let mut h = [0u8; 80];
                    h[36..68].copy_from_slice(c);
                    m.insert(H, h);
                    for k in 1..=5 {
                        m.insert(H + k, [0u8; 80]);
                    }
                }
            }
        }
        if let Some(tx) = chain.tx.borrow().as_ref() {
            let ids = [[7u8; 32], tx.compute_txid().to_byte_array()];
            let mut b = [0u8; 64];
            b[..32].copy_from_slice(&ids[0]);
            b[32..].copy_from_slice(&ids[1]);
            let mut h = [0u8; 80];
            h[36..68].copy_from_slice(&sha256d::Hash::hash(&b).to_byte_array());
            m.insert(H + 1, h);
            for k in 1..=5 {
                m.entry(H + 1 + k).or_insert([0u8; 80]);
            }
        }
        m
    }

    fn payload() -> [u8; 37] {
        baar_payload(&[0x42; 32])
    }

    fn step(
        a: &mut PendingAnchor,
        now: u64,
        cal: &MockCal,
        chain: &MockChain,
        hdrs: &BTreeMap<u32, [u8; 80]>,
    ) -> AnchorPhase {
        a.step(now, cal, chain, &|h| hdrs.get(&h).copied())
            .unwrap()
            .clone()
    }

    #[test]
    fn calendars_deliver_in_time_no_fee_paid() {
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(false),
        };
        let chain = mock_chain();
        let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
        assert_eq!(a.calendars_accepted, 2);
        let hdrs = headers(&a, &chain);
        assert_eq!(
            step(&mut a, 1_000 + 3_600, &cal, &chain, &hdrs),
            AnchorPhase::Calendar
        );
        cal.ready.set(true);
        assert_eq!(
            step(&mut a, 1_000 + 7_200, &cal, &chain, &hdrs),
            AnchorPhase::Done
        );
        assert_eq!(a.ots_height, Some(H));
        assert_eq!(
            chain.broadcasts.get(),
            0,
            "no direct anchor when calendars deliver"
        );
    }

    #[test]
    fn deadline_passes_anchor_directly_exactly_once() {
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(false),
        };
        let chain = mock_chain();
        let p = AnchorPolicy::default();
        let mut a = PendingAnchor::submit(&payload(), 1_000, p, &cal);
        let hdrs = headers(&a, &chain);
        assert_eq!(
            step(&mut a, 1_000 + p.deadline_secs - 1, &cal, &chain, &hdrs),
            AnchorPhase::Calendar
        );
        assert!(matches!(
            step(&mut a, 1_000 + p.deadline_secs, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
        // repeated steps (and a restart) never broadcast again
        let mut a: PendingAnchor =
            serde_json::from_str(&serde_json::to_string(&a).unwrap()).unwrap();
        assert!(matches!(
            step(&mut a, 1_000 + p.deadline_secs + 60, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
        assert_eq!(chain.broadcasts.get(), 1);
        // confirmed, verified against local headers
        chain.confirm_at.set(Some(H + 1));
        let hdrs = headers(&a, &chain);
        assert_eq!(
            step(&mut a, 1_000 + p.deadline_secs + 600, &cal, &chain, &hdrs),
            AnchorPhase::Done
        );
        assert_eq!(a.direct.as_ref().map(|d| d.height), Some(H + 1));
        assert_eq!(chain.broadcasts.get(), 1);
    }

    #[test]
    fn too_few_calendars_or_none_anchor_directly_at_once() {
        for up in [vec!["https://a.cal"], vec![]] {
            let cal = MockCal {
                up,
                ready: Cell::new(false),
            };
            let chain = mock_chain();
            let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
            let hdrs = headers(&a, &chain);
            assert!(matches!(
                step(&mut a, 1_001, &cal, &chain, &hdrs),
                AnchorPhase::Direct { .. }
            ));
            assert_eq!(chain.broadcasts.get(), 1);
        }
    }

    #[test]
    fn unverifiable_calendar_proof_is_not_trusted() {
        // the calendar claims completion, but the wallet's own header at that height disagrees
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(true),
        };
        let chain = mock_chain();
        let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
        let mut wrong = [0u8; 80];
        wrong[36] = 1;
        let hdrs: BTreeMap<u32, [u8; 80]> = [(H, wrong)].into();
        assert_eq!(
            step(&mut a, 2_000, &cal, &chain, &hdrs),
            AnchorPhase::Calendar
        );
        assert_eq!(a.ots_height, None);
        assert!(matches!(
            step(&mut a, 1_000 + 6 * 3600, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
    }

    #[test]
    fn late_calendar_proof_after_direct_anchor_completes_and_is_kept() {
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(false),
        };
        let chain = mock_chain();
        let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
        let hdrs = headers(&a, &chain);
        assert!(matches!(
            step(&mut a, 1_000 + 6 * 3600, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
        cal.ready.set(true);
        assert_eq!(
            step(&mut a, 1_000 + 6 * 3600 + 60, &cal, &chain, &hdrs),
            AnchorPhase::Done
        );
        assert_eq!(a.ots_height, Some(H));
        assert_eq!(chain.broadcasts.get(), 1);
    }

    #[test]
    fn merkle_branch_matches_block_root_odd_count() {
        let ids: Vec<[u8; 32]> = (0u8..5).map(|i| [i; 32]).collect();
        let root = |idx: usize| {
            let mut acc = ids[idx];
            let mut i = idx;
            for sib in merkle_branch(&ids, idx) {
                let mut b = [0u8; 64];
                if i % 2 == 0 {
                    b[..32].copy_from_slice(&acc);
                    b[32..].copy_from_slice(&sib);
                } else {
                    b[..32].copy_from_slice(&sib);
                    b[32..].copy_from_slice(&acc);
                }
                acc = sha256d::Hash::hash(&b).to_byte_array();
                i /= 2;
            }
            acc
        };
        let r = root(0);
        assert!((1..5).all(|i| root(i) == r));
    }

    #[test]
    fn single_calendar_forking_two_uris_or_unconfigured_uri_still_triggers_fallback() {
        // One hostile calendar forks a single blinding branch with two URIs (one unconfigured)
        struct SpoofingCal {
            cfg: Vec<String>,
        }
        impl CalendarClient for SpoofingCal {
            fn submit(&self, payload: &[u8; 37]) -> Result<Vec<u8>, String> {
                let nonce = [0x11u8; 16];
                let (_, blinded) = ots::blinded_commitment(payload, &nonce);
                let ts = ots::Timestamp {
                    items: vec![
                        ots::NodeItem::Attestation {
                            digest: blinded.to_vec(),
                            attestation: ots::RawAttestation::Pending {
                                uri: "https://a.cal".into(),
                            },
                        },
                        ots::NodeItem::Attestation {
                            digest: blinded.to_vec(),
                            attestation: ots::RawAttestation::Pending {
                                uri: "https://evil-unconfigured.cal".into(),
                            },
                        },
                    ],
                };
                ots::build_blinded_proof(payload, &[(nonce, ts)]).map_err(|e| format!("{e:?}"))
            }
            fn upgrade(&self, _payload: &[u8; 37], cur: &[u8]) -> Result<Vec<u8>, String> {
                Ok(cur.to_vec())
            }
            fn configured_calendars(&self) -> Option<&[String]> {
                Some(&self.cfg)
            }
        }

        let cal = SpoofingCal {
            cfg: vec!["https://a.cal".into(), "https://b.cal".into()],
        };
        let chain = mock_chain();
        let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
        assert_eq!(
            a.calendars_accepted, 1,
            "one blinding branch counts at most as 1"
        );
        assert!(matches!(
            a.step(1_001, &cal, &chain, &|_| None).unwrap(),
            AnchorPhase::Direct { .. }
        ));

        // Purely unconfigured URI yields 0 accepted calendars
        let bad_cfg = SpoofingCal {
            cfg: vec!["https://other.cal".into()],
        };
        let a2 = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &bad_cfg);
        assert_eq!(a2.calendars_accepted, 0);
    }

    #[test]
    fn in_flight_direct_txid_is_collected_even_after_ots_finishes_first() {
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(false),
        };
        let chain = mock_chain();
        let mut a = PendingAnchor::submit(&payload(), 1_000, AnchorPolicy::default(), &cal);
        let hdrs = headers(&a, &chain);
        // Deadline hits -> direct tx broadcast, still unconfirmed
        assert!(matches!(
            step(&mut a, 1_000 + 6 * 3600, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
        assert!(a.direct_txid.is_some());
        // OTS delivers first with 6 confirmations -> phase moves to Done
        cal.ready.set(true);
        assert_eq!(
            step(&mut a, 1_000 + 6 * 3600 + 10, &cal, &chain, &hdrs),
            AnchorPhase::Done
        );
        assert!(a.direct.is_none());
        // Later, the in-flight direct tx confirms -> step() MUST still record its DirectProof
        chain.confirm_at.set(Some(H + 1));
        let hdrs = headers(&a, &chain);
        assert_eq!(
            step(&mut a, 1_000 + 6 * 3600 + 20, &cal, &chain, &hdrs),
            AnchorPhase::Done
        );
        assert!(
            a.direct.is_some(),
            "in-flight direct txid must not be forgotten after OTS completes"
        );
    }

    #[test]
    fn shallow_reorg_before_six_confirmations_clears_ots_and_falls_back() {
        let cal = MockCal {
            up: vec!["https://a.cal", "https://b.cal"],
            ready: Cell::new(true),
        };
        let chain = mock_chain();
        let p = AnchorPolicy::default();
        let mut a = PendingAnchor::submit(&payload(), 1_000, p, &cal);
        let mut hdrs = headers(&a, &chain);
        // Drop confirmations to 1 only (remove H + 5)
        hdrs.retain(|&h, _| h <= H);
        // Verified at H, but only 1 conf so NOT Done yet
        assert_eq!(
            step(&mut a, 2_000, &cal, &chain, &hdrs),
            AnchorPhase::Calendar
        );
        assert_eq!(a.ots_height, Some(H));

        // Shallow reorg replaces block H with a different block -> OTS proof is invalidated!
        let mut reorged = [0u8; 80];
        reorged[36] = 0x99;
        hdrs.insert(H, reorged);
        assert_eq!(
            step(&mut a, 2_500, &cal, &chain, &hdrs),
            AnchorPhase::Calendar
        );
        assert_eq!(a.ots_height, None, "reorged 1-conf proof must be cleared");
        // Now when the 6h deadline passes, direct fallback fires!
        assert!(matches!(
            step(&mut a, 1_000 + p.deadline_secs, &cal, &chain, &hdrs),
            AnchorPhase::Direct { .. }
        ));
        assert_eq!(chain.broadcasts.get(), 1);
    }
}
