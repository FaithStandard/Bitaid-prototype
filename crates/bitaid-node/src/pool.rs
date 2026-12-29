//! The oracle pool behind the node (Specification §3.3, B.3), over the same relays as everything else.
//!
//! Members run the FROST key generation and one Feldman-verified nonce batch on stored (non-ephemeral)
//! announcement events, so callers and responders that start later read the pool's public data from
//! the relays and check it themselves. In service:
//! * a caller proposes nonce indices for its case and needs t members to reserve them;
//! * a caller coordinates the FROST co-signature of the incident transaction, every member checking the
//!   transaction against the case before committing, and a member that commits but stalls is replaced;
//! * every member replays the case's ballots itself and releases its attestation share in public;
//!   anyone combines t valid shares, and a share for any other outcome is signed evidence against
//!   the member who released it. No member, and no coordinator, can attest alone.
use crate::node::{point_hex, Node};
use crate::nostr::{kind, Filter};
use crate::wire::{self, Msg};
use bitaid_oracle::attest::{self, Share};
use bitaid_oracle::conv;
use bitaid_oracle::keygen::{MemberKey, PoolPublic};
use bitaid_oracle::nonces::{self, Batch, BatchPublic, Commitments};
use bitcoin::{OutPoint, Txid};
use frost_secp256k1_tr as frost;
use musig2::secp::{Point, Scalar};
use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::str::FromStr;
use std::time::{Duration, Instant};

/// What a non-member needs: the pool key, every member's identity, and the nonce batch's public side.
#[derive(Clone)]
pub struct PoolView {
    pub name: String,
    pub t: usize,
    pub members: Vec<u16>,
    /// member id -> identity key (hex x-only)
    pub ids: BTreeMap<u16, String>,
    /// the attestation key: signs outcomes only, under the batch's committed nonces
    pub public: PoolPublic,
    /// the co-signing key: the one in funding and bond scripts, signs transactions only
    pub cosign: PoolPublic,
    /// the preferred co-signing key (B.1 two doors): a separate key generation at ⌈3N/4⌉ of the pool,
    /// signs only the two-door distributions; `None` for a pool set up without it
    pub preferred: Option<PoolPublic>,
    pub batch: BatchPublic,
}

impl PoolView {
    /// The co-signing key as it appears in scripts (x-only, hex).
    pub fn key_hex(&self) -> String {
        hex::encode(self.cosign.xonly())
    }
    /// The attestation key (x-only, hex).
    pub fn attest_hex(&self) -> String {
        hex::encode(self.public.xonly())
    }
    /// The preferred co-signing key (x-only, hex), if the pool has one.
    pub fn preferred_hex(&self) -> Option<String> {
        self.preferred.as_ref().map(|p| hex::encode(p.xonly()))
    }
    /// The preferred key's threshold, as its key generation recorded it.
    pub fn preferred_threshold(&self) -> Option<usize> {
        self.preferred.as_ref().and_then(|p| p.public.min_signers()).map(|t| t as usize)
    }
    /// Both keys, as a registration names the pool.
    pub fn pool_id(&self) -> String {
        crate::case::pool_id_full(&self.key_hex(), &self.attest_hex(), &self.preferred_hex().unwrap_or_default())
    }
    pub fn member_of(&self, identity: &str) -> Option<u16> {
        self.ids
            .iter()
            .find(|(_, v)| v.as_str() == identity)
            .map(|(k, _)| *k)
    }
    pub fn identities(&self) -> Vec<String> {
        self.members.iter().map(|m| self.ids[m].clone()).collect()
    }
}

fn pool_tags(name: &str) -> Vec<Vec<String>> {
    vec![vec!["pool".into(), name.into()]]
}

fn send_pool(n: &mut Node, name: &str, m: Msg) {
    n.send(kind::ANNOUNCE, pool_tags(name), m, None);
}

/// Reads the pool's setup from the relays and checks it: every listed member ready with the same key
/// and qualified dealers, the nonce batch rebuilt from the dealers' commitments.
pub fn discover(n: &mut Node, name: &str, timeout: Duration) -> Option<PoolView> {
    let v = find(n, name, timeout)?;
    n.pool_members = (v.key_hex(), v.identities().into_iter().collect());
    crate::keeping::know_pool(&v.key_hex(), &v.identities());
    Some(v)
}

fn find(n: &mut Node, name: &str, timeout: Duration) -> Option<PoolView> {
    n.subscribe(
        "pool-view",
        vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)],
    );
    let nm = name.to_string();
    let end = Instant::now() + timeout;
    // every announcement kept, from whoever sent it: anyone can send one, so none may displace
    // another, and a stranger's cannot void the pool (review finding: one spoofed hello blinded
    // discovery for every node joining after)
    let mut hello: BTreeMap<(u16, String), u16> = BTreeMap::new(); // (member, identity) -> t
    // ready by (member, identity) -> (key|public with every member's identity, members, qualified)
    let mut ready: BTreeMap<(u16, String), (String, Vec<u16>, Vec<u16>)> = BTreeMap::new();
    let mut commits: BTreeMap<String, Commitments> = BTreeMap::new(); // by sender identity
    loop {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            return None;
        }
        let env = n.wait(left, |env, _| match &env.msg {
            Msg::PoolHello { pool, .. }
            | Msg::PoolReady { pool, .. }
            | Msg::PoolNonceCommit { pool, .. }
                if *pool == nm =>
            {
                Some(env.clone())
            }
            _ => None,
        })?;
        match env.msg {
            Msg::PoolHello { member, t, .. } => {
                hello.insert((member, env.sender.clone()), t);
            }
            Msg::PoolReady {
                member,
                key,
                public,
                members,
                qualified,
                ids,
                ..
            } => {
                // a ready counts only from the identity it itself names for its member: a copy sent
                // by anyone else is ignored, and a ready naming other identities is another pool
                let own = members.iter().position(|m| *m == member).and_then(|i| ids.get(i));
                if own == Some(&env.sender) {
                    ready.insert((member, env.sender.clone()), (format!("{key}|{public}|{}", ids.join(",")), members, qualified));
                }
            }
            Msg::PoolNonceCommit { commitments, .. } => {
                if let Ok(c) = serde_json::from_str::<Commitments>(&commitments) {
                    commits.insert(env.sender.clone(), c);
                }
            }
            _ => {}
        }
        // a pool is complete when, for one agreed key, member list and dealer set, every member
        // has said ready with the identity it said hello with, each member a different identity
        let mut found: Vec<(String, Vec<u16>, Vec<u16>, BTreeMap<u16, String>, u16)> = vec![];
        let views: BTreeSet<(String, Vec<u16>, Vec<u16>)> = ready.values().cloned().collect();
        for (kp, members, qualified) in views {
            let mut ids: BTreeMap<u16, String> = BTreeMap::new();
            let mut t0 = None;
            for m in &members {
                let who: Vec<&String> = ready
                    .iter()
                    .filter(|((rm, id), v)| rm == m && v.0 == kp && v.1 == members && v.2 == qualified && hello.contains_key(&(*m, (*id).clone())))
                    .map(|((_, id), _)| id)
                    .collect();
                if who.len() == 1 {
                    ids.insert(*m, who[0].clone());
                    t0 = t0.or(hello.get(&(*m, who[0].clone())).copied());
                }
            }
            let distinct: BTreeSet<&String> = ids.values().collect();
            if ids.len() == members.len() && distinct.len() == members.len() && !members.is_empty() {
                found.push((kp, members, qualified, ids, t0.unwrap_or(0)));
            }
        }
        if found.len() > 1 {
            n.log("pool setup: two complete pools under one name; not choosing between them");
            return None;
        }
        let Some((first, members, qualified, ids, t)) = found.pop() else {
            continue;
        };
        // a dealer's commitments count only if published by that dealer's own identity
        let by_dealer: BTreeMap<u16, Commitments> = commits
            .iter()
            .filter(|(sender, c)| ids.get(&c.dealer) == Some(*sender))
            .map(|(_, c)| (c.dealer, c.clone()))
            .collect();
        let q: BTreeSet<u16> = qualified.iter().copied().collect();
        if !q.iter().all(|d| by_dealer.contains_key(d)) {
            continue; // commitments still arriving
        }
        // every qualified dealer's commitments of one shape, or the view would void or panic
        let shape = |c: &Commitments| (c.c.len(), c.c.first().map_or(0, |v| v.len()), c.c.iter().all(|v| v.len() == c.c[0].len()));
        let s0 = shape(&by_dealer[q.iter().next()?]);
        if !s0.2 || s0.0 == 0 || q.iter().any(|d| shape(&by_dealer[d]) != s0) {
            n.log("pool setup: dealers' nonce commitments differ in shape; not using this pool");
            return None;
        }
        let pk = |i: usize| {
            frost::keys::PublicKeyPackage::deserialize(&hex::decode(first.split('|').nth(i)?).ok()?).ok()
        };
        let (public, cosign) = (pk(1)?, pk(2)?);
        // "key|attest|cosign|ids" or, with the preferred key, "key|attest|cosign|preferred|ids"
        let preferred = if first.split('|').count() == 5 {
            let p = pk(3)?;
            let want = bitaid_core::stall::preferred_threshold(members.len());
            // with two doors the ordinary key is exactly a strict majority of the effective pool,
            // and the three group keys are pairwise distinct
            let ord = bitaid_core::stall::ordinary_threshold(members.len());
            if cosign.min_signers() != Some(ord as u16)
                || public.verifying_key() == cosign.verifying_key()
                || public.verifying_key() == p.verifying_key()
            {
                n.log(&format!(
                    "pool setup: two-door pool whose ordinary threshold {:?} is not ⌊N/2⌋+1 = {ord}, or whose keys repeat; not using this pool",
                    cosign.min_signers()
                ));
                return None;
            }
            if p.min_signers() != Some(want as u16) || p.verifying_key() == cosign.verifying_key() {
                n.log(&format!(
                    "pool setup: preferred key threshold {:?} is not ⌈3N/4⌉ = {want}, or reuses the co-signing key; not using this pool",
                    p.min_signers()
                ));
                return None;
            }
            Some(PoolPublic { public: p })
        } else {
            None
        };
        let batch = nonces::public_view(&members, &by_dealer, &q);
        let t = t as usize;
        return Some(PoolView {
            name: name.into(),
            t,
            members,
            ids,
            public: PoolPublic { public },
            cosign: PoolPublic { public: cosign },
            preferred,
            batch,
        });
    }
}

// =================================================================== member

pub struct MemberCfg {
    pub name: String,
    pub id: u16,
    pub n: u16,
    pub t: u16,
    pub batch: usize,
    pub stall: bool,
    pub liar: bool,
    pub wait: Duration,
}

pub struct Member {
    pub cfg: MemberCfg,
    /// attestation share
    pub key: MemberKey,
    /// co-signing share
    pub cosign_key: MemberKey,
    /// preferred co-signing share (⌈3N/4⌉), when the pool was set up with two doors
    pub preferred_key: Option<MemberKey>,
    pub batch: Batch,
    pub view: PoolView,
    /// this member's setup announcements (hello, nonce commitments, ready), sent again from time to
    /// time: relays keep a message a day at most and may evict a busy sender's oldest first, and a
    /// node that joins later still has to find and check the pool
    pub announced: Vec<Msg>,
}

impl Member {
    pub fn reannounce(&self, n: &mut Node) {
        for m in &self.announced {
            send_pool(n, &self.cfg.name, m.clone());
        }
    }
}

fn collect_pool<T>(
    n: &mut Node,
    name: &str,
    want: usize,
    wait: Duration,
    mut f: impl FnMut(&wire::Envelope) -> Option<(u16, T)>,
) -> BTreeMap<u16, T> {
    let nm = name.to_string();
    let mut out = BTreeMap::new();
    let end = Instant::now() + wait;
    let t0 = Instant::now();
    let mut next_note = Instant::now() + Duration::from_secs(300);
    while out.len() < want {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        // say who is still missing every five minutes, so a stalled setup shows where it stands
        if Instant::now() >= next_note {
            n.log(&format!(
                "pool setup: after {} s, {} of {} expected messages, from members {:?}",
                t0.elapsed().as_secs(),
                out.len(),
                want,
                out.keys().collect::<Vec<_>>()
            ));
            next_note = Instant::now() + Duration::from_secs(300);
        }
        let left = left.min(next_note.saturating_duration_since(Instant::now()).max(Duration::from_secs(1)));
        let got = n.wait(left, |env, e| {
            if e.tag("pool") != Some(nm.as_str()) {
                return None;
            }
            f(env)
        });
        match got {
            Some((k, v)) => {
                out.insert(k, v);
            }
            None if Instant::now() < end => continue,
            None => break,
        }
    }
    out
}

/// Key generation and the nonce batch, over the relays.
pub fn setup(n: &mut Node, cfg: MemberCfg) -> Result<Member, String> {
    let m = join(n, cfg)?;
    n.pool_members = (m.view.key_hex(), m.view.identities().into_iter().collect());
    crate::keeping::know_pool(&m.view.key_hex(), &m.view.identities());
    Ok(m)
}

fn join(n: &mut Node, cfg: MemberCfg) -> Result<Member, String> {
    let name = cfg.name.clone();
    let me = cfg.id;
    n.subscribe(
        "pool-setup",
        vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)],
    );
    std::thread::sleep(Duration::from_millis(300));
    let hello_msg = Msg::PoolHello {
        pool: name.clone(),
        member: me,
        n: cfg.n,
        t: cfg.t,
    };
    send_pool(n, &name, hello_msg.clone());
    // the newest hello per member wins: a member that restarted (or a stale process left from an
    // earlier run) said hello under another identity, and only the newest one is still listening.
    // Once all are present, a short grace lets a newer hello replace an older one.
    let mut seen: BTreeMap<u16, (u64, wire::Hex32)> = BTreeMap::new();
    let end = Instant::now() + cfg.wait;
    let mut grace: Option<Instant> = None;
    loop {
        let stop = grace.unwrap_or(end).min(end);
        let left = stop.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        let got = n.wait(left, |env, e| {
            if e.tag("pool") != Some(name.as_str()) {
                return None;
            }
            match &env.msg {
                Msg::PoolHello { member, .. } => Some((*member, e.created_at, env.sender.clone())),
                _ => None,
            }
        });
        let Some((m, at, who)) = got else { break };
        if seen.get(&m).map_or(true, |(t, _)| at >= *t) {
            seen.insert(m, (at, who));
        }
        if grace.is_none() && seen.len() >= cfg.n as usize {
            grace = Some(Instant::now() + Duration::from_secs(10));
        }
    }
    let hellos: BTreeMap<u16, wire::Hex32> = seen.into_iter().map(|(m, (_, w))| (m, w)).collect();
    if hellos.len() < cfg.n as usize {
        return Err(format!(
            "only {} of {} members said hello",
            hellos.len(),
            cfg.n
        ));
    }
    let members: Vec<u16> = hellos.keys().copied().collect();
    n.log(&format!(
        "all pool members present: {}",
        hellos.iter().map(|(m, w)| format!("{m}={}", crate::pre(w, 8))).collect::<Vec<_>>().join(" ")
    ));
    // ---- two FROST key generations: one key only attests outcomes under the batch's committed
    // nonces, the other only co-signs transactions with fresh nonces. One key doing both would let
    // a party steering many cases combine attestations into a co-signature (ROS); forgeries under
    // the attestation key sign nothing that spends.
    // with two doors (B.1) the ordinary key must be exactly a strict majority of the members present
    if two_doors_enabled() {
        let ord = bitaid_core::stall::ordinary_threshold(members.len()) as u16;
        if cfg.t != ord {
            return Err(format!(
                "two-door pool setup refused: threshold {} is not a strict majority of {} members ({ord})",
                cfg.t,
                members.len()
            ));
        }
    }
    let key = dkg(n, &name, me, &cfg, &members, &hellos, "", cfg.t)?;
    let cosign_key = dkg(n, &name, me, &cfg, &members, &hellos, "cosign", cfg.t)?;
    n.log(&format!("pool keys: attestation {}, co-signing {}", hex::encode(key.xonly()), hex::encode(cosign_key.xonly())));
    // ---- the preferred co-signing key (B.1 two doors), its own key generation at ⌈3N/4⌉ of the
    // members present; off unless BITAID_TWO_DOORS=1 (activation stays off)
    let preferred_key = if two_doors_enabled() {
        let tp = bitaid_core::stall::preferred_threshold(members.len()) as u16;
        let k = dkg(n, &name, me, &cfg, &members, &hellos, "preferred", tp)?;
        if k.xonly() == key.xonly() || k.xonly() == cosign_key.xonly() || key.xonly() == cosign_key.xonly() {
            return Err("two-door pool setup refused: the three group keys are not distinct".into());
        }
        n.log(&format!("pool keys: preferred {} at {tp} of {}", hex::encode(k.xonly()), members.len()));
        Some(k)
    } else {
        None
    };
    let keys = n.keys;
    let ids = hellos.clone();
    let idx = |m: u16| wire::xonly(&hellos[&m]).unwrap();
    // ---- nonce batch
    let dealer = nonces::Dealer::new(me, &key.attest_share(), 1, cfg.batch, cfg.t);
    let mine_c = dealer.commitments(1);
    let commit_msg = Msg::PoolNonceCommit {
        pool: name.clone(),
        commitments: serde_json::to_string(&mine_c).unwrap(),
    };
    send_pool(n, &name, commit_msg.clone());
    let mut bundle = vec![];
    for &to in &members {
        if to != me {
            let sh = serde_json::to_vec(&dealer.shares_for(to, 1)).unwrap();
            let aad = format!("{name}/nonce/{me}/{to}");
            bundle.push((
                to,
                hex::encode(wire::seal(&n.keys, &idx(to), aad.as_bytes(), &sh)),
            ));
        }
    }
    send_pool(
        n,
        &name,
        Msg::PoolNonceShare {
            pool: name.clone(),
            from: me,
            sealed: bundle,
        },
    );
    let mut commits = collect_pool(n, &name, cfg.n as usize - 1, cfg.wait, |env| {
        match &env.msg {
            Msg::PoolNonceCommit { commitments, .. } => {
                let c: Commitments = serde_json::from_str(commitments).ok()?;
                // the shape this member's own batch has: as many nonces, each of degree t - 1; a dealer
                // sending more or fewer would void or crash every attestation under the batch
                let shape = c.c.len() == mine_c.c.len() && c.c.iter().all(|v| v.len() == mine_c.c[0].len());
                (shape && c.dealer != me && ids.get(&c.dealer) == Some(&env.sender)).then_some((c.dealer, c))
            }
            _ => None,
        }
    });
    commits.insert(me, mine_c);
    let shares = collect_pool(n, &name, cfg.n as usize - 1, cfg.wait, |env| {
        match &env.msg {
            Msg::PoolNonceShare { from, sealed, .. }
                if *from != me && ids.get(from) == Some(&env.sender) =>
            {
                let mine = &sealed.iter().find(|(to, _)| *to == me)?.1;
                let aad = format!("{name}/nonce/{from}/{me}");
                let pt = wire::unseal(
                    &keys,
                    &wire::xonly(&env.sender)?,
                    aad.as_bytes(),
                    &hex::decode(mine).ok()?,
                );
                Some((
                    *from,
                    pt.and_then(|p| serde_json::from_slice::<nonces::Shares>(&p).ok()),
                ))
            }
            _ => None,
        }
    });
    let mut received = BTreeMap::new();
    received.insert(me, dealer.shares_for(me, 1));
    let mut bad = vec![];
    for m in &members {
        if *m == me {
            continue;
        }
        match shares.get(m).cloned().flatten() {
            Some(s)
                if commits
                    .get(m)
                    .map(|c| nonces::verify_share(c, &s))
                    .unwrap_or(false) =>
            {
                received.insert(*m, s);
            }
            _ => bad.push(*m),
        }
    }
    // test only: accuse every other dealer falsely (they must answer, and stay qualified)
    let accusation = if crate::config::var("BITAID_TEST_ACCUSE_ALL").is_ok() {
        members.iter().copied().filter(|m| *m != me).collect()
    } else {
        bad.clone()
    };
    send_pool(
        n,
        &name,
        Msg::PoolNonceStatus {
            pool: name.clone(),
            member: me,
            bad: accusation,
        },
    );
    let statuses = collect_pool(n, &name, cfg.n as usize - 1, cfg.wait, |env| {
        match &env.msg {
            Msg::PoolNonceStatus { member, bad, .. }
                if *member != me && ids.get(member) == Some(&env.sender) =>
            {
                Some((*member, bad.clone()))
            }
            _ => None,
        }
    });
    // complaints: (complainer, dealer). A dealer is not disqualified on anyone's word: it answers each
    // complaint by publishing the disputed shares, and only a missing or failing answer disqualifies it
    // (review finding: one member accusing every other dealer would otherwise be left the only dealer,
    // knowing every nonce, and the first attestation would give it the pool key)
    let mut complaints: Vec<(u16, u16)> = bad.iter().map(|d| (me, *d)).collect();
    for (who, list) in &statuses {
        for d in list {
            if d != who && members.contains(d) {
                complaints.push((*who, *d));
            }
        }
    }
    let against_me: Vec<u16> = complaints.iter().filter(|c| c.1 == me).map(|c| c.0).collect();
    if !against_me.is_empty() {
        let shares = against_me
            .iter()
            .map(|to| serde_json::to_string(&dealer.shares_for(*to, 1)).unwrap())
            .collect();
        send_pool(
            n,
            &name,
            Msg::PoolNonceReveal {
                pool: name.clone(),
                dealer: me,
                shares,
            },
        );
    }
    let accused: BTreeSet<u16> = complaints.iter().map(|c| c.1).filter(|d| *d != me).collect();
    let reveals = if accused.is_empty() {
        BTreeMap::new()
    } else {
        collect_pool(n, &name, accused.len(), cfg.wait, |env| match &env.msg {
            Msg::PoolNonceReveal { dealer, shares, .. }
                if accused.contains(dealer) && ids.get(dealer) == Some(&env.sender) =>
            {
                let v: Vec<nonces::Shares> =
                    shares.iter().filter_map(|x| serde_json::from_str(x).ok()).collect();
                Some((*dealer, v))
            }
            _ => None,
        })
    };
    let mut qualified: BTreeSet<u16> = members.iter().copied().collect();
    for (who, d) in &complaints {
        if *d == me {
            continue;
        }
        let answer = reveals
            .get(d)
            .and_then(|v| v.iter().find(|x| x.to == *who && x.dealer == *d))
            .filter(|x| commits.get(d).map(|c| nonces::verify_share(c, x)).unwrap_or(false));
        match answer {
            Some(x) => {
                // the complaint is answered: the dealer stays; a complainer that is this member now has
                // its share
                if *who == me {
                    received.insert(*d, x.clone());
                }
            }
            None => {
                qualified.remove(d);
            }
        }
    }
    // a dealer this member never got valid commitments from cannot count either
    qualified.retain(|d| commits.contains_key(d));
    if qualified.len() < cfg.t as usize {
        return Err(format!(
            "only {} qualified nonce dealers (at least {} needed); the batch is dealt again",
            qualified.len(),
            cfg.t
        ));
    }
    let batch = nonces::finish(me, &members, &commits, &received, &qualified);
    let mut public_hex = format!(
        "{}|{}",
        hex::encode(key.public.serialize().unwrap()),
        hex::encode(cosign_key.public.serialize().unwrap())
    );
    let mut key_hex = format!("{}{}", hex::encode(key.xonly()), hex::encode(cosign_key.xonly()));
    if let Some(p) = &preferred_key {
        public_hex.push('|');
        public_hex.push_str(&hex::encode(p.public.serialize().unwrap()));
        key_hex.push_str(&hex::encode(p.xonly()));
    }
    let ready_msg = Msg::PoolReady {
        pool: name.clone(),
        member: me,
        key: key_hex,
        public: public_hex,
        members: members.clone(),
        qualified: qualified.iter().copied().collect(),
        ids: members.iter().map(|m| hellos[m].clone()).collect(),
    };
    send_pool(n, &name, ready_msg.clone());
    n.log(&format!(
        "pool ready: {} nonces, qualified dealers {:?}",
        cfg.batch, qualified
    ));
    let view = PoolView {
        name: name.clone(),
        t: cfg.t as usize,
        members: members.clone(),
        ids: hellos.clone(),
        public: key.pool(),
        cosign: cosign_key.pool(),
        preferred: preferred_key.as_ref().map(|k| k.pool()),
        batch: batch.public(),
    };
    Ok(Member {
        cfg,
        key,
        cosign_key,
        preferred_key,
        batch,
        view,
        announced: vec![hello_msg, commit_msg, ready_msg],
    })
}

/// Whether pools are set up with the preferred co-signing key (B.1 two doors). Off by default.
pub fn two_doors_enabled() -> bool {
    crate::config::var("BITAID_TWO_DOORS").is_ok_and(|v| v == "1")
}

/// One FROST key generation among the members (`purpose` keeps the runs apart) at threshold `t`.
#[allow(clippy::too_many_arguments)]
fn dkg(
    n: &mut Node,
    name: &str,
    me: u16,
    cfg: &MemberCfg,
    members: &[u16],
    hellos: &BTreeMap<u16, wire::Hex32>,
    purpose: &str,
    t: u16,
) -> Result<MemberKey, String> {
    let idx = |m: u16| wire::xonly(&hellos[&m]).unwrap();
    let name = &name.to_string();
    let mut rng = rand::thread_rng();
    let (s1, p1) =
        frost::keys::dkg::part1(conv::id(me), cfg.n, t, &mut rng).map_err(|e| e.to_string())?;
    send_pool(
        n,
        name,
        Msg::PoolDkg1 {
            pool: name.clone(),
            member: me,
            package: hex::encode(p1.serialize().unwrap()),
            purpose: purpose.into(),
        },
    );
    let ids = hellos.clone();
    let r1 = collect_pool(n, name, cfg.n as usize - 1, cfg.wait, |env| {
        match &env.msg {
            Msg::PoolDkg1 {
                member, package, purpose: p, ..
            } if *member != me && p == purpose && ids.get(member) == Some(&env.sender) => {
                frost::keys::dkg::round1::Package::deserialize(&hex::decode(package).ok()?)
                    .ok()
                    .map(|p| (*member, p))
            }
            _ => None,
        }
    });
    let r1: BTreeMap<frost::Identifier, _> =
        r1.into_iter().map(|(m, p)| (conv::id(m), p)).collect();
    let (s2, out) = frost::keys::dkg::part2(s1, &r1).map_err(|e| e.to_string())?;
    // every other member's share, each sealed to it, in one message (relays rate-limit bursts)
    let mut bundle = vec![];
    for (to, pkg) in out {
        let to_n = *members.iter().find(|&&i| conv::id(i) == to).unwrap();
        let aad = format!("{name}/dkg2{purpose}/{me}/{to_n}");
        let sealed = wire::seal(
            &n.keys,
            &idx(to_n),
            aad.as_bytes(),
            &pkg.serialize().unwrap(),
        );
        bundle.push((to_n, hex::encode(sealed)));
    }
    send_pool(
        n,
        name,
        Msg::PoolDkg2 {
            pool: name.clone(),
            from: me,
            sealed: bundle,
            purpose: purpose.into(),
        },
    );
    let keys = n.keys;
    let r2 = collect_pool(n, name, cfg.n as usize - 1, cfg.wait, |env| {
        match &env.msg {
            Msg::PoolDkg2 { from, sealed, purpose: p, .. }
                if *from != me && p == purpose && ids.get(from) == Some(&env.sender) =>
            {
                let mine = &sealed.iter().find(|(to, _)| *to == me)?.1;
                let aad = format!("{name}/dkg2{purpose}/{from}/{me}");
                let pt = wire::unseal(
                    &keys,
                    &wire::xonly(&env.sender)?,
                    aad.as_bytes(),
                    &hex::decode(mine).ok()?,
                )?;
                frost::keys::dkg::round2::Package::deserialize(&pt)
                    .ok()
                    .map(|p| (*from, p))
            }
            _ => None,
        }
    });
    let r2: BTreeMap<frost::Identifier, _> =
        r2.into_iter().map(|(m, p)| (conv::id(m), p)).collect();
    let (kp, pp) =
        frost::keys::dkg::part3(&s2, &r1, &r2).map_err(|e| format!("key generation: {e}"))?;
    Ok(MemberKey {
        id: me,
        key_package: kp,
        public: pp,
    })
}

/// Where a member records the nonce indices it has attested under (one file per attestation key).
fn spent_path(key: &MemberKey) -> String {
    let dir = crate::config::var("BITAID_LINK_DIR").unwrap_or_else(|_| {
        format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into()))
    });
    let _ = std::fs::create_dir_all(&dir);
    format!("{dir}/spent_{}_{}.txt", &hex::encode(key.xonly())[..16], key.id)
}

/// Where a pool member persists co-signed bond/funding exits (`relock` / `withdraw`) so a restart
/// cannot co-sign a conflicting exit on an already co-signed outpoint.
pub fn exit_store_path(cosign_key: &MemberKey) -> String {
    let dir = crate::config::var("BITAID_LINK_DIR").unwrap_or_else(|_| {
        format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into()))
    });
    let _ = std::fs::create_dir_all(&dir);
    format!("{dir}/exits_{}_{}.txt", &hex::encode(cosign_key.xonly())[..16], cosign_key.id)
}

/// Persistent append-only log of outpoints for which this pool member has already issued a FROST
/// exit commitment (`relock` or `withdraw`). Written and `fsync`ed BEFORE emitting any `PoolCommit`
/// or `Relocked`/`WithdrawalAuth` message, failing closed if the file cannot be read or parsed.
#[derive(Debug, Clone)]
pub struct ExitStore {
    path: String,
    pub relocked: HashMap<OutPoint, Txid>,
    pub withdrawn: HashMap<OutPoint, Txid>,
}

impl ExitStore {
    pub fn open(cosign_key: &MemberKey) -> Result<Self, String> {
        Self::open_path(exit_store_path(cosign_key))
    }

    pub fn open_path(path: String) -> Result<Self, String> {
        let mut relocked: HashMap<OutPoint, Txid> = HashMap::new();
        let mut withdrawn: HashMap<OutPoint, Txid> = HashMap::new();
        let raw = match std::fs::read_to_string(&path) {
            Ok(s) => Some(s),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            Err(e) => return Err(format!("cannot read pool exit store {path}: {e}")),
        };
        if let Some(raw) = raw {
            for (idx, line) in raw.lines().enumerate() {
                let line = line.trim();
                if line.is_empty() {
                    continue;
                }
                let mut parts = line.split_whitespace();
                let kind = parts.next().ok_or_else(|| format!("{path}:{}: missing kind", idx + 1))?;
                let op_s = parts.next().ok_or_else(|| format!("{path}:{}: missing outpoint", idx + 1))?;
                let tx_s = parts.next().ok_or_else(|| format!("{path}:{}: missing txid", idx + 1))?;
                if parts.next().is_some() {
                    return Err(format!("{path}:{}: unexpected trailing tokens", idx + 1));
                }
                let op = OutPoint::from_str(op_s)
                    .map_err(|e| format!("{path}:{}: bad outpoint {op_s}: {e}", idx + 1))?;
                let txid = Txid::from_str(tx_s)
                    .map_err(|e| format!("{path}:{}: bad txid {tx_s}: {e}", idx + 1))?;
                match kind {
                    "relock" => {
                        if withdrawn.contains_key(&op) {
                            return Err(format!("{path}:{}: outpoint {op} both withdrawn and relocked", idx + 1));
                        }
                        if let Some(prev) = relocked.get(&op) {
                            if *prev != txid {
                                return Err(format!("{path}:{}: conflicting relock txid for {op}", idx + 1));
                            }
                        } else {
                            relocked.insert(op, txid);
                        }
                    }
                    "withdraw" => {
                        if relocked.contains_key(&op) {
                            return Err(format!("{path}:{}: outpoint {op} both relocked and withdrawn", idx + 1));
                        }
                        withdrawn.insert(op, txid);
                    }
                    _ => return Err(format!("{path}:{}: unknown exit kind {kind}", idx + 1)),
                }
            }
        }
        Ok(Self {
            path,
            relocked,
            withdrawn,
        })
    }

    fn append_sync(&self, kind: &str, op: OutPoint, txid: Txid) -> Result<(), String> {
        use std::io::Write;
        if let Some(parent) = std::path::Path::new(&self.path).parent() {
            if !parent.as_os_str().is_empty() {
                let _ = std::fs::create_dir_all(parent);
            }
        }
        let mut f = std::fs::OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.path)
            .map_err(|e| format!("cannot open pool exit store {}: {e}", self.path))?;
        let line = format!("{kind} {op} {txid}\n");
        f.write_all(line.as_bytes())
            .map_err(|e| format!("cannot write pool exit store {}: {e}", self.path))?;
        f.sync_all()
            .map_err(|e| format!("cannot fsync pool exit store {}: {e}", self.path))?;
        Ok(())
    }

    /// Persists a co-signed re-lock `(old_op -> txid)` with `fsync`. Refuses conflicting txids or
    /// any outpoint previously authorized for withdrawal.
    pub fn record_relock(&mut self, old_op: OutPoint, txid: Txid) -> Result<(), String> {
        if self.withdrawn.contains_key(&old_op) {
            return Err("oracle already authorized a withdrawal for old_op".into());
        }
        if let Some(prev) = self.relocked.get(&old_op) {
            if *prev != txid {
                return Err("oracle already co-signed another re-lock for old_op".into());
            }
            return Ok(());
        }
        self.append_sync("relock", old_op, txid)?;
        self.relocked.insert(old_op, txid);
        Ok(())
    }

    /// Persists a co-signed withdrawal `(op -> txid)` with `fsync`. Refuses any outpoint already
    /// co-signed for re-lock; permits additional RBF replacement withdrawal txids on the same `op`.
    pub fn record_withdraw(&mut self, op: OutPoint, txid: Txid) -> Result<(), String> {
        if self.relocked.contains_key(&op) {
            return Err("oracle already co-signed a re-lock for op".into());
        }
        if self.withdrawn.get(&op) == Some(&txid) {
            return Ok(());
        }
        self.append_sync("withdraw", op, txid)?;
        self.withdrawn.insert(op, txid);
        Ok(())
    }
}

impl Member {
    /// This member's FROST commitment for a co-signing session, after checking what it will sign.
    pub fn commit(&self) -> (frost::round1::SigningNonces, String) {
        self.commit_door(false).expect("co-signing share")
    }

    /// The share a session uses: the preferred share for a preferred-door session (B.1), if held.
    fn share_for(&self, preferred: bool) -> Option<&MemberKey> {
        if preferred { self.preferred_key.as_ref() } else { Some(&self.cosign_key) }
    }

    /// A commitment under the ordinary or the preferred co-signing share.
    pub fn commit_door(&self, preferred: bool) -> Option<(frost::round1::SigningNonces, String)> {
        let k = self.share_for(preferred)?;
        let (nonces, c) = frost::round1::commit(k.key_package.signing_share(), &mut rand::thread_rng());
        Some((nonces, hex::encode(c.serialize().unwrap())))
    }

    /// Signs a package only if its message is the digest this member already checked.
    pub fn sign(
        &self,
        package_hex: &str,
        nonces: &frost::round1::SigningNonces,
        digest: &[u8; 32],
    ) -> Result<String, &'static str> {
        self.sign_door(false, package_hex, nonces, digest)
    }

    /// `sign` under the ordinary or the preferred co-signing share.
    pub fn sign_door(
        &self,
        preferred: bool,
        package_hex: &str,
        nonces: &frost::round1::SigningNonces,
        digest: &[u8; 32],
    ) -> Result<String, &'static str> {
        let key = self.share_for(preferred).ok_or("no preferred share")?;
        let pkg = hex::decode(package_hex)
            .ok()
            .and_then(|b| frost::SigningPackage::deserialize(&b).ok())
            .ok_or("unreadable package")?;
        if !pkg
            .signing_commitments()
            .contains_key(&conv::id(key.id))
        {
            return Err("this member was not chosen for the session");
        }
        if pkg.message() != digest {
            return Err("not the digest this member checked");
        }
        let sh = frost::round2::sign(&pkg, nonces, &key.key_package)
            .map_err(|_| "signing failed")?;
        Ok(hex::encode(sh.serialize()))
    }

    /// The public attestation share for outcome `m` on nonce `index`; refuses a second outcome.
    pub fn attest(&mut self, index: usize, m: &[u8; 32]) -> Result<String, &'static str> {
        let mut msg = *m;
        if self.cfg.liar {
            msg[31] ^= 1;
        }
        // the (index, message) record is written to disk before the share leaves: a member that
        // restarts with its shares must never attest a second message under a used index, which
        // would reveal its key share (review finding 14)
        let path = spent_path(&self.key);
        let line = format!("{index} {}\n", hex::encode(msg));
        let old = match std::fs::read_to_string(&path) {
            Ok(x) => Some(x),
            Err(e) if e.kind() == std::io::ErrorKind::NotFound => None,
            // unreadable: refuse rather than risk a second message under a used index
            Err(_) => return Err("cannot read the spent-nonce record"),
        };
        if let Some(old) = old {
            for l in old.lines() {
                let mut it = l.split(' ');
                if it.next() == Some(&index.to_string()) && it.next() != Some(&hex::encode(msg)) {
                    return Err("nonce index already spent on another outcome (on disk)");
                }
            }
        }
        {
            use std::io::Write;
            let mut f = std::fs::OpenOptions::new()
                .create(true)
                .append(true)
                .open(&path)
                .map_err(|_| "cannot record the spent nonce")?;
            f.write_all(line.as_bytes()).map_err(|_| "cannot record the spent nonce")?;
            f.sync_all().map_err(|_| "cannot record the spent nonce")?;
        }
        let sh = attest::share(&self.key, &mut self.batch, index, &msg)?;
        Ok(serde_json::to_string(&sh).unwrap())
    }
}

// =================================================================== client side

/// Proposes unused nonce indices for the three pots and waits until t members reserve them.
pub fn reserve_nonces(
    n: &mut Node,
    view: &PoolView,
    case: &str,
) -> Result<(Vec<u32>, Vec<Point>), String> {
    let size = view.batch.r.len() as u32;
    // the same indices are asked for again on every attempt: a member that has reserved them for
    // this case answers again, and holds them, so new indices would only be refused
    let mut idx: Vec<u32> = Vec::new();
    while idx.len() < 3 {
        let j = rand::random::<u32>() % size;
        if !idx.contains(&j) {
            idx.push(j);
        }
    }
    let mut got: std::collections::BTreeSet<u16> = Default::default();
    for attempt in 0..4 {
        // nobody has reserved these: an index may be held for another case, so others are drawn
        if attempt > 0 && got.is_empty() {
            idx.clear();
            while idx.len() < 3 {
                let j = rand::random::<u32>() % size;
                if !idx.contains(&j) {
                    idx.push(j);
                }
            }
        }
        n.send_case(
            case,
            &view.identities(),
            Msg::NonceRequest {
                case_id: case.into(),
                indices: idx.clone(),
            },
            false,
        );
        let (c, v, want) = (case.to_string(), view.clone(), idx.clone());
        let have = got.len();
        let mut at_t: Option<Instant> = None;
        // members answer once a bonded acceptance reaches them and its bond is read from the chain:
        // over Tor, on a phone, that takes well over 20 s (public signet run, 2026-11-15)
        let acks = n.collect(
            Duration::from_secs(crate::reply(20)),
            |env, _| match &env.msg {
                Msg::NonceAssignment {
                    case_id,
                    member,
                    indices,
                    nonces,
                } if *case_id == c
                    && *indices == want
                    && v.member_of(&env.sender) == Some(*member) =>
                {
                    // the points must be the batch's own
                    let ok = indices.iter().zip(nonces).all(|(j, r)| {
                        v.batch.r.get(*j as usize).map(point_hex).as_deref() == Some(r.as_str())
                    });
                    ok.then_some(*member)
                }
                _ => None,
            },
            // enough members end the wait; the rest get a few seconds more, never the whole limit
            // (a member that will not answer must not cost the case the links' worst)
            |a| {
                if a.len() + have >= v.t && at_t.is_none() {
                    at_t = Some(Instant::now());
                }
                a.len() + have >= v.members.len() || at_t.is_some_and(|t| t.elapsed() > Duration::from_secs(5))
            },
        );
        got.extend(acks);
        let acks = got.clone();
        if acks.len() >= view.t {
            n.log(&format!(
                "nonces {idx:?} reserved by {} of {} members",
                acks.len(),
                view.members.len()
            ));
            return Ok((
                idx.clone(),
                idx.iter().map(|j| view.batch.r[*j as usize]).collect(),
            ));
        }
        n.log(&format!(
            "attempt {attempt}: only {} members reserved {idx:?} so far; asking again (other indices if none)",
            acks.len()
        ));
    }
    Err("the pool did not reserve nonces".into())
}

/// Coordinates a FROST co-signature over `digest` (ROAST-style: stallers are excluded and replaced).
/// Returns the signature, the sessions used and the signers.
/// `input` is the input co-signed; `first` the first session number (each transaction a caller has
/// co-signed uses its own range of sessions).
#[allow(clippy::too_many_arguments)]
pub fn cosign(
    n: &mut Node,
    view: &PoolView,
    case: &str,
    tx_hex: &str,
    input: u32,
    digest: &[u8; 32],
    first: u32,
) -> Result<([u8; 64], u32, Vec<u16>), String> {
    cosign_tries(n, view, case, tx_hex, input, digest, first, 5)
}

/// A co-signature through the pool's preferred key (B.1 two doors): the same rounds, members asked
/// with door "preferred", at least the preferred threshold of members, verified against the
/// preferred group key. Fails at once if the pool has no preferred key.
pub fn cosign_preferred(
    n: &mut Node,
    view: &PoolView,
    case: &str,
    tx_hex: &str,
    input: u32,
    digest: &[u8; 32],
    first: u32,
    tries: u32,
) -> Result<([u8; 64], u32, Vec<u16>), String> {
    let p = view.preferred.clone().ok_or("the pool has no preferred key")?;
    let t = view.preferred_threshold().ok_or("preferred key without a recorded threshold")?;
    let mut v = view.clone();
    v.t = t;
    v.cosign = p;
    cosign_door(n, &v, case, tx_hex, input, digest, first, tries, "preferred")
}

/// The door a requester names to ask for the pool's certificate that a case ended unsigned (§10.7).
pub const UNSIGNED: &str = "unsigned";

/// The pool's signature on what every member's own replay finds of a case nobody signed. The members
/// take nothing from the request: each signs its own finding, so a requester with another gets nothing.
pub fn certify(n: &mut Node, view: &PoolView, c: &crate::ledger::UnsignedClaim, first: u32, tries: u32) -> Result<[u8; 64], String> {
    let d = c.digest().ok_or("the finding does not fit a certificate")?;
    cosign_door(n, view, &c.case, "", 0, &d, first, tries, UNSIGNED).map(|x| x.0)
}

/// `cosign` with at most `tries` sessions (one, to test a refusal at a given moment).
#[allow(clippy::too_many_arguments)]
pub fn cosign_tries(
    n: &mut Node,
    view: &PoolView,
    case: &str,
    tx_hex: &str,
    input: u32,
    digest: &[u8; 32],
    first: u32,
    tries: u32,
) -> Result<([u8; 64], u32, Vec<u16>), String> {
    cosign_door(n, view, case, tx_hex, input, digest, first, tries, "")
}

#[allow(clippy::too_many_arguments)]
fn cosign_door(
    n: &mut Node,
    view: &PoolView,
    case: &str,
    tx_hex: &str,
    input: u32,
    digest: &[u8; 32],
    first: u32,
    tries: u32,
    door: &str,
) -> Result<([u8; 64], u32, Vec<u16>), String> {
    // a member that committed and did not sign is left out of the next session only: kept out for
    // good, two such members of four would leave fewer than t, though a member over Tor that misses
    // one round may well sign the next (public signet run, 2026-11-16)
    let mut excluded_next: BTreeSet<u16> = BTreeSet::new();
    for session in first..first + tries {
        // those who did not sign the last session sit this one out, and only this one
        let excluded = std::mem::take(&mut excluded_next);
        let mut left_out: BTreeSet<u16> = BTreeSet::new();
        let t_req = Instant::now();
        let mut answered: BTreeMap<u16, Duration> = BTreeMap::new();
        n.send_case(
            case,
            &view.identities(),
            Msg::CosignRequest {
                case_id: case.into(),
                session,
                tx: tx_hex.into(),
                input,
                door: door.into(),
            },
            false,
        );
        let (c, v, ex) = (case.to_string(), view.clone(), excluded.clone());
        let commits = n.collect(
            // a session waits for t commitments and ends when it has them (`reply`: never less
            // than the links' worst)
            Duration::from_secs(crate::reply(30)),
            |env, _| match &env.msg {
                Msg::PoolCommit {
                    case_id,
                    session: s,
                    member,
                    commitment,
                } if *case_id == c
                    && *s == session
                    && v.member_of(&env.sender) == Some(*member)
                    && !ex.contains(member) =>
                {
                    let x = frost::round1::SigningCommitments::deserialize(&hex::decode(commitment).ok()?).ok()?;
                    answered.entry(*member).or_insert(t_req.elapsed());
                    Some((*member, x))
                }
                _ => None,
            },
            |got| got.len() >= v.t,
        );
        if commits.len() < view.t {
            // members still busy (replaying the case, on a slow link) may answer the next session
            if session + 1 < first + tries {
                n.log(&format!(
                    "session {session}: only {} members committed; trying again",
                    commits.len()
                ));
                continue;
            }
            return Err(format!("only {} members committed", commits.len()));
        }
        let chosen: Vec<u16> = commits.iter().map(|x| x.0).collect();
        let cm: BTreeMap<frost::Identifier, _> =
            commits.into_iter().map(|(m, x)| (conv::id(m), x)).collect();
        let package = frost::SigningPackage::new(cm, digest);
        n.send_case(
            case,
            &view.identities(),
            Msg::PoolPackage {
                case_id: case.into(),
                session,
                package: hex::encode(package.serialize().unwrap()),
            },
            false,
        );
        let (c, v, ch) = (case.to_string(), view.clone(), chosen.clone());
        let t_sign = Instant::now();
        // each chosen member has just shown how long its link takes, by committing: a share is
        // waited for three times the slowest of those round trips, and at least a minute
        let slowest = chosen.iter().filter_map(|m| answered.get(m)).max().copied().unwrap_or_default();
        let limit = (slowest * 3).max(Duration::from_secs(60));
        let shares = n.collect(
            // the signing round ends when every chosen member has signed; one that does not within
            // the reply time is excluded and the session run again without it
            Duration::from_secs(crate::reply(6)),
            |env, _| match &env.msg {
                Msg::PoolSigShare {
                    case_id,
                    session: s,
                    member,
                    share,
                } if *case_id == c
                    && *s == session
                    && ch.contains(member)
                    && v.member_of(&env.sender) == Some(*member) =>
                {
                    frost::round2::SignatureShare::deserialize(&hex::decode(share).ok()?)
                        .ok()
                        .map(|x| (*member, x))
                }
                _ => None,
            },
            // a member that committed and will not sign must not cost the session the links'
            // worst: past the limit above, the session is run again without it
            |got| got.len() >= ch.len() || t_sign.elapsed() > limit,
        );
        if shares.len() < chosen.len() {
            for m in &chosen {
                if !shares.iter().any(|x| x.0 == *m) {
                    n.log(&format!(
                        "pool member {m} committed but did not sign session {session}; replaced"
                    ));
                    left_out.insert(*m);
                }
            }
            excluded_next = left_out;
            continue;
        }
        let sh: BTreeMap<frost::Identifier, _> =
            shares.into_iter().map(|(m, x)| (conv::id(m), x)).collect();
        let sig =
            frost::aggregate(&package, &sh, &view.cosign.public).map_err(|e| e.to_string())?;
        let mut out = [0u8; 64];
        out.copy_from_slice(&sig.serialize().unwrap());
        return Ok((out, session, chosen));
    }
    Err("no session completed".into())
}

/// Collects attestation shares for a case until every pot has t valid shares for one outcome.
/// Returns, per pot, the outcome message and the combined scalar; `notes` names members whose valid
/// shares were for a different outcome than the one that combined (signed evidence against them).
/// Per pot: the attested outcome message and the combined scalar.
pub type Attested = BTreeMap<u8, ([u8; 32], Scalar)>;

pub fn attestations(
    n: &mut Node,
    view: &PoolView,
    case: &str,
    pots: &[u8],
    indices: &[u32],
    timeout: Duration,
) -> (Attested, Vec<String>) {
    let mut by_pot: BTreeMap<u8, Vec<Share>> = BTreeMap::new();
    let mut done: BTreeMap<u8, ([u8; 32], Scalar)> = BTreeMap::new();
    let mut notes = vec![];
    let end = Instant::now() + timeout;
    // once every pot has combined, keep listening (20 s: over Tor a member can lag) for the remaining members' shares: a valid
    // share for another outcome is evidence against its member and is recorded, not ignored
    let mut linger: Option<Instant> = None;
    let mut sent_cancel = false;
    loop {
        if !sent_cancel {
            if let Some(crate::commands::Command::CancelAlert { reason, .. }) =
                crate::commands::take(Duration::ZERO, |x| {
                    matches!(x, crate::commands::Command::CancelAlert { case: cc, .. } if cc == case)
                })
            {
                let h = n.tip();
                if n.has_on_scene_seat(case) {
                    n.send_case(
                        case,
                        &[],
                        Msg::Resolve {
                            case_id: case.to_string(),
                            reason: reason.clone(),
                        },
                        false,
                    );
                    crate::events::emit(crate::events::Event::SceneResolved {
                        node: n.name.clone(),
                        case: case.to_string(),
                        at_height: h,
                    });
                    n.log(&format!(
                        "RESOLVE sent after seat on scene ({reason}) at height {h} (§11.5)"
                    ));
                } else {
                    n.send_case(
                        case,
                        &[],
                        Msg::Cancel {
                            case_id: case.to_string(),
                            at_height: h,
                            reason: reason.clone(),
                        },
                        false,
                    );
                    n.log(&format!("CANCEL sent after seating ({reason}) at height {h}"));
                }
                sent_cancel = true;
            }
        }
        let all_in =
            by_pot.values().map(|v| v.len()).sum::<usize>() >= pots.len() * view.members.len();
        if done.len() == pots.len() {
            let l = *linger.get_or_insert(Instant::now() + Duration::from_secs(20));
            if all_in || Instant::now() >= l {
                break;
            }
        }
        let left = end.saturating_duration_since(Instant::now());
        let left = match linger {
            Some(l) => left.min(l.saturating_duration_since(Instant::now())),
            None => left,
        };
        if left.is_zero() {
            if done.len() == pots.len() {
                break;
            }
            if Instant::now() >= end {
                break;
            }
            continue;
        }
        let (c, v) = (case.to_string(), view.clone());
        // t members saying the deadlock stands end the wait: no attestation will come
        let dead: BTreeSet<u16> = n
            .history
            .iter()
            .filter(|e| matches!(&e.msg, Msg::Deadlock { case_id } if *case_id == c))
            .filter_map(|e| v.member_of(&e.sender))
            .collect();
        if dead.len() >= v.t {
            notes.push(
                "deadlock: no verdict at any tier; the case closes by its refund locktime".into(),
            );
            break;
        }
        let Some((pot, sh)) = n.wait(left.min(Duration::from_secs(2)), |env, _| match &env.msg {
            Msg::AttestShare {
                case_id,
                pot,
                share,
            } if *case_id == c => {
                let sh: Share = serde_json::from_str(share).ok()?;
                (v.member_of(&env.sender) == Some(sh.member)).then_some((*pot, sh))
            }
            _ => None,
        }) else {
            if done.len() == pots.len() || Instant::now() >= end {
                break;
            }
            continue;
        };
        if indices.get(pot as usize).map(|j| *j as usize) != Some(sh.index) {
            notes.push(format!(
                "member {}: share on a nonce not assigned to this pot, ignored",
                sh.member
            ));
            continue;
        }
        if !attest::verify(&view.public, &view.batch, &sh) {
            notes.push(format!("member {}: invalid share, rejected", sh.member));
            continue;
        }
        let list = by_pot.entry(pot).or_default();
        list.push(sh.clone());
        if done.contains_key(&pot) {
            continue;
        }
        let msgs: BTreeSet<[u8; 32]> = list.iter().map(|s| s.message).collect();
        for m in msgs {
            if let Ok(s) = attest::combine(&view.public, &view.batch, list, &m, view.t) {
                done.insert(pot, (m, s));
                break;
            }
        }
    }
    for (pot, list) in &by_pot {
        if let Some((m, _)) = done.get(pot) {
            for s in list.iter().filter(|s| &s.message != m) {
                notes.push(format!("pool member {}: valid share for a different outcome on pot {pot} — signed evidence against it", s.member));
            }
        }
    }
    (done, notes)
}

#[cfg(test)]
mod tests {
    use super::*;
    use bitcoin::hashes::Hash;

    fn op(byte: u8) -> OutPoint {
        OutPoint::new(Txid::from_raw_hash(Hash::from_byte_array([byte; 32])), 0)
    }

    fn tx(byte: u8) -> Txid {
        Txid::from_raw_hash(Hash::from_byte_array([byte; 32]))
    }

    #[test]
    fn exit_store_persists_relock_and_withdraw_exclusively() {
        let dir = std::env::temp_dir().join(format!("bitaid_exit_store_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        let path = dir.join("exits_test.txt").to_string_lossy().to_string();

        let mut store = ExitStore::open_path(path.clone()).unwrap();
        let o1 = op(1);
        let o2 = op(2);
        let t1 = tx(10);
        let t2 = tx(11);
        let t3 = tx(12);
        let t4 = tx(13);

        store.record_relock(o1, t1).unwrap();
        // Idempotent repeat of same relock txid succeeds.
        store.record_relock(o1, t1).unwrap();
        // Conflicting relock txid or withdrawal on same outpoint fails.
        assert!(store.record_relock(o1, t2).is_err());
        assert!(store.record_withdraw(o1, t2).is_err());

        // Withdrawal allows RBF replacement txid on same outpoint, blocks relock.
        store.record_withdraw(o2, t3).unwrap();
        store.record_withdraw(o2, t4).unwrap();
        assert!(store.record_relock(o2, t1).is_err());

        // Reload from disk and verify identical enforcement across restart.
        let mut reloaded = ExitStore::open_path(path).unwrap();
        assert_eq!(reloaded.relocked.get(&o1), Some(&t1));
        assert_eq!(reloaded.withdrawn.get(&o2), Some(&t4));
        assert!(reloaded.record_relock(o1, t2).is_err());
        assert!(reloaded.record_withdraw(o1, t2).is_err());
        assert!(reloaded.record_relock(o2, t1).is_err());
        reloaded.record_withdraw(o2, tx(14)).unwrap();

        let _ = std::fs::remove_dir_all(&dir);
    }
}

// One outstanding signing round per transaction. Poll from the archive loop, never collect or sleep.
// A fresh replay supplies the requested digest each pass. Changed outputs abandon the old session.
#[derive(Default)]
pub struct BillRounds {
    pending: BTreeMap<[u8; 32], BillRound>,
    /// signatures made for a transaction whose other inputs still wait
    done: BTreeMap<[u8; 32], [u8; 64]>,
}
struct BillRound {
    session: u32,
    start: Instant,
    package: Option<(frost::SigningPackage, Vec<u16>)>,
}
impl BillRounds {
    pub fn idle(&self) -> bool {
        self.pending.is_empty()
    }

    /// Every input of one transaction, each with its own round, all at once: None until all are signed.
    pub fn poll_all(&mut self, n: &mut Node, view: &PoolView, case: &str, tx: &str, digests: &[[u8; 32]]) -> Option<Vec<[u8; 64]>> {
        for (i, d) in digests.iter().enumerate() {
            if !self.done.contains_key(d) {
                if let Some(sig) = self.poll_input(n, view, case, tx, i as u32, d, false) {
                    self.done.insert(*d, sig);
                }
            }
        }
        let all = digests.iter().map(|d| self.done.get(d).copied()).collect::<Option<Vec<_>>>()?;
        for d in digests {
            self.done.remove(d);
        }
        Some(all)
    }

    pub fn poll(&mut self, n: &mut Node, view: &PoolView, case: &str,
        tx: &str, digest: &[u8;32], preferred: bool) -> Option<[u8;64]> {
        self.poll_input(n, view, case, tx, 0, digest, preferred)
    }

    #[allow(clippy::too_many_arguments)]
    fn poll_input(&mut self, n: &mut Node, view: &PoolView, case: &str,
        tx: &str, input: u32, digest: &[u8;32], preferred: bool) -> Option<[u8;64]> {
        self.pending.retain(|_, r| r.start.elapsed() < Duration::from_secs(crate::reply(120)));
        let threshold = if preferred { view.preferred_threshold()? } else { view.t };
        let Some(round) = self.pending.get_mut(digest) else {
            let session = rand::random::<u32>() | 0x80000000;
            n.send_case(case, &view.identities(), Msg::CosignRequest {
                case_id: case.into(), session, tx: tx.into(), input,
                door: if preferred { "preferred".into() } else { String::new() },
            }, false);
            self.pending.insert(*digest, BillRound { session, start: Instant::now(), package: None });
            return None;
        };
        let session = round.session;
        let Some((package, chosen)) = &round.package else {
            let mut commits = BTreeMap::new();
            for e in &n.history {
                let Msg::PoolCommit { case_id, session: s, member, commitment } = &e.msg else { continue };
                if case_id != case || *s != session || view.member_of(&e.sender) != Some(*member) { continue; }
                if let Some(c) = hex::decode(commitment).ok().and_then(|b| frost::round1::SigningCommitments::deserialize(&b).ok()) {
                    commits.insert(*member, c);
                    if commits.len() == threshold { break; }
                }
            }
            if commits.len() < threshold { return None; }
            let chosen = commits.keys().copied().collect();
            let cm = commits.into_iter().map(|(m, c)| (conv::id(m), c)).collect();
            let pkg = frost::SigningPackage::new(cm, digest);
            n.send_case(case, &view.identities(), Msg::PoolPackage {
                case_id: case.into(), session, package: hex::encode(pkg.serialize().ok()?),
            }, false);
            round.package = Some((pkg, chosen));
            round.start = Instant::now();
            return None;
        };
        let mut shares = BTreeMap::new();
        for e in &n.history {
            let Msg::PoolSigShare { case_id, session: s, member, share } = &e.msg else { continue };
            if case_id != case || *s != session || !chosen.contains(member) || view.member_of(&e.sender) != Some(*member) { continue; }
            if let Some(sig) = hex::decode(share).ok().and_then(|b| frost::round2::SignatureShare::deserialize(&b).ok()) {
                shares.insert(conv::id(*member), sig);
            }
        }
        if shares.len() != threshold { return None; }
        let key = if preferred { view.preferred.as_ref()? } else { &view.cosign };
        let sig = frost::aggregate(package, &shares, &key.public).ok()?;
        self.pending.remove(digest);
        sig.serialize().ok()?.as_slice().try_into().ok()
    }
}
