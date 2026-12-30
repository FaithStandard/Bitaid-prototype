//! `bitaid-node --role caller|responder|oracle|archivist --relay ws://… [options]`
//!
//! One incident end to end over Nostr relays, with Bitcoin Core (regtest) as the chain:
//! registration → alert in an H3 cell → acceptances → roster → the pre-signed set signed across
//! machines → oracle co-signature → incident transaction → evidence on archivists → blind ballots →
//! deemed consent → the oracle's attestations → payouts confirmed.
use bitaid_core::endings::Pot;
use bitaid_core::hashes::{case_id as hash_case, tagged};
use bitaid_core::oracle::{even, random_scalar, sign_bip340};
use bitaid_core::outputs::{self, funding_leaf};
use bitaid_core::txbuild;
use crate::stall_live;
use crate::arb;
use crate::blossom;
use crate::case::{self, Alerted, Rostered};
use crate::chain::Rpc;
use crate::node::{point_from, point_hex, scalar_from, xo, Node};
use crate::nostr::{kind, Filter};
use crate::pool::{self, PoolView};
use crate::settle::{decide, Decision};
use crate::wire::{self, b64, h32, Act, Ballot, Class, Msg, Template};
use bitcoin::consensus::encode::{deserialize_hex, serialize_hex};
use bitcoin::secp256k1::Secp256k1;
use bitcoin::{OutPoint, Transaction, Witness};
use musig2::secp::{MaybeScalar, Point, Scalar, G};
use musig2::{PartialSignature, PubNonce};
use std::collections::{BTreeMap, HashMap};
use std::str::FromStr;
use std::time::{Duration, Instant};

pub(crate) const BOND_FLOOR: u64 = 1_000_000; // 0.01 BTC, §2
/// a responder's default bond: covers the default template's exposure (twice reward and bounty)
const RESPONDER_BOND: u64 = 2_000_000;

/// The arguments the role was started with: the command line for the binary, or what the app
/// passes to `run` (M4). Set once per process, before the role starts.
static ARGS: std::sync::RwLock<Vec<String>> = std::sync::RwLock::new(Vec::new());
fn args() -> Vec<String> {
    ARGS.read().unwrap_or_else(|e| e.into_inner()).clone()
}
fn arg(name: &str) -> Option<String> {
    let a = args();
    a.iter()
        .position(|x| x == name)
        .and_then(|i| a.get(i + 1).cloned())
}
fn args_all(name: &str) -> Vec<String> {
    let a = args();
    a.iter()
        .enumerate()
        .filter(|(_, x)| *x == name)
        .filter_map(|(i, _)| a.get(i + 1).cloned())
        .collect()
}
fn flag(name: &str) -> bool {
    args().iter().any(|x| x == name)
}
fn num<T: FromStr>(name: &str, d: T) -> T {
    arg(name).and_then(|s| s.parse().ok()).unwrap_or(d)
}
/// An amount flag (sats), divided by BITAID_SAT_SCALE for a faucet-funded test chain, but never
/// below the 330-sat dust limit of a taproot output (a divided 20,000-sat seat fee would be 200).
fn amt(name: &str, d: u64) -> u64 {
    let v = num(name, d);
    if v == 0 {
        0
    } else {
        crate::sats(v).max(bitaid_core::payouts::DUST)
    }
}
/// Waits until block `h` is buried draw_depth() deep (mining on a local chain), then gives its hash:
/// a panel is drawn only from a block a short reorganisation will not replace.
fn draw_hash(n: &Node, h: u32) -> String {
    let want = h + crate::draw_depth();
    while n.rpc.height() < want {
        n.rpc.mine(1).ok();
        std::thread::sleep(Duration::from_secs(2));
    }
    n.rpc.block_hash(h).unwrap_or_default()
}

/// A wait of `n` seconds. One of a minute or more is a wait on others (a reply, a step of the case):
/// it is stretched with the chain's blocks and is never shorter than the links' worst
/// (`crate::reply`). Shorter ones are this node's own pacing and stay as written.
fn secs(n: u64) -> Duration {
    Duration::from_secs(if n >= 60 { crate::reply(n) } else { n })
}

fn relay_host(url: &str) -> String {
    let h = url.split("://").nth(1).unwrap_or(url).trim_end_matches('/');
    let h = h.split('/').next().unwrap_or(h);
    if h.contains(':') {
        h.to_string()
    } else {
        format!("{h}:443")
    }
}

/// Great-circle distance in metres.
fn metres(la1: f64, lo1: f64, la2: f64, lo2: f64) -> f64 {
    let (p1, p2) = (la1.to_radians(), la2.to_radians());
    let (dp, dl) = ((la2 - la1).to_radians(), (lo2 - lo1).to_radians());
    let h = (dp / 2.0).sin().powi(2) + p1.cos() * p2.cos() * (dl / 2.0).sin().powi(2);
    2.0 * 6_371_000.0 * h.sqrt().asin()
}

fn cell_of(lat: f64, lon: f64) -> h3o::CellIndex {
    h3o::LatLng::new(lat, lon)
        .expect("lat/lon")
        .to_cell(h3o::Resolution::Nine)
}

/// Returns the H3 cell and all its coarser parents from resolution 9 down to resolution 5
/// (5 `g` tags total) so responders at any reach (300 m on foot to 30+ km regional) hear the
/// same single alert event with at most 7–19 subscriptions.
pub(crate) fn alert_hierarchy_tags(fine: h3o::CellIndex) -> Vec<String> {
    let mut tags = Vec::with_capacity(5);
    let mut seen = std::collections::HashSet::new();
    for res in [
        h3o::Resolution::Nine,
        h3o::Resolution::Eight,
        h3o::Resolution::Seven,
        h3o::Resolution::Six,
        h3o::Resolution::Five,
    ] {
        let c = if fine.resolution() == res {
            Some(fine)
        } else {
            fine.parent(res)
        };
        if let Some(cell) = c {
            let s = cell.to_string();
            if seen.insert(s.clone()) {
                tags.push(s);
            }
        }
    }
    tags
}

/// Most cells a responder subscribes to: the finest resolution whose cover of the reach stays
/// within this is used (fine cells overshoot the reach less than coarse ones).
const REACH_MAX_CELLS: usize = 30;

/// Distance in metres from `(lat, lon)` to the nearest point of `cell` (0 inside it), on a local
/// flat projection, which is accurate to well under 1% at the reaches used here (<= ~50 km).
fn metres_to_cell(lat: f64, lon: f64, cell: h3o::CellIndex) -> f64 {
    let ky = 111_320.0;
    let kx = 111_320.0 * lat.to_radians().cos();
    let pts: Vec<(f64, f64)> = cell
        .boundary()
        .iter()
        .map(|v| ((v.lng() - lon) * kx, (v.lat() - lat) * ky))
        .collect();
    let n = pts.len();
    let mut inside = false;
    let mut best = f64::INFINITY;
    for i in 0..n {
        let (ax, ay) = pts[i];
        let (bx, by) = pts[(i + 1) % n];
        if (ay > 0.0) != (by > 0.0) && 0.0 < ax + (0.0 - ay) * (bx - ax) / (by - ay) {
            inside = !inside;
        }
        let (dx, dy) = (bx - ax, by - ay);
        let len2 = dx * dx + dy * dy;
        let t = if len2 > 0.0 { (-(ax * dx + ay * dy) / len2).clamp(0.0, 1.0) } else { 0.0 };
        let (px, py) = (ax + t * dx, ay + t * dy);
        best = best.min((px * px + py * py).sqrt());
    }
    if inside { 0.0 } else { best }
}

/// An alert is tagged with the parents of its resolution-9 cell, and an H3 parent does not exactly
/// contain its children: a point can sit geometrically in one coarse cell while its fine cell's
/// parent is the neighbour. The overhang is at most about one cell of the next finer resolution
/// (plus a shrinking series below it), so the cover is widened by that much.
fn hierarchy_pad_m(res: h3o::Resolution) -> f64 {
    match res.succ() {
        Some(finer) if u8::from(res) < 9 => 1.3 * finer.edge_length_m(),
        _ => 0.0,
    }
}

/// `Some(distance to the alert's cell)` when even the nearest point of that cell is farther than
/// the reach plus the position's accuracy; `None` when it may be within reach (or the cell does
/// not parse, which the alert checks reject elsewhere).
pub(crate) fn beyond_reach_m(lat: f64, lon: f64, accuracy_m: f64, reach_m: u64, cell: &str) -> Option<f64> {
    let c: h3o::CellIndex = cell.parse().ok()?;
    let d = metres_to_cell(lat, lon, c);
    let slack = if accuracy_m.is_finite() && accuracy_m > 0.0 { accuracy_m } else { 0.0 };
    (d > reach_m as f64 + slack).then_some(d)
}

/// Every cell at `res` that reaches within `reach_m` metres of `(lat, lon)`, grown outward from the
/// home cell; stops early once more than `cap` cells are needed.
fn cover_at(lat: f64, lon: f64, reach_m: f64, res: h3o::Resolution, cap: usize) -> (h3o::CellIndex, Vec<h3o::CellIndex>) {
    let home = h3o::LatLng::new(lat, lon).expect("lat/lon").to_cell(res);
    let mut seen = std::collections::HashSet::from([home]);
    let mut out = vec![home];
    let mut frontier = vec![home];
    while !frontier.is_empty() && out.len() <= cap {
        let mut next = Vec::new();
        for c in frontier {
            for nb in c.grid_disk::<Vec<_>>(1) {
                if seen.insert(nb) && metres_to_cell(lat, lon, nb) <= reach_m {
                    out.push(nb);
                    next.push(nb);
                }
            }
        }
        frontier = next;
    }
    (home, out)
}

/// The H3 cells a responder listens on: every cell that comes within `reach_m` metres of
/// `(lat, lon)`, at the finest resolution (9 down to 5) that needs at most `REACH_MAX_CELLS` cells.
/// Alerts carry their parents at resolutions 5 to 9, so any alert inside the reach matches one of
/// these cells wherever in its home cell the responder stands. (A fixed ring around the home cell
/// covered as little as ~35-40% of the reach when standing near the home cell's edge.)
/// The least time a person gets to decide on an alert prompt (`--ask-accept`).
const HUMAN_PROMPT_SECS: u64 = 90;

pub(crate) fn reach_cells(lat: f64, lon: f64, reach_m: u64) -> (h3o::CellIndex, Vec<String>) {
    let r = reach_m.max(1) as f64;
    let mut last = None;
    for res in [
        h3o::Resolution::Nine,
        h3o::Resolution::Eight,
        h3o::Resolution::Seven,
        h3o::Resolution::Six,
        h3o::Resolution::Five,
    ] {
        let (home, cells) = cover_at(lat, lon, r + hierarchy_pad_m(res), res, REACH_MAX_CELLS);
        if cells.len() <= REACH_MAX_CELLS {
            return (home, cells.into_iter().map(|c| c.to_string()).collect());
        }
        last = Some(res);
    }
    // beyond what REACH_MAX_CELLS resolution-5 cells cover (over ~35 km): the full cover at resolution 5
    let res = last.unwrap_or(h3o::Resolution::Five);
    let (home, cells) = cover_at(lat, lon, r + hierarchy_pad_m(res), res, usize::MAX);
    (home, cells.into_iter().map(|c| c.to_string()).collect())
}

/// Returns the exact H3 cells and their 6-vertex `(lat, lon)` boundary polygons that
/// `reach_cells(lat, lon, reach_m)` subscribes to (`"subscribed": true`), plus a 2-ring
/// surrounding context grid at the same H3 resolution (`"subscribed": false`) for map orientation.
pub fn reach_cell_polygons_json(lat: f64, lon: f64, reach_m: u64) -> String {
    if !lat.is_finite() || !lon.is_finite() || !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return r#"{"resolution":0,"subscribed_count":0,"cells":[]}"#.into();
    }
    let (home, ids) = reach_cells(lat, lon, reach_m);
    let home_str = home.to_string();
    let sub_set: std::collections::HashSet<String> = ids.iter().cloned().collect();
    let mut all_cells: std::collections::BTreeSet<h3o::CellIndex> = std::collections::BTreeSet::new();
    for id in &ids {
        if let Ok(cell) = h3o::CellIndex::from_str(id) {
            all_cells.insert(cell);
            for nbr in cell.grid_disk::<Vec<_>>(2) {
                all_cells.insert(nbr);
            }
        }
    }
    let mut cells_json = Vec::with_capacity(all_cells.len());
    for cell in all_cells {
        let id = cell.to_string();
        let pts: Vec<[f64; 2]> = cell
            .boundary()
            .iter()
            .map(|ll| [ll.lat(), ll.lng()])
            .collect();
        cells_json.push(serde_json::json!({
            "id": id,
            "home": id == home_str,
            "subscribed": sub_set.contains(&id),
            "boundary": pts,
        }));
    }
    serde_json::json!({
        "resolution": u8::from(home.resolution()),
        "subscribed_count": sub_set.len(),
        "cells": cells_json,
    })
    .to_string()
}

/// Derives the 64-char lowercase x-only public key hex from a 64-char secret key hex,
/// so the Android app can display its identity pubkey for `BITAID_OWN_KEYS_FILE` pairing.
pub fn derive_xonly_pubkey_hex(secret_hex: &str) -> Option<String> {
    let bytes = hex::decode(secret_hex.trim()).ok()?;
    let secp = Secp256k1::new();
    let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&secp, &bytes).ok()?;
    let (xonly, _) = kp.x_only_public_key();
    Some(hex::encode(xonly.serialize()))
}

/// Computes the age of a position timestamp in seconds. Returns `None` if `pos_at == 0`
/// (unknown) or if `pos_at` is more than 30 s in the future (clock skew / forged future time).
pub(crate) fn position_age_secs(now_secs: u64, pos_at_secs: u64) -> Option<u64> {
    if pos_at_secs == 0 || pos_at_secs > now_secs.saturating_add(30) {
        return None;
    }
    Some(now_secs.saturating_sub(pos_at_secs))
}

/// Exact distance in metres from `(lat, lon)` to the nearest point of an H3 cell (0 m if inside
/// the cell; otherwise the minimum distance to its 6 boundary edges).
pub(crate) fn min_distance_to_cell_m(lat: f64, lon: f64, cell_str: &str) -> Option<f64> {
    if !lat.is_finite() || !lon.is_finite() || !(-90.0..=90.0).contains(&lat) || !(-180.0..=180.0).contains(&lon) {
        return None;
    }
    let origin = h3o::LatLng::new(lat, lon).ok()?;
    let cell: h3o::CellIndex = cell_str.parse().ok()?;
    if origin.to_cell(cell.resolution()) == cell {
        return Some(0.0);
    }
    let boundary = cell.boundary();
    let n = boundary.len();
    if n == 0 {
        return None;
    }
    let cos_lat = lat.to_radians().cos().max(1e-6);
    let mut min_d = f64::INFINITY;
    for i in 0..n {
        let a = boundary[i];
        let b = boundary[(i + 1) % n];
        // Project origin onto edge AB in local equirectangular coordinates, then measure exact
        // great-circle distance to the clamped closest point on the edge.
        let ax = (a.lng() - lon) * cos_lat;
        let ay = a.lat() - lat;
        let bx = (b.lng() - lon) * cos_lat;
        let by = b.lat() - lat;
        let dx = bx - ax;
        let dy = by - ay;
        let len2 = dx * dx + dy * dy;
        let t = if len2 > 1e-18 {
            (-(ax * dx + ay * dy) / len2).clamp(0.0, 1.0)
        } else {
            0.0
        };
        let clat = a.lat() + t * (b.lat() - a.lat());
        let clng = a.lng() + t * (b.lng() - a.lng());
        if let Ok(closest) = h3o::LatLng::new(clat, clng) {
            let d = origin.distance_m(closest);
            if d.is_finite() && d < min_d {
                min_d = d;
            }
        }
    }
    min_d.is_finite().then_some(min_d)
}

/// Maximum age (seconds) of a responder's GPS fix for auto-accept to act without human confirmation.
pub(crate) const AUTO_ACCEPT_MAX_POS_AGE_SECS: u64 = 120;
/// Maximum age (seconds) a stationary fix remains valid as age 0 (~2 hours; guards against missed motion triggers).
pub(crate) const AUTO_ACCEPT_MAX_STATIONARY_AGE_SECS: u64 = 7_200;
/// Maximum horizontal GPS accuracy radius (metres) for auto-accept.
pub(crate) const AUTO_ACCEPT_MAX_ACCURACY_M: f64 = 100.0;

/// Evaluates whether an alert with a verified sealed point `(target_lat, target_lon)` may be
/// auto-confirmed under the responder's standing policy (§14.1 true-distance auto-accept).
/// Fails closed if auto-accept is off, `max_distance_m == 0`, the Core is distrusted, the GPS fix
/// has unknown/future/stale age (> 120 s) or poor accuracy (> 100 m), any pot is below its minimum,
/// or `haversine(my_pos, target) + accuracy_m > max_distance_m`.
#[allow(clippy::too_many_arguments)]
pub(crate) fn evaluate_auto_accept(
    enabled: bool,
    distrusted: bool,
    lat: f64,
    lon: f64,
    accuracy_m: f64,
    pos_age_secs: Option<u64>,
    stationary_since_fix: bool,
    target: Option<(f64, f64)>,
    max_distance_m: u64,
    pots: [u64; 3],
    min_deposit: u64,
    min_reward: u64,
    min_bounty: u64,
) -> Result<f64, String> {
    if !enabled {
        return Err("auto-accept is disabled".into());
    }
    if distrusted {
        return Err("Core is distrusted (signing disabled)".into());
    }
    if max_distance_m == 0 {
        return Err("max-distance-m is 0".into());
    }
    let Some(age) = pos_age_secs else {
        return Err("position age unknown".into());
    };
    let effective_age = if stationary_since_fix && age <= AUTO_ACCEPT_MAX_STATIONARY_AGE_SECS {
        0
    } else {
        age
    };
    if effective_age > AUTO_ACCEPT_MAX_POS_AGE_SECS {
        return Err(format!(
            "position fix is stale ({age} s > {AUTO_ACCEPT_MAX_POS_AGE_SECS} s)"
        ));
    }
    if !accuracy_m.is_finite() || accuracy_m < 0.0 || accuracy_m > AUTO_ACCEPT_MAX_ACCURACY_M {
        return Err(format!(
            "position accuracy {accuracy_m:.0} m > {AUTO_ACCEPT_MAX_ACCURACY_M:.0} m"
        ));
    }
    if pots[0] < min_deposit {
        return Err(format!("deposit {} < minimum {min_deposit}", pots[0]));
    }
    if pots[1] < min_reward {
        return Err(format!("reward {} < minimum {min_reward}", pots[1]));
    }
    if pots[2] < min_bounty {
        return Err(format!("bounty {} < minimum {min_bounty}", pots[2]));
    }
    let Some((tlat, tlon)) = target else {
        return Err("no verified location received".into());
    };
    let true_dist = metres(lat, lon, tlat, tlon);
    let total = true_dist + accuracy_m;
    if total > max_distance_m as f64 {
        return Err(format!(
            "true distance is {:.0} m (incl. {:.0} m accuracy) > limit {max_distance_m} m",
            total, accuracy_m
        ));
    }
    Ok(total)
}

fn chain_view(rpc: &Rpc) -> impl Fn(&OutPoint) -> Option<(u64, bitcoin::ScriptBuf)> + '_ {
    move |op| rpc.utxo(op).map(|o| (o.value.to_sat(), o.script_pubkey))
}

/// Chain view backed by `CoreLight` (`BITAID_CHAIN=core`): returns cached credible/verified
/// outputs immediately or fetches the outpoint in one `LightAsk` (fast alert check).
/// When the Core is distrusted, falls back to the 2 independent `TipSource`s (credible-only;
/// `sign_gate` remains permanently blocked).
fn light_chain_view(
    cl: &crate::light_client::CoreLight,
) -> impl Fn(&OutPoint) -> Option<(u64, bitcoin::ScriptBuf)> + '_ {
    light_chain_view_timeout(cl, Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS))
}

fn light_chain_view_timeout(
    cl: &crate::light_client::CoreLight,
    timeout: Duration,
) -> impl Fn(&OutPoint) -> Option<(u64, bitcoin::ScriptBuf)> + '_ {
    use crate::light_client::ChainSource;
    move |op| {
        if cl.is_distrusted() {
            return cl
                .credible_utxo_from_tip_sources(op)
                .map(|o| (o.value.to_sat(), o.script_pubkey));
        }
        if let Some(t) = cl.utxo(op) {
            return Some((t.value.value.to_sat(), t.value.script_pubkey));
        }
        let now_ts = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs() as u32;
        let _ = cl.sync_once_at(
            vec![],
            vec![op.to_string()],
            None,
            0,
            timeout,
            now_ts,
        );
        cl.utxo(op)
            .map(|t| (t.value.value.to_sat(), t.value.script_pubkey))
    }
}

/// Initializes `CoreLight` when `BITAID_CHAIN=core` is set. Returns `None` for the default `Rpc`
/// path so existing suites and binaries are unchanged unless explicitly asked for `core`.
fn init_responder_light(n: &Node) -> Option<std::sync::Arc<crate::light_client::CoreLight>> {
    let mode = crate::config::var("BITAID_CHAIN").unwrap_or_default();
    if mode != "core" {
        return None;
    }
    let link = match n.client.local_link() {
        Some(l) => l,
        None => {
            n.log("BITAID_CHAIN=core requires gossip transport; falling back to Rpc");
            return None;
        }
    };
    let core_pubkey = crate::config::var("BITAID_CORE_KEY").unwrap_or_default();
    if core_pubkey.trim().len() != 64 {
        crate::stop(
            3,
            "BITAID_CHAIN=core requires BITAID_CORE_KEY (64-char hex Core pubkey)".into(),
        );
    }
    let network = n.rpc.network();
    let (anchor_h, anchor_hash) = if let Ok(spec) = crate::config::var("BITAID_ANCHOR") {
        let Some((hs, hash)) = spec.split_once(':') else {
            crate::stop(3, format!("BITAID_ANCHOR must be height:hash, got {spec}"));
        };
        let h: u32 = hs
            .trim()
            .parse()
            .unwrap_or_else(|e| crate::stop(3, format!("BITAID_ANCHOR bad height: {e}")));
        let hash = hash.trim().to_ascii_lowercase();
        if hash.len() != 64 || hex::decode(&hash).is_err() {
            crate::stop(3, format!("BITAID_ANCHOR bad 32-byte hash: {hash}"));
        }
        (h, hash)
    } else {
        let tip = n.rpc.height();
        let params = bitcoin::params::Params::from(network);
        let h = if params.no_pow_retargeting {
            tip.saturating_sub(12)
        } else {
            (tip / 2_016) * 2_016
        };
        let hash = n
            .rpc
            .block_hash_at(h)
            .unwrap_or_else(|| crate::stop(3, format!("BITAID_CHAIN=core: cannot read anchor hash at {h}")));
        (h, hash)
    };
    // Wait briefly so all configured outbound links (Core + TipSources) finish connecting before
    // fetching the anchor bundle over the Core's LocalLink.
    let tip_spec = crate::config::var("BITAID_TIP_SOURCES").unwrap_or_default();
    let tip_items: Vec<&str> = tip_spec
        .split(',')
        .map(|s| s.trim())
        .filter(|s| !s.is_empty())
        .collect();
    let want_links = 1 + tip_items.len();
    let wait_end = Instant::now() + Duration::from_secs(10);
    while link.outbound_peers().len() < want_links && Instant::now() < wait_end {
        std::thread::sleep(Duration::from_millis(100));
    }
    let peers = link.outbound_peers();
    let core_peer = crate::config::var("BITAID_CORE_PEER").ok();
    let core_lid = core_peer
        .as_deref()
        .and_then(|cp| peers.iter().find(|(_, p)| p == cp).map(|(id, _)| *id))
        .or_else(|| peers.first().map(|(id, _)| *id));

    // Fetch the anchor header, its 10 hash-linked ancestors (for exact BIP113 MTP), and any
    // post-anchor headers in ONE LightAsk over the Core's LocalLink. Fall back to sequential
    // wallet RPC `getblockheader` calls only if an older Core doesn't support `anchor_hash`.
    let (anchor_hdr, ancestors, post_anchor) = match crate::light_client::CoreLight::fetch_anchor_bundle(
        &link,
        core_lid,
        &core_pubkey,
        &n.keys,
        anchor_h,
        &anchor_hash,
        Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
    ) {
        Ok(bundle) => bundle,
        Err(e) => {
            n.log(&format!(
                "anchor_hash LightAsk unavailable ({e}); falling back to RPC header fetch"
            ));
            let anchor_raw = n.rpc.raw_header(&anchor_hash).unwrap_or_else(|| {
                crate::stop(
                    3,
                    format!("BITAID_CHAIN=core: cannot read anchor header at {anchor_h}"),
                )
            });
            let anchor_hdr: bitcoin::block::Header =
                bitcoin::consensus::Decodable::consensus_decode(&mut anchor_raw.as_slice())
                    .unwrap_or_else(|e| {
                        crate::stop(3, format!("BITAID_CHAIN=core: bad anchor header: {e}"))
                    });
            if anchor_hdr.block_hash().to_string() != anchor_hash {
                crate::stop(
                    3,
                    format!(
                        "BITAID_CHAIN=core: anchor header hash mismatch: got {}, expected {anchor_hash}",
                        anchor_hdr.block_hash()
                    ),
                );
            }
            let mut ancestors_rev: Vec<bitcoin::block::Header> = Vec::new();
            let mut prev_hash = anchor_hdr.prev_blockhash;
            for _ in 0..anchor_h.min(10) {
                let raw = n.rpc.raw_header(&prev_hash.to_string()).unwrap_or_else(|| {
                    crate::stop(
                        3,
                        format!("BITAID_CHAIN=core: cannot read ancestor header {prev_hash}"),
                    )
                });
                let hdr: bitcoin::block::Header =
                    bitcoin::consensus::Decodable::consensus_decode(&mut raw.as_slice())
                        .unwrap_or_else(|e| {
                            crate::stop(3, format!("BITAID_CHAIN=core: bad ancestor header: {e}"))
                        });
                prev_hash = hdr.prev_blockhash;
                ancestors_rev.push(hdr);
            }
            ancestors_rev.reverse();
            (anchor_hdr, ancestors_rev, Vec::new())
        }
    };

    let cl = std::sync::Arc::new(
        crate::light_client::CoreLight::new_with_ancestors(
            network,
            anchor_h,
            anchor_hdr,
            &ancestors,
            core_pubkey,
            link.clone(),
            n.keys,
        )
        .unwrap_or_else(|e| crate::stop(3, format!("BITAID_CHAIN=core: {e}"))),
    );

    if let Some(id) = core_lid {
        cl.set_core_link(id);
        if let Some((_, addr)) = peers.iter().find(|(pid, _)| *pid == id) {
            cl.set_core_peer(addr.clone());
        }
    }
    if !tip_items.is_empty() {
        let non_core: Vec<(u64, String)> = peers
            .iter()
            .filter(|(id, _)| Some(*id) != core_lid)
            .cloned()
            .collect();
        for (idx, item) in tip_items.iter().enumerate() {
            let (pk, found) = if let Some((pk, addr)) = item.split_once('@') {
                let found = peers.iter().find(|(_, p)| p == addr).cloned();
                (pk.trim().to_string(), found)
            } else {
                ((*item).to_string(), non_core.get(idx).cloned())
            };
            if let Some((lid, addr)) = found {
                cl.add_tip_source(Box::new(
                    crate::light_client::LinkTipSource::new(
                        pk,
                        link.clone(),
                        lid,
                        n.keys,
                        Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                    )
                    .with_peer(addr),
                ));
            }
        }
    }

    let now_ts = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs() as u32;
    if !post_anchor.is_empty() {
        if let Err(e) = cl.apply_headers_at(&post_anchor, now_ts) {
            n.log(&format!("post-anchor headers skipped: {e}"));
        }
    }
    let _ = cl.sync_once_at(
        vec![],
        vec![],
        None,
        anchor_h.max(1),
        Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
        now_ts,
    );
    crate::light_client::CoreLight::follow(&cl, n.rpc.clone(), Duration::from_secs(2));
    n.log(&format!(
        "light client active (BITAID_CHAIN=core, anchor {anchor_h}, core {})",
        crate::pre(cl.core_pubkey(), 12)
    ));
    Some(cl)
}

/// The chain as an observer (archivist, arbitrator) checks an alert: the funding output as its
/// transaction created it, spent or not, since an observer busy elsewhere may read a case's alert
/// only after the incident has already spent the funding.
fn chain_seen(rpc: &Rpc) -> impl Fn(&OutPoint) -> Option<(u64, bitcoin::ScriptBuf)> + '_ {
    move |op| rpc.utxo(op).map(|o| (o.value.to_sat(), o.script_pubkey)).or_else(|| rpc.output(op))
}

/// Blocks until an output's fallback leaf lets its owner's key alone spend it: a year (52,560) on a
/// real chain; a day (144) on a faucet-funded test chain (BITAID_SAT_SCALE above 1), so a test run's
/// bonds, units and funding outputs can be taken back (`--role reclaim`); BITAID_FALLBACK_BLOCKS sets it.
pub(crate) fn fallback_blocks() -> u32 {
    crate::config::var("BITAID_FALLBACK_BLOCKS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(if crate::sats(100) < 100 { 144 } else { 52_560 })
}

/// The secret a participant signs one case with: HMAC-SHA256 keyed with its own key, over the role and the
/// case. The case is public and need not be secret: all the secrecy is the key's 256 random bits. One way,
/// so a case key that leaks shows neither the owner's key nor any other case's. HMAC and not a plain hash
/// with the key in front, whose output could be extended to that of a longer message without the key.
fn case_scalar(own: [u8; 32], case: &str, what: &str) -> Scalar {
    // in release builds too: an alert with any other spelling was refused before this
    assert!(case::canonical_case_id(case), "a case id as it is written");
    let mut m = format!("Bitaid/case-key/v1\0{what}\0{case}").into_bytes();
    let mut again = 0u8;
    loop {
        // (an invalid scalar comes up once in 2^128: then the next byte is appended, 1, 2 and so on)
        if let Ok(k) = Scalar::from_slice(&crate::asset_registry::hmac_sha256(&own, &m)) {
            return k;
        }
        again += 1;
        m.push(again);
    }
}

/// How far ahead a funding output's wallet-alone fallback must be when an alert is accepted: 30 days
/// (Specification §3.1), or half the fallback window on a test chain whose outputs fall back in a day.
/// Keeps a per-case secret on disk next to the link keys: the seizure output's fallback, after its
/// lock, needs every party's per-case key (review N10). Test chains only, as every key file here.
fn keep_case_key(n: &Node, case: &str, what: &str, k: &Scalar) {
    let dir = crate::config::var("BITAID_LINK_DIR")
        .unwrap_or_else(|_| format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into())));
    let file = format!("case_{}_{what}_{}.key", crate::pre(case, 16), crate::pre(&n.me(), 8));
    if crate::secrets::write(&file, &format!("{dir}/{file}"), &hex::encode(k.serialize())).is_err() {
        n.log(&format!("could not keep the {what} key of case {}", crate::pre(case, 8)));
    }
}

fn funding_margin() -> u32 {
    (fallback_blocks() / 2).min(4_320)
}

fn name_of(n: &Node) -> String {
    n.name.clone()
}

/// Test chains only: appends the keys of a bond (scoped, cold) or a funding output (scoped, wallet)
/// to BITAID_KEYFILE, one JSON line each, so `--role reclaim` can spend what is left under it by the
/// fallback leaf once its height passes. Never set on a chain with real coins.
fn keep_keys(kind: &str, who: &str, a: &Scalar, b: &Scalar, oracle: &str, fallback: u32) {
    keep_keys_exit(kind, who, a, b, oracle, fallback, None)
}

/// The same for an escrow with a stall exit, whose script also holds the pool's preferred key and the
/// committee: without them its owner could not rebuild it after the fallback height.
fn keep_keys_exit(kind: &str, who: &str, a: &Scalar, b: &Scalar, oracle: &str, fallback: u32, exit: Option<(&str, &[String])>) {
    // in an app's store they are always kept (it holds them encrypted); as files only when asked
    let path = match crate::config::var("BITAID_KEYFILE") {
        Ok(p) => p,
        Err(_) if crate::secrets::in_store() => "keys.jsonl".into(),
        Err(_) => return,
    };
    let mut line = serde_json::json!({
        "kind": kind, "who": who, "a": hex::encode(a.serialize()), "b": hex::encode(b.serialize()),
        "oracle": oracle, "fallback": fallback,
    });
    if let Some((preferred, committee)) = exit {
        line["preferred"] = serde_json::json!(preferred);
        line["committee"] = serde_json::json!(committee);
    }
    // one file per node, written in one call: several nodes appending to one shared file on a
    // Windows folder interleaved their lines byte by byte (the public-signet run of 2026-10-31)
    let path = match path.strip_suffix(".jsonl") {
        Some(stem) => format!("{stem}-{who}.jsonl"),
        None => format!("{path}-{who}"),
    };
    let file = std::path::Path::new(&path).file_name().map(|f| f.to_string_lossy().to_string()).unwrap_or(path.clone());
    let _ = crate::secrets::append(&file, &path, &format!("{line}\n"));
}

/// `--role reclaim --keys FILE`: for each line of a key file, every coin still under that bond's or
/// funding output's script whose fallback height has passed is sent back to this wallet by the
/// fallback leaf (the owner's key alone). Coins not yet past their height are listed and left.
fn reclaim() -> i32 {
    let rpc = Rpc::from_env();
    let secp = Secp256k1::new();
    let path = arg("--keys").unwrap_or("bitaid_keys.jsonl".into());
    let Ok(text) = std::fs::read_to_string(&path) else {
        crate::say!("no key file {path}");
        return 1;
    };
    // over Tor a freshly published onion can take a few minutes to answer: keep trying for ten
    let mut tries = 0;
    let to = loop {
        match rpc.new_spk() {
            Ok(s) => break s,
            Err(e) if tries < 20 => {
                tries += 1;
                crate::say!("the chain node's wallet does not answer yet ({e}); trying again in 30 s ({tries}/20)");
                std::thread::sleep(std::time::Duration::from_secs(30));
            }
            Err(e) => {
                crate::say!("cannot reach the chain node's wallet ({e}); is the PC side up, with DEVICES_MAY_RECLAIM_NOW shown?");
                return 1;
            }
        }
    };
    let tip = rpc.height();
    if tip == 0 {
        crate::say!("the chain node gives no height; try again");
        return 1;
    }
    let rate = rpc.fee_rate(6).unwrap_or(2.0).max(1.0);
    let (mut back, mut waiting, mut checked, mut empty) = (0u64, 0u64, 0u32, 0u32);
    for line in text.lines() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(line) else {
            continue;
        };
        let sc = |k: &str| {
            hex::decode(v[k].as_str().unwrap_or(""))
                .ok()
                .and_then(|b| Scalar::from_slice(&b).ok())
        };
        let (Some(a), Some(b), Some(o)) = (
            sc("a"),
            sc("b"),
            v["oracle"].as_str().and_then(wire::xonly),
        ) else {
            continue;
        };
        let bf = v["fallback"].as_u64().unwrap_or(u64::MAX) as u32;
        let committee: Vec<String> = v["committee"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect();
        let tree = if !committee.is_empty() {
            let hx = |k: &Scalar| hex::encode(xo(k).serialize());
            let t = stall_live::a_tree(&hx(&b), &hx(&a), v["oracle"].as_str().unwrap_or(""), v["preferred"].as_str().unwrap_or(""), bf, &committee);
            let Some(t) = t else { continue };
            t
        } else if v["kind"] == "funding" {
            outputs::funding(&secp, &xo(&b), &xo(&a), &o, bf)
        } else {
            outputs::bond(&secp, &xo(&a), &xo(&b), &o, bf)
        };
        let spk = tree.script_pubkey();
        let coins = rpc.unspent_at(&spk);
        checked += 1;
        if coins.is_empty() {
            // already spent by the protocol (returned, released or forfeited), or never funded
            empty += 1;
            continue;
        }
        let total: u64 = coins.iter().map(|c| c.1).sum();
        let who = v["who"].as_str().unwrap_or("?");
        if tip < bf {
            println!("{who} {}: {total} sats in {} coin(s), back after block {bf} (now {tip})", v["kind"].as_str().unwrap_or("?"), coins.len());
            waiting += total;
            continue;
        }
        let fee = (((coins.len() as f64) * 112.0 + 53.0) * rate).ceil() as u64;
        if total <= fee + 330 {
            continue;
        }
        let mut tx = Transaction {
            version: bitcoin::transaction::Version::TWO,
            lock_time: bitcoin::absolute::LockTime::from_height(bf).unwrap(),
            input: coins
                .iter()
                .map(|c| bitcoin::TxIn {
                    previous_output: c.0,
                    sequence: bitcoin::Sequence::ENABLE_LOCKTIME_NO_RBF,
                    ..Default::default()
                })
                .collect(),
            output: vec![txbuild::txout(total - fee, to.clone())],
        };
        let prev: Vec<bitcoin::TxOut> = coins.iter().map(|c| txbuild::txout(c.1, spk.clone())).collect();
        let leaf = &tree.scripts[funding_leaf::FALLBACK];
        for i in 0..tx.input.len() {
            let d = txbuild::scriptspend_digest(&tx, i, &prev, leaf);
            tx.input[i].witness = Witness::from_slice(&[
                sign_bip340(&b, &d).to_vec(),
                leaf.to_bytes(),
                tree.control(funding_leaf::FALLBACK).serialize(),
            ]);
        }
        match rpc.call("sendrawtransaction", serde_json::json!([serialize_hex(&tx)])) {
            Ok(t) => {
                println!("{who} {}: {total} sats back ({} coin(s), fee {fee}) — {}", v["kind"].as_str().unwrap_or("?"), coins.len(), t.as_str().unwrap_or(""));
                back += total - fee;
            }
            Err(e) => println!("{who} {}: {total} sats not sent: {e}", v["kind"].as_str().unwrap_or("?")),
        }
    }
    println!("{path}: {checked} outputs checked, {empty} already empty; reclaimed {back} sats; {waiting} sats still waiting for their fallback height");
    0
}

fn parse_withdraw_kind() -> crate::wire::WithdrawKind {
    match arg("--kind").as_deref().unwrap_or("bond") {
        "funding" => crate::wire::WithdrawKind::Funding,
        "bond" => crate::wire::WithdrawKind::Bond,
        other => panic!("unknown --kind {other} (expected bond|funding)"),
    }
}

fn parse_scoped_from_fallback_desc(fb: &str) -> Option<(Vec<String>, usize)> {
    if let Some(rest) = fb.split("multi_a(").nth(1) {
        let inside = rest.split(')').next()?;
        let mut parts = inside.split(',').map(|s| s.trim().to_string());
        let thresh: usize = parts.next()?.parse().ok()?;
        let keys: Vec<String> = parts.filter(|s| s.len() == 64).collect();
        if !keys.is_empty() && thresh >= 1 && thresh <= keys.len() {
            return Some((keys, thresh));
        }
    }
    if let Some(rest) = fb.split("and_v(v:pk(").nth(1) {
        let k = rest.split(')').next()?.trim().to_string();
        if k.len() == 64 {
            return Some((vec![k], 1));
        }
    }
    None
}

fn load_descriptor_for_withdraw(path: &str) -> Result<crate::external_bond::ExternalBondDescriptor, String> {
    let raw = std::fs::read_to_string(path).map_err(|e| format!("cannot read {path}: {e}"))?;
    if let Ok(d) = serde_json::from_str::<crate::external_bond::ExternalBondDescriptor>(&raw) {
        return Ok(d);
    }
    let v: serde_json::Value = serde_json::from_str(&raw).map_err(|e| format!("invalid JSON in {path}: {e}"))?;
    let cold_key = v["p_cold"]
        .as_str()
        .or_else(|| v["cold_key"].as_str())
        .ok_or("descriptor JSON missing p_cold / cold_key")?
        .to_string();
    let oracle_key = v["p_oracle"]
        .as_str()
        .or_else(|| v["oracle_key"].as_str())
        .ok_or("descriptor JSON missing p_oracle / oracle_key")?
        .to_string();
    let fallback_height = v["fallback_height"]
        .as_u64()
        .ok_or("descriptor JSON missing fallback_height")? as u32;
    let sats = v["sats"].as_u64().unwrap_or(RESPONDER_BOND);
    let cold_origin = v["cold_origin"].as_str().map(String::from);
    let (scoped_keys, scoped_threshold) = if let Some(arr) = v["scoped_keys"].as_array() {
        let keys: Vec<String> = arr.iter().filter_map(|x| x.as_str().map(String::from)).collect();
        let thresh = v["scoped_threshold"].as_u64().unwrap_or(1) as usize;
        (keys, thresh)
    } else if let Some(fb) = v["fallback_descriptor"].as_str() {
        parse_scoped_from_fallback_desc(fb)
            .ok_or("cannot infer scoped_keys from fallback_descriptor in bond JSON")?
    } else {
        return Err("descriptor JSON missing scoped_keys and fallback_descriptor".into());
    };
    Ok(crate::external_bond::ExternalBondDescriptor {
        scoped_keys,
        scoped_threshold,
        cold_key,
        oracle_key,
        fallback_height,
        sats,
        scoped_secret_hex: v["scoped_secret_hex"].as_str().map(String::from),
        cold_origin,
    })
}

fn withdraw_finalize() -> i32 {
    let run = || -> Result<serde_json::Value, String> {
        let bond_file = arg("--bond-file").ok_or("--bond-file is required")?;
        let desc = load_descriptor_for_withdraw(&bond_file)?;
        let kind = parse_withdraw_kind();
        let psbt_b64 = if let Some(b64_s) = arg("--psbt-b64") {
            b64_s
        } else if let Some(path) = arg("--psbt-file") {
            std::fs::read_to_string(&path).map_err(|e| format!("cannot read {path}: {e}"))?
        } else {
            return Err("--psbt-file or --psbt-b64 is required".into());
        };
        let psbt = crate::withdraw::psbt_from_base64(&psbt_b64)?;
        let tx = crate::withdraw::finalize_withdrawal_psbt(&psbt, kind, &desc)?;
        let raw_hex = serialize_hex(&tx);
        let mut txid = tx.compute_txid();
        let do_broadcast = flag("--broadcast");
        if do_broadcast {
            txid = Rpc::from_env().send_raw(&tx)?;
        }
        Ok(serde_json::json!({
            "ok": true,
            "txid": txid.to_string(),
            "raw_hex": raw_hex,
            "broadcast": do_broadcast,
        }))
    };
    match run() {
        Ok(val) => {
            println!("{val}");
            0
        }
        Err(why) => {
            let err_json = serde_json::json!({"ok": false, "message": why});
            println!("{err_json}");
            eprintln!("{why}");
            1
        }
    }
}

fn withdraw_request(mut n: Node) -> i32 {
    let mut run = || -> Result<serde_json::Value, String> {
        let bond_file = arg("--bond-file").ok_or("--bond-file is required")?;
        let mut desc = load_descriptor_for_withdraw(&bond_file)?;
        let kind = parse_withdraw_kind();
        let dest_str = arg("--dest").ok_or("--dest ADDRESS is required")?;
        let fee_sats: u64 = num("--fee-sats", 500u64);
        let net = n.rpc.network();
        let dest_addr = bitcoin::Address::from_str(dest_str.trim())
            .map_err(|e| format!("invalid --dest address: {e}"))?
            .require_network(net)
            .map_err(|e| format!("destination address wrong network for {net:?}: {e}"))?;
        let dest_spk = dest_addr.script_pubkey();

        n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
        n.subscribe("all", vec![Filter::kinds(&[kind::CASE]).recent(86_400)]);
        let pool_name = arg("--pool").unwrap_or_else(|| "bitaid".into());
        let view = pool::discover(&mut n, &pool_name, secs(num("--setup-wait", 120u64)))
            .ok_or_else(|| format!("oracle pool '{pool_name}' not found"))?;
        if view.key_hex() != desc.oracle_key {
            return Err("descriptor oracle_key does not match connected pool".into());
        }

        let (tree, _) = crate::withdraw::build_tree_for(kind, &desc)?;
        let contract_addr = bitcoin::Address::from_script(&tree.script_pubkey(), net)
            .map_err(|e| format!("cannot derive contract address: {e}"))?;

        let (op, op_val) = if let Some(cold_path) = arg("--cold-psbt") {
            let b64_s = std::fs::read_to_string(&cold_path)
                .map_err(|e| format!("cannot read {cold_path}: {e}"))?;
            let cpsbt = crate::withdraw::psbt_from_base64(&b64_s)?;
            let tx = cpsbt.unsigned_tx.clone();
            let op = tx.input.first().ok_or("cold PSBT has no inputs")?.previous_output;
            let (out, conf) = n
                .rpc
                .confirmed_utxo(&op)
                .ok_or_else(|| format!("outpoint {op} not confirmed/unspent on chain"))?;
            if conf == 0 {
                return Err(format!("outpoint {op} has 0 confirmations"));
            }
            if out.script_pubkey != tree.script_pubkey() {
                return Err(format!("outpoint {op} script mismatches descriptor"));
            }
            let val = out.value.to_sat();
            desc.sats = val;
            let csig = crate::withdraw::extract_cold_sig_from_psbt(&cpsbt, kind, &desc)?
                .ok_or("cold PSBT does not contain a valid cold signature")?;
            let reg = arb::registry_case();
            let txid = tx.compute_txid();
            let req = Msg::WithdrawalRequest {
                case_id: reg.clone(),
                op: op.to_string(),
                txid: txid.to_string(),
                kind,
                desc: crate::wire::RelockBondDesc::from_external(&desc),
                auth_sig: Some(hex::encode(csig.to_vec())),
                cold_tx_hex: Some(serialize_hex(&tx)),
            };
            let id = n.send_case(&reg, &view.identities(), req, false);
            n.wait_anchored(&id, secs(crate::slow(1800)))
                .ok_or("WithdrawalRequest was not anchored on chain in time")?;
            let digest = crate::withdraw::withdraw_tx_digest(
                kind,
                &desc,
                val,
                &tx,
                bitcoin::sighash::TapSighashType::Default,
            )?;
            let sess = 200_000u32 + (rand::random::<u16>() as u32);
            let (osig, _, _) =
                pool::cosign(&mut n, &view, &reg, &serialize_hex(&tx), 0, &digest, sess)?;
            let mut out_psbt =
                crate::withdraw::build_withdrawal_psbt(kind, &desc, op, val, tx.clone(), Some(osig))?;
            let lh = bitcoin::taproot::TapLeafHash::from_script(
                &tree.scripts[if kind == crate::wire::WithdrawKind::Bond {
                    bitaid_core::outputs::bond_leaf::WITHDRAW
                } else {
                    funding_leaf::WITHDRAW
                }],
                bitcoin::taproot::LeafVersion::TapScript,
            );
            let cold_x = wire::xonly(&desc.cold_key).ok_or("invalid cold_key")?;
            out_psbt.inputs[0].tap_script_sigs.insert((cold_x, lh), csig);
            let b64_out = crate::withdraw::psbt_to_base64(&out_psbt);
            if let Some(out_path) = arg("--out-psbt") {
                std::fs::write(&out_path, &b64_out)
                    .map_err(|e| format!("cannot write {out_path}: {e}"))?;
            }
            return Ok(serde_json::json!({
                "ok": true,
                "psbt_b64": b64_out,
                "txid": txid.to_string(),
                "outpoint": op.to_string(),
                "dest": dest_addr.to_string(),
                "amount_sats": val - fee_sats,
                "input_sats": val,
                "fee_sats": fee_sats,
                "fallback_descriptor": desc.public_fallback_descriptor(),
            }));
        } else if let Some(op_s) = arg("--outpoint") {
            let op = OutPoint::from_str(op_s.trim())
                .map_err(|e| format!("invalid --outpoint: {e}"))?;
            let (out, conf) = n
                .rpc
                .confirmed_utxo(&op)
                .ok_or_else(|| format!("outpoint {op} not confirmed/unspent on chain"))?;
            if conf == 0 {
                return Err(format!("outpoint {op} has 0 confirmations"));
            }
            if out.script_pubkey != tree.script_pubkey() {
                return Err(format!("outpoint {op} script mismatches descriptor"));
            }
            (op, out.value.to_sat())
        } else {
            let found = n
                .rpc
                .find_utxo_by_address(&contract_addr.to_string(), 1)?
                .ok_or_else(|| format!("no confirmed unspent output found at {contract_addr}"))?;
            found
        };

        let tx = crate::withdraw::build_withdrawal_tx(op, op_val, dest_spk, fee_sats)?;
        let txid = tx.compute_txid();
        let auth_sig = if desc.scoped_keys.contains(&n.me()) || desc.cold_key == n.me() {
            let d = crate::withdraw::withdraw_auth_digest(&op, &txid);
            let sig = Secp256k1::new().sign_schnorr(
                &bitcoin::secp256k1::Message::from_digest(d),
                &n.keys,
            );
            Some(hex::encode(sig.serialize()))
        } else if let Some(sk_hex) = desc.scoped_secret_hex.as_deref() {
            if let Some(sc) = scalar_from(sk_hex) {
                let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&Secp256k1::new(), &sc.serialize())
                    .map_err(|e| format!("invalid scoped_secret_hex: {e}"))?;
                let d = crate::withdraw::withdraw_auth_digest(&op, &txid);
                let sig = Secp256k1::new().sign_schnorr(
                    &bitcoin::secp256k1::Message::from_digest(d),
                    &kp,
                );
                Some(hex::encode(sig.serialize()))
            } else {
                None
            }
        } else {
            None
        };

        let reg = arb::registry_case();
        let req = Msg::WithdrawalRequest {
            case_id: reg.clone(),
            op: op.to_string(),
            txid: txid.to_string(),
            kind,
            desc: crate::wire::RelockBondDesc::from_external(&desc),
            auth_sig,
            cold_tx_hex: None,
        };
        let id = n.send_case(&reg, &view.identities(), req, false);
        n.wait_anchored(&id, secs(crate::slow(1800)))
            .ok_or("WithdrawalRequest was not anchored on chain in time")?;

        let digest = crate::withdraw::withdraw_tx_digest(
            kind,
            &desc,
            op_val,
            &tx,
            bitcoin::sighash::TapSighashType::Default,
        )?;
        let sess = 200_000u32 + (rand::random::<u16>() as u32);
        let (osig, _, _) =
            pool::cosign(&mut n, &view, &reg, &serialize_hex(&tx), 0, &digest, sess)?;
        let psbt = crate::withdraw::build_withdrawal_psbt(kind, &desc, op, op_val, tx, Some(osig))?;
        let b64_out = crate::withdraw::psbt_to_base64(&psbt);
        if let Some(out_path) = arg("--out-psbt") {
            std::fs::write(&out_path, &b64_out)
                .map_err(|e| format!("cannot write {out_path}: {e}"))?;
        }
        Ok(serde_json::json!({
            "ok": true,
            "psbt_b64": b64_out,
            "txid": txid.to_string(),
            "outpoint": op.to_string(),
            "dest": dest_addr.to_string(),
            "amount_sats": op_val - fee_sats,
            "input_sats": op_val,
            "fee_sats": fee_sats,
            "fallback_descriptor": desc.public_fallback_descriptor(),
        }))
    };
    match run() {
        Ok(val) => {
            println!("{val}");
            0
        }
        Err(why) => {
            let err_json = serde_json::json!({"ok": false, "message": why});
            println!("{err_json}");
            eprintln!("{why}");
            1
        }
    }
}

/// Runs one role to its end, as the binary does from its command line, and returns its exit code.
/// `args` is the command line, the program name first (M4: the library entry the app calls).
pub fn run(args: Vec<String>) -> i32 {
    let after = |flag: &str| args.iter().position(|x| x == flag).and_then(|i| args.get(i + 1).cloned());
    let name = after("--name").or_else(|| after("--role")).unwrap_or_default();
    *ARGS.write().unwrap_or_else(|e| e.into_inner()) = args;
    // nothing an app sent an earlier role reaches this one
    crate::commands::clear();
    // a panic on any thread of the node (its links, its relays) is reported too, not only on the
    // role's own: the app must never go on showing a node on duty that has lost a part of itself.
    // The hook is installed once per process and names the role running now (review of M4 step 1: one
    // installed per run chained, and a restarted role reported each panic once per earlier run)
    *RUNNING.lock().unwrap_or_else(|e| e.into_inner()) = name;
    static HOOK: std::sync::Once = std::sync::Once::new();
    HOOK.call_once(|| {
        let default = std::panic::take_hook();
        std::panic::set_hook(Box::new(move |info| {
            let thread = std::thread::current().name().unwrap_or("unnamed").to_string();
            let node = RUNNING.lock().unwrap_or_else(|e| e.into_inner()).clone();
            // a role that stopped itself says why, and has already printed it
            if let Some(s) = info.payload().downcast_ref::<crate::Stop>() {
                crate::events::emit(crate::events::Event::Fatal { node, text: s.why.clone() });
                return;
            }
            crate::events::emit(crate::events::Event::Fatal { node, text: format!("panic on thread {thread}: {info}") });
            default(info);
        }));
    });
    // a panic in the role ends it as a fatal event, never silently: an app must not go on showing
    // the role on duty (review of M4, 2026-11-25)
    // (the hook has already reported it as Fatal)
    match std::panic::catch_unwind(main_inner) {
        Ok(code) => code,
        Err(p) => p.downcast_ref::<crate::Stop>().map(|s| s.code).unwrap_or(101),
    }
}

/// The name of the role running in this process, for the panic hook.
static RUNNING: std::sync::Mutex<String> = std::sync::Mutex::new(String::new());

fn main_inner() -> i32 {
    let role = arg("--role").expect("--role caller|responder|oracle|archivist");
    if role == "reclaim" {
        return reclaim();
    }
    if role == "pool-health" {
        return crate::pool_health::run_cli();
    }
    if role == "withdraw" && arg("--action").as_deref() == Some("finalize") {
        return withdraw_finalize();
    }
    let relays = args_all("--relay");
    let peers = args_all("--peer");
    let listen = arg("--listen-gossip");
    let name = arg("--name").unwrap_or(role.clone());
    let secret = arg("--secret")
        .and_then(|s| h32(&s))
        .or_else(|| {
            crate::config::var("BITAID_SECRET_FILE")
                .ok()
                .and_then(|p| std::fs::read_to_string(p.trim()).ok())
                .and_then(|s| h32(s.trim()))
        });
    // the Specification's transport: gossip between Cores (over Tor when --socks is given);
    // --relay keeps the Nostr-relay stand-in of the earlier tests
    let node = if !peers.is_empty() || listen.is_some() {
        let socks = arg("--socks").or_else(|| crate::config::var("BITAID_SOCKS").ok());
        Node::gossip(
            &name,
            listen.as_deref(),
            &peers,
            socks.as_deref(),
            Rpc::from_env(),
            secret,
            secs(num("--link-wait", 180u64)),
        )
    } else {
        assert!(
            !relays.is_empty(),
            "give --peer HOST:PORT (gossip) or --relay ws://HOST:PORT (relay stand-in)"
        );
        Node::new(&name, &relays, Rpc::from_env(), secret)
    };
    node.log(&format!(
        "{} on {} link(s), identity {}",
        role,
        node.client.relay_count(),
        crate::pre(&node.me(), 16)
    ));
    if let Ok(path) = crate::config::var("BITAID_PUBKEY_FILE") {
        let _ = std::fs::write(&path, node.me());
    }
    // Every bonded worker listening on gossip (Core, pool member, archivist, arbitrator) answers
    // link-local `LightAsk` queries from its own bitcoind (§7.2), bounded by AskScheduler.
    if listen.is_some()
        && matches!(
            role.as_str(),
            "core" | "pool-member" | "oracle" | "archivist" | "arbitrator"
        )
    {
        if let Some(link) = node.client.local_link() {
            crate::light_server::spawn(link, node.rpc.clone(), node.keys);
        }
    }
    let code = match role.as_str() {
        // a Core that carries gossip and answers link-local LightAsk queries from its own bitcoind
        "core" => {
            let mut n = node;
            n.subscribe("all", vec![crate::nostr::Filter::default()]);
            loop {
                let _ = n.wait(secs(60), |_, _| Some(()));
            }
        }
        "pool-member" | "oracle" => pool_member(node),
        "archivist" => archivist(node),
        "arbitrator" => arbitrator(node),
        "audit" => audit(node),
        "hostile" => hostile(node),
        "caller" => caller(node),
        "responder" => responder(node),
        "withdraw" => withdraw_request(node),
        "twofa-enrol" => twofa_enrol_cli(node),
        "twofa-remove" => twofa_remove_cli(node),
        r => panic!("unknown role {r}"),
    };
    code
}

fn load_secret_keypair_file(path: &str) -> Option<bitcoin::secp256k1::Keypair> {
    let hex_s = std::fs::read_to_string(path).ok()?;
    let sk = h32(hex_s.trim())?;
    let secp = Secp256k1::new();
    let secret = bitcoin::secp256k1::SecretKey::from_slice(&sk).ok()?;
    Some(bitcoin::secp256k1::Keypair::from_secret_key(&secp, &secret))
}

fn parse_flag_twofa_key() -> Option<crate::twofa::TwoFaKey> {
    let pk = arg("--twofa-pubkey")?;
    let scheme = arg("--twofa-scheme").unwrap_or_else(|| "bip340".to_string());
    let cid = arg("--twofa-credential-id");
    let rp = arg("--twofa-rp-id");
    let dp = arg("--twofa-derivation-path");
    crate::twofa::TwoFaKey::from_wire(&scheme, &pk, cid.as_deref(), rp.as_deref(), dp.as_deref())
}

fn enrolled_twofa_key(
    n: &Node,
    flag_key: Option<&crate::twofa::TwoFaKey>,
    local_kp: Option<&bitcoin::secp256k1::Keypair>,
) -> Option<crate::twofa::TwoFaKey> {
    local_kp
        .map(|k| crate::twofa::TwoFaKey::Bip340(k.x_only_public_key().0))
        .or_else(|| crate::twofa::active_key_at(&n.history, &n.me(), u32::MAX).map(|e| e.key))
        .or_else(|| flag_key.cloned())
}

fn verify_and_normalize_twofa_input(
    key: &crate::twofa::TwoFaKey,
    msg: &Msg,
    digest: &[u8; 32],
    display_text: &str,
    raw_input: &str,
) -> Option<String> {
    let trimmed = raw_input.trim();
    if trimmed.is_empty() {
        return None;
    }
    match key {
        crate::twofa::TwoFaKey::Bip340(_) => {
            let sig_hex = trimmed.to_lowercase();
            crate::twofa::verify_key_digest_for_msg(key, msg, digest, &sig_hex).then_some(sig_hex)
        }
        crate::twofa::TwoFaKey::Fido2Es256 { .. } | crate::twofa::TwoFaKey::Fido2Eddsa { .. } => {
            crate::twofa::verify_key_digest_for_msg(key, msg, digest, trimmed)
                .then(|| trimmed.to_string())
        }
        crate::twofa::TwoFaKey::BtcMessage { target, .. } => {
            if matches!(msg, Msg::VerdictCommit { .. }) {
                // Blind VerdictCommit carries ONLY the 65-byte base64 BIP-137 signature; validate
                // right now against the plaintext verdict prompt we just showed the arbitrator!
                let bare_sig = serde_json::from_str::<crate::twofa::BtcMessagePayload>(trimmed)
                    .map(|p| p.sig)
                    .unwrap_or_else(|_| trimmed.to_string());
                return crate::twofa::verify_btc_message_sig(target, display_text, &bare_sig)
                    .then(|| bare_sig.trim().to_string());
            }
            let payload_str = if trimmed.starts_with('{') {
                trimmed.to_string()
            } else {
                serde_json::to_string(&crate::twofa::BtcMessagePayload {
                    text: display_text.to_string(),
                    sig: trimmed.to_string(),
                })
                .ok()?
            };
            crate::twofa::verify_key_digest_for_msg(key, msg, digest, &payload_str)
                .then_some(payload_str)
        }
    }
}

fn request_or_sign_twofa(
    n: &mut Node,
    msg: Msg,
    enrolled_key: Option<&crate::twofa::TwoFaKey>,
    local_kp: Option<&bitcoin::secp256k1::Keypair>,
    display_text: String,
    signer_req: Option<crate::twofa_signer::SignerRequest>,
    timeout: Duration,
) -> Option<Msg> {
    let owned_key = enrolled_key
        .cloned()
        .or_else(|| local_kp.map(|k| crate::twofa::TwoFaKey::Bip340(k.x_only_public_key().0)));
    let Some(ref key) = owned_key else {
        return Some(msg);
    };
    if let Some(kp) = local_kp {
        if matches!(key, crate::twofa::TwoFaKey::Bip340(_)) {
            if let Some(sig_hex) = crate::twofa::sign_msg(kp, &msg) {
                return Some(crate::twofa::attach_sig(msg, sig_hex));
            }
        }
    }
    let case_id = msg.case_id().unwrap_or_default().to_string();
    let kind = msg.name().to_string();
    let digest = crate::twofa::action_digest(&msg)?;
    let digest_hex = hex::encode(digest);
    let signer_request_json = signer_req
        .as_ref()
        .filter(|_| key.scheme() == crate::twofa::TwoFaScheme::Bip340)
        .and_then(|r| serde_json::to_string(r).ok());
    if crate::events::attached() {
        crate::events::emit(crate::events::Event::TwoFaSignRequired {
            node: n.name.clone(),
            case: case_id.clone(),
            kind,
            scheme: key.scheme().as_str().to_string(),
            digest_hex,
            display_text: display_text.clone(),
            credential_id: key.credential_id().map(str::to_string),
            rp_id: key.rp_id().map(str::to_string),
            signer_request_json,
        });
        let end = Instant::now() + timeout;
        while Instant::now() < end {
            if let Some(cmd) = crate::commands::take(Duration::ZERO, |x| {
                matches!(
                    x,
                    crate::commands::Command::TwoFaSignature { case, .. }
                    | crate::commands::Command::Decline { case } if *case == case_id
                ) || matches!(x, crate::commands::Command::OffDuty)
            }) {
                match cmd {
                    crate::commands::Command::TwoFaSignature { sig_hex, .. } => {
                        if let Some(wire_sig) = verify_and_normalize_twofa_input(
                            key,
                            &msg,
                            &digest,
                            &display_text,
                            &sig_hex,
                        ) {
                            return Some(crate::twofa::attach_sig(msg, wire_sig));
                        }
                        n.log(&format!(
                            "2FA signature invalid for enrolled {} key; waiting for valid signature",
                            key.scheme().as_str()
                        ));
                    }
                    crate::commands::Command::Decline { .. }
                    | crate::commands::Command::OffDuty => return None,
                    _ => {}
                }
            }
            n.pull(Duration::from_millis(200));
        }
        None
    } else {
        eprintln!(
            "[{scheme}] {display_text}\n2FA digest: {digest_hex}\nPaste 2FA signature/assertion (or blank to abort):",
            scheme = key.scheme().as_str()
        );
        let mut line = String::new();
        if std::io::stdin().read_line(&mut line).is_ok() {
            if let Some(wire_sig) =
                verify_and_normalize_twofa_input(key, &msg, &digest, &display_text, &line)
            {
                return Some(crate::twofa::attach_sig(msg, wire_sig));
            }
        }
        None
    }
}

fn twofa_enrol_cli(mut n: Node) -> i32 {
    let reg = arb::registry_case();
    n.subscribe(
        "registry",
        vec![Filter::kinds(&[kind::CASE]).tag('c', std::slice::from_ref(&reg))],
    );
    let cold_xo = arg("--cold-key").as_deref().and_then(wire::xonly);
    let local_kp = arg("--twofa-key-file").as_deref().and_then(load_secret_keypair_file);
    let scheme_arg = arg("--twofa-scheme").unwrap_or_else(|| "bip340".to_string());
    let credential_id = arg("--twofa-credential-id");
    let rp_id = arg("--twofa-rp-id");
    let derivation_path = arg("--twofa-derivation-path");
    let (scheme, twofa_hex, proof) = if let Some(kp) = &local_kp {
        let pk = hex::encode(kp.x_only_public_key().0.serialize());
        let pr = crate::twofa::sign_enrol(kp, &n.keys.x_only_public_key().0, cold_xo.as_ref());
        ("bip340".to_string(), pk, pr)
    } else {
        let Some(pk) = arg("--twofa-pubkey") else {
            eprintln!("--twofa-key-file or --twofa-pubkey is required");
            return 1;
        };
        let Some(key) = crate::twofa::TwoFaKey::from_wire(
            &scheme_arg,
            &pk,
            credential_id.as_deref(),
            rp_id.as_deref(),
            derivation_path.as_deref(),
        ) else {
            eprintln!("invalid 2FA public key/address or unknown --twofa-scheme");
            return 1;
        };
        let Some(pr) = arg("--proof").filter(|s| !s.trim().is_empty()) else {
            eprintln!("--proof is required unless --twofa-key-file is provided");
            return 1;
        };
        (key.scheme().as_str().to_string(), pk.trim().to_string(), pr.trim().to_string())
    };
    let id = n.send_case(
        &reg,
        &[],
        Msg::TwoFaEnrol {
            case_id: reg.clone(),
            scheme: scheme.clone(),
            twofa_pubkey: twofa_hex.clone(),
            credential_id,
            rp_id,
            derivation_path,
            proof,
            cold_key: cold_xo.map(|k| hex::encode(k.serialize())),
        },
        false,
    );
    let anchor_h = n.wait_anchored(&id, secs(crate::slow(1800)));
    println!(
        "{}",
        serde_json::json!({
            "ok": anchor_h.is_some(),
            "enrol_height": anchor_h,
            "scheme": scheme,
            "twofa_pubkey": twofa_hex,
            "event_id": id,
        })
    );
    if anchor_h.is_some() { 0 } else { 1 }
}

fn twofa_remove_cli(mut n: Node) -> i32 {
    let reg = arb::registry_case();
    n.subscribe_history(
        "registry",
        vec![Filter::kinds(&[kind::CASE])
            .tag('c', std::slice::from_ref(&reg))
            .recent(86_400)],
    );
    let _ = n.wait(secs(num("--setup-wait", 6u64)), |_, _| None::<()>);
    let active = crate::twofa::active_key_at(&n.history, &n.me(), u32::MAX);
    let enrol_height = num(
        "--enrol-height",
        active.as_ref().map(|a| a.enrol_height).unwrap_or(0),
    );
    if enrol_height == 0 {
        eprintln!("no active 2FA enrolment found; specify --enrol-height");
        return 1;
    }
    let new_kp = arg("--new-twofa-key-file")
        .as_deref()
        .and_then(load_secret_keypair_file);
    let new_scheme = arg("--new-twofa-scheme");
    let new_credential_id = arg("--new-twofa-credential-id");
    let new_rp_id = arg("--new-twofa-rp-id");
    let new_derivation_path = arg("--new-twofa-derivation-path");
    let (new_sc, new_pk, new_proof) = if let Some(kp) = &new_kp {
        let npk = hex::encode(kp.x_only_public_key().0.serialize());
        let cold_ref = active.as_ref().and_then(|a| a.cold_key.as_ref());
        let np = crate::twofa::sign_enrol(kp, &n.keys.x_only_public_key().0, cold_ref);
        (Some("bip340".to_string()), Some(npk), Some(np))
    } else {
        (
            new_scheme,
            arg("--new-twofa-pubkey").map(|s| s.trim().to_string()),
            arg("--new-proof").map(|s| s.trim().to_string()),
        )
    };
    let auth = if let Some(a) = arg("--auth") {
        a.trim().to_string()
    } else if let Some(akp) = arg("--twofa-key-file")
        .or_else(|| arg("--cold-key-file"))
        .as_deref()
        .and_then(load_secret_keypair_file)
    {
        let Some(cur) = active.as_ref() else {
            eprintln!("cannot compute auth digest without active enrolment in history");
            return 1;
        };
        let new_key_opt = new_pk.as_deref().and_then(|npk| {
            let sc = new_sc.as_deref().unwrap_or(cur.scheme.as_str());
            crate::twofa::TwoFaKey::from_wire(
                sc,
                npk,
                new_credential_id.as_deref(),
                new_rp_id.as_deref(),
                new_derivation_path.as_deref(),
            )
        });
        let d = crate::twofa::remove_digest_key(
            &n.keys.x_only_public_key().0,
            &cur.key,
            new_key_opt.as_ref(),
            enrol_height,
        );
        crate::twofa::sign_digest_hex(&akp, &d)
    } else {
        eprintln!("--auth or --twofa-key-file / --cold-key-file is required");
        return 1;
    };
    let id = n.send_case(
        &reg,
        &[],
        Msg::TwoFaRemove {
            case_id: reg.clone(),
            new_scheme: new_sc,
            new_twofa_pubkey: new_pk,
            new_credential_id,
            new_rp_id,
            new_derivation_path,
            enrol_height,
            auth,
            new_proof,
        },
        false,
    );
    let anchor_h = n.wait_anchored(&id, secs(crate::slow(1800)));
    println!(
        "{}",
        serde_json::json!({
            "ok": anchor_h.is_some(),
            "remove_height": anchor_h,
            "event_id": id,
        })
    );
    if anchor_h.is_some() { 0 } else { 1 }
}

// =================================================================== services

fn announce(n: &mut Node, role: &str, key: &str, url: &str) {
    let m = Msg::Announce {
        role: role.into(),
        key: key.into(),
        url: url.into(),
    };
    n.send(kind::ANNOUNCE, vec![vec!["r".into(), role.into()]], m, None);
}

fn pool_bond_busy(
    rpc: &crate::chain::Rpc,
    rc: &crate::relock::RelockChain,
    accepted: &HashMap<String, HashMap<String, case::AcceptInfo>>,
    cosigned: &std::collections::HashSet<String>,
    done: &std::collections::HashSet<String>,
    ruled_at: &HashMap<String, u32>,
    due_arb: &HashMap<String, Vec<(bitcoin::Txid, usize, [u8; 32], String)>>,
    case_id: &str,
    tip_h: u32,
    take_blocks: u32,
    bond_s: &str,
) -> bool {
    let mine_root = OutPoint::from_str(bond_s).ok().map(|op| rc.root_of(&op));
    accepted.iter().any(|(other, m)| {
        other != case_id
            && cosigned.contains(other)
            && (!done.contains(other)
                || (ruled_at.get(other).is_some_and(|h| tip_h <= h + take_blocks)
                    && due_arb
                        .get(other)
                        .is_some_and(|l| l.iter().any(|x| rpc.confirmations(&x.0) == 0))))
            && m.values().any(|x| {
                x.bond == bond_s
                    || (mine_root.is_some()
                        && OutPoint::from_str(&x.bond).ok().map(|op| rc.root_of(&op)) == mine_root)
            })
    })
}

fn pool_utxo_at(
    rpc: &crate::chain::Rpc,
    rc: &crate::relock::RelockChain,
    op: &OutPoint,
) -> Option<bitcoin::TxOut> {
    if rc.is_frozen(op) {
        return None;
    }
    if rc.is_relock_output(op) {
        return rpc.confirmed_utxo(op).map(|x| x.0);
    }
    rpc.utxo(op)
}

fn local_join_window(
    a: &Alerted,
    join_window: Duration,
    alert_seen: Option<Instant>,
    loc_req_seen: Option<Instant>,
    seen: Option<&HashMap<String, Instant>>,
) -> (Duration, Duration, Option<Instant>, Option<Instant>) {
    let tpl_window = if a.template.joining_window > 0 {
        Duration::from_secs(a.template.joining_window as u64)
    } else {
        join_window
    };
    let first_acc = seen.and_then(|m| m.values().min().copied());
    let waited = first_acc
        .map(|fa| {
            let rtt_ref = loc_req_seen
                .filter(|t| *t <= fa)
                .unwrap_or(fa);
            alert_seen
                .map(|t| rtt_ref.saturating_duration_since(t))
                .unwrap_or_default()
        })
        .unwrap_or_default();
    let stretch = tpl_window.max((waited * 3).min(Duration::from_secs(60)));
    let slack = (stretch / 4).min(Duration::from_secs(5));
    let window_cutoff = first_acc.map(|fa| (fa + stretch).checked_sub(slack).unwrap_or(fa));
    (stretch, slack, window_cutoff, first_acc)
}

#[allow(clippy::too_many_arguments)]
fn publish_local_accept_witness(
    n: &mut Node,
    okey: &str,
    a: &Alerted,
    case_id: &str,
    set_version: u32,
    at_time: Instant,
    window_cutoff: Option<Instant>,
    slack: Duration,
    acc: &HashMap<String, case::AcceptInfo>,
    seen_map: &HashMap<String, Instant>,
    effective_rel: &std::collections::HashSet<String>,
    accepted: &HashMap<String, HashMap<String, case::AcceptInfo>>,
    cosigned: &std::collections::HashSet<String>,
    done: &std::collections::HashSet<String>,
    ruled_at: &HashMap<String, u32>,
    due_arb: &HashMap<String, Vec<(bitcoin::Txid, usize, [u8; 32], String)>>,
    take_blocks: u32,
    witness_published: &mut std::collections::HashSet<(String, u32)>,
    accept_witnesses: &mut HashMap<(String, u32), HashMap<String, std::collections::HashSet<String>>>,
    accept_witness_raw: &mut HashMap<(String, u32), HashMap<String, Vec<u8>>>,
) -> Vec<String> {
    let pool_h = n.rpc.height();
    let pool_standings = crate::seat_rank::replay_responder_standings(&n.history);
    let rc = crate::relock::RelockChain::from_history(&n.history, &n.rpc, okey);
    let twofa_keys = crate::twofa::active_keys_at(&n.history, pool_h);
    let min_bond_sats = case::exposure_bond(a, crate::sats(BOND_FLOOR));
    let fall_margin = fallback_blocks() / 2;
    let utxo_w = |op: &OutPoint| pool_utxo_at(&n.rpc, &rc, op);
    let busy_w = |b: &str| {
        pool_bond_busy(
            &n.rpc,
            &rc,
            accepted,
            cosigned,
            done,
            ruled_at,
            due_arb,
            case_id,
            pool_h,
            take_blocks,
            b,
        )
    };
    let mut local_w = case::locally_witnessed_accepts(
        a,
        acc,
        seen_map,
        at_time,
        window_cutoff,
        slack,
        &pool_standings,
        effective_rel,
        &twofa_keys,
        &utxo_w,
        &busy_w,
        pool_h,
        min_bond_sats,
        fall_margin,
    );
    let bar_hashes = if set_version == 0 && !a.template.seat_classes.is_empty() {
        let Some(oracle) = wire::xonly(&a.oracle_key) else { return local_w };
        let secp = bitcoin::secp256k1::Secp256k1::verification_only();
        // An invalid bond must not start another responder's five-second clock.
        // A release withdraws the candidate, never the first-receipt clock origin.
        let before_releases = std::collections::HashSet::new();
        let eligible: HashMap<_, _> = seen_map.iter().filter_map(|(pk, at)| {
            case::is_omitted_candidate_eligible(
                pk, acc.get(pk)?, a, &oracle, &secp, None, &pool_standings, &before_releases,
                &twofa_keys, &utxo_w, &busy_w, pool_h, min_bond_sats, fall_margin,
            )?;
            Some((pk.clone(), *at))
        }).collect();
        let hashes = case::bar_cut(&eligible, acc, at_time, effective_rel);
        // An early winner also needs omission protection on a short window.
        local_w.extend(eligible.keys().filter(|pk| {
            hashes.binary_search(&acc[*pk].accept_hash).is_ok()
        }).cloned());
        local_w.sort_unstable();
        local_w.dedup();
        Some(hashes)
    } else {
        None
    };
    if witness_published.insert((case_id.to_string(), set_version)) {
        let me_pk = n.me();
        let wset: std::collections::HashSet<String> = local_w.iter().cloned().collect();
        let (_eid, raw_w) = n.send_case_raw(
            case_id,
            std::slice::from_ref(&a.caller),
            Msg::AcceptWitness {
                case_id: case_id.to_string(),
                set_version,
                witnessed: local_w.clone(),
                bar_hashes,
            },
        );
        accept_witnesses
            .entry((case_id.to_string(), set_version))
            .or_default()
            .entry(me_pk.clone())
            .or_insert(wset);
        if !raw_w.is_empty() {
            accept_witness_raw
                .entry((case_id.to_string(), set_version))
                .or_default()
                .entry(me_pk)
                .or_insert(raw_w);
        }
    }
    local_w
}

fn cache_verified_witness_list(
    case_id: &str,
    set_version: u32,
    pool_members: &[String],
    b64s: &[String],
    accept_witnesses: &mut HashMap<(String, u32), HashMap<String, std::collections::HashSet<String>>>,
    accept_witness_raw: &mut HashMap<(String, u32), HashMap<String, Vec<u8>>>,
) {
    for b64 in b64s {
        let Some(raw) = wire::unb64(b64) else { continue };
        let Ok(w_env) = wire::verify(&raw) else { continue };
        let Msg::AcceptWitness {
            case_id: cid,
            set_version: sv,
            witnessed,
            ..
        } = w_env.msg
        else {
            continue;
        };
        if cid != case_id || sv != set_version || !pool_members.contains(&w_env.sender) {
            continue;
        }
        accept_witnesses
            .entry((cid.clone(), sv))
            .or_default()
            .entry(w_env.sender.clone())
            .or_insert_with(|| witnessed.into_iter().collect());
        accept_witness_raw
            .entry((cid, sv))
            .or_default()
            .entry(w_env.sender)
            .or_insert(raw);
    }
}

/// The late appeals a pool member is not sure of: its own log says late, but may lack a message that keeps
/// the window open longer (`arb::late`). To call a good appeal late would pay out a ruling the other members
/// hold open; to wait for a late one for good would freeze the case. So the member takes such an appeal up,
/// reads the case from the archive meanwhile, and after four times the grace its log decides.
///
/// Each party has that time once per tier: more appeals by the same party never hold the case up again,
/// and nobody can use up another's (Neon's review of PR #20: an early message, even a stranger's, ran the
/// time out before the good appeal came). Strangers share one time, which only says how long their
/// messages are looked at again. And an appeal that comes after its time is called late only over an
/// archive read since (`fresh`).
#[derive(Default)]
struct Doubts {
    /// case, tier and party (empty for strangers): the block the time runs from
    since: HashMap<(String, u32, String), u32>,
    /// case: the last block the archive was read at for this
    read: HashMap<String, u32>,
}

impl Doubts {
    fn grace() -> u32 {
        2 * crate::checkpoint_blocks() + 2
    }

    /// Whether the time of `who` for tier `k` still runs; it starts with the first call.
    fn running(&mut self, case: &str, k: u32, who: &str, tip: u32) -> bool {
        let since = *self.since.entry((case.to_string(), k, who.to_string())).or_insert(tip);
        tip < since + 4 * Self::grace()
    }

    /// Whether to read the archive now, before an appeal whose time is over is called late: once a block.
    fn fresh(&mut self, case: &str, tip: u32) -> bool {
        self.read.insert(case.to_string(), tip).is_none_or(|r| r < tip)
    }

    /// Whether the appeal `who` holds the case with is to be dropped as late: the time of every party that
    /// appealed the same tier is over, and the archive was read after it: what it got in the last grace counts.
    fn over(&mut self, l: arb::Late, case: &str, k: u32, who: &str, tip: u32) -> bool {
        match l {
            arb::Late::No => false,
            arb::Late::Sure => true,
            arb::Late::AsRead => {
                self.running(case, k, who, tip);
                let last = self
                    .since
                    .iter()
                    .filter(|((c, t, w), _)| c == case && *t == k && (!w.is_empty() || w == who))
                    .map(|(_, h)| *h)
                    .max()
                    .unwrap_or(tip);
                tip >= last + 4 * Self::grace()
                    && self.read.get(case).is_some_and(|r| *r >= last + 4 * Self::grace())
            }
        }
    }

    /// The cases to read from the archive at this block: at once, once every grace while a time runs, and once
    /// more when it is over.
    fn to_read(&mut self, tip: u32) -> Vec<String> {
        let g = Self::grace();
        let mut out: Vec<String> = self
            .since
            .iter()
            .filter(|((c, _, _), since)| {
                let read = self.read.get(c).copied();
                let running = tip < **since + 4 * g;
                (running && read.is_none_or(|r| tip >= r + g)) || (!running && read.is_none_or(|r| r < **since + 4 * g))
            })
            .map(|((c, _, _), _)| c.clone())
            .collect();
        out.sort();
        out.dedup();
        for c in &out {
            self.read.insert(c.clone(), tip);
        }
        out
    }
}

/// One member of the oracle pool: joins key generation and the nonce batch, then serves cases.
fn pool_member(mut n: Node) -> i32 {
    n.follow_tiers = true;
    let cfg = pool::MemberCfg {
        name: arg("--pool").unwrap_or("bitaid".into()),
        id: num("--id", 1u16),
        n: num("--n", 4u16),
        t: num("--t", 3u16),
        batch: num("--batch", 60usize),
        stall: flag("--stall"),
        liar: flag("--liar"),
        wait: secs(num("--setup-wait", 900u64)),
    };
    let me = cfg.id;
    let mut m = match pool::setup(&mut n, cfg) {
        Ok(m) => m,
        Err(e) => {
            n.log(&format!("pool setup failed: {e}"));
            return 1;
        }
    };
    let okey = m.view.key_hex();
    let opid = m.view.pool_id();
    // the pool's members take turns anchoring a checkpoint of the timed messages they hold (§7)
    n.anchorer = Some((me.saturating_sub(1) as u32, num("--n", 4u32)));
    n.subscribe("all", vec![Filter::kinds(&[kind::ALERT, kind::CASE])]);
    let mut alerts: HashMap<String, Alerted> = HashMap::new();
    let mut rosters: HashMap<String, Rostered> = HashMap::new();
    // per case, what each responder's signed Accept committed to; and the cases whose incident this
    // member has co-signed (their roster can no longer be replaced)
    let mut accepted: HashMap<String, HashMap<String, case::AcceptInfo>> = HashMap::new();
    // When this member first saw each case's alert and each accept, by its own clock: the §5.2
    // skipped-veteran check counts only accepts that reached it well inside the joining window, so a
    // late accept (standby by right) can never block a roster, by accident or on purpose.
    let mut alert_seen_at: HashMap<String, Instant> = HashMap::new();
    let mut loc_req_seen_at: HashMap<String, Instant> = HashMap::new();
    let mut accept_seen_at: HashMap<String, HashMap<String, Instant>> = HashMap::new();
    let mut accepted_raw: HashMap<String, HashMap<String, Vec<u8>>> = HashMap::new();
    let mut roster_first_seen_at: HashMap<(String, u32), Instant> = HashMap::new();
    let mut roster_confirmed_at: HashMap<(String, u32), Instant> = HashMap::new();
    let mut accept_witnesses: HashMap<(String, u32), HashMap<String, std::collections::HashSet<String>>> = HashMap::new();
    let mut accept_witness_raw: HashMap<(String, u32), HashMap<String, Vec<u8>>> = HashMap::new();
    let mut witness_published: std::collections::HashSet<(String, u32)> = std::collections::HashSet::new();
    let mut flagged_omissions: HashMap<(String, u32), std::collections::HashSet<String>> = HashMap::new();
    let mut omission_sent: std::collections::HashSet<(String, u32, u8)> = std::collections::HashSet::new();
    let mut known_omissions: HashMap<(String, u32, u8), std::collections::HashSet<String>> = HashMap::new();
    let mut sig_nonces_seen: HashMap<(String, u32, String), Vec<u8>> = HashMap::new();
    let mut sig_partials_seen: HashMap<(String, u32, String), Vec<u8>> = HashMap::new();
    let mut seat_faults: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    let mut prev_rosters: HashMap<(String, u32), Rostered> = HashMap::new();
    let join_window = secs(num("--window", 20u64));
    let mut accepted_meta: HashMap<String, HashMap<String, (u32, u32)>> = HashMap::new();
    let mut seat_releases: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    let mut on_scene: HashMap<String, HashMap<String, u32>> = HashMap::new();
    let mut cancelled: HashMap<String, u32> = HashMap::new();
    let mut cosigned: std::collections::HashSet<String> = Default::default();
    let mut commit_best: HashMap<(String, u32), usize> = HashMap::new();
    let mut assigned: HashMap<String, Vec<u32>> = HashMap::new();
    let mut taken: HashMap<u32, String> = HashMap::new();
    let mut digests: HashMap<(String, u32), [u8; 32]> = HashMap::new();
    let mut session_commits: HashMap<(String, u32), String> = HashMap::new();
    let mut entry_sessions = std::collections::HashSet::new();
    let mut review_transactions = std::collections::HashSet::new();
    // sessions this member committed to with its preferred share (B.1 two doors)
    let mut preferred_sessions: std::collections::HashSet<(String, u32)> = std::collections::HashSet::new();
    let mut sessions: HashMap<(String, u32), frost_secp256k1_tr::round1::SigningNonces> =
        HashMap::new();
    let mut commits: HashMap<String, BTreeMap<String, String>> = HashMap::new();
    let mut reveals: HashMap<String, BTreeMap<String, Ballot>> = HashMap::new();
    // per case, the block height at which its outcome is final unless escalated (deemed consent or
    // a tier's verdict): protocol deadlines are block heights, judged by this member's chain tip
    let mut ready_at: HashMap<String, u32> = HashMap::new();
    // the tip at which each case's log was last asked of the archive before attesting
    let mut last_fetch: HashMap<String, u32> = HashMap::new();
    let mut gaps_read: HashMap<String, u32> = HashMap::new();
    let mut draws = Draws::default();
    // the height of each case's first ballot reveal: the reveal window runs from it, so a seat that
    // never reveals cannot hold deemed consent back (review finding D-8)
    let mut first_reveal: HashMap<String, u32> = HashMap::new();
    // archivists announced on the log: only these may be named in a roster
    let mut archivists_known: std::collections::HashSet<String> = Default::default();
    // nonce indices of cases whose incident was never co-signed go back to the batch after
    // RELEASE_BLOCKS; such a case is never served again (no attestation was ever made under them)
    let mut reserved_at: HashMap<String, u32> = HashMap::new();
    // the height at which this member confirmed each case's roster: its refund height is judged
    // from there, however long the co-signing then takes
    let mut roster_at: HashMap<String, u32> = HashMap::new();
    let mut released: std::collections::HashSet<String> = Default::default();
    const RELEASE_BLOCKS: u32 = 144;
    let mut done: std::collections::HashSet<String> = Default::default();
    let mut protected_pending: HashMap<(String, u8), (bitaid_core::endings::Ending, case::ProtectedChildPlan)> =
        HashMap::new();
    let mut protected_cosign: HashMap<(String, bitcoin::Txid), ([u8; 32], u8)> = HashMap::new();
    let mut last_prot_fetch: HashMap<String, Instant> = HashMap::new();
    let mut stalls = stall_live::Tracker::default();
    let mut intake_sent: std::collections::HashSet<String> = Default::default();
    let terminal = terminal_log(&n);
    let mut exit_store = pool::ExitStore::open(&m.cosign_key)
        .unwrap_or_else(|e| crate::stop(1, format!("pool exit store unreadable: {e}")));
    let mut stalled_once = false;
    let mut retried: std::collections::HashSet<(String, u32)> = Default::default();
    // messages to look at again later: (when, message)
    let mut deferred: Vec<(Instant, wire::Envelope, crate::nostr::Event)> = vec![];
    const MAX_DEFERRED: usize = 5_000;
    // what one case may hold of it: past this its oldest go, so one case cannot fill the list
    const MAX_DEFERRED_CASE: usize = 500;
    // per final case, the forfeitures and distribution inputs its replay calls for (computed once)
    #[allow(clippy::type_complexity)]
    let mut due_arb: HashMap<String, Vec<(bitcoin::Txid, usize, [u8; 32], String)>> =
        HashMap::new();
    // per case, when last replayed: the review's seizure due and the units releasable
    #[allow(clippy::type_complexity)]
    // transactions this member already checked and co-signed: (case, txid, input) → digest
    // co-signatures already checked, with the block they were checked at: honoured again only for
    // REUSE_BLOCKS (a requester retrying a session), after which the check is made afresh, since a
    // review or a spent bond may have changed what the case calls for
    // keyed by door too (0 ordinary, 1 preferred): both doors of a B.1 two-door output sign the same
    // unsigned transaction and input over different leaf digests, so an approval for one is never
    // reused for the other
    let mut approved: HashMap<(String, bitcoin::Txid, u32, u8), ([u8; 32], u32)> = HashMap::new();
    let mut due_arb_at: HashMap<String, u32> = HashMap::new();
    // the tip when each case was ruled final here
    let mut ruled_at: HashMap<String, u32> = HashMap::new();
    const REUSE_BLOCKS: u32 = 6;
    // how long after a ruling its forfeitures keep the bonds they spend busy, unless all confirm
    // sooner: a day of blocks, ample to co-sign and confirm them
    const TAKE_BLOCKS: u32 = 144;
    let mut later_due: HashMap<
        String,
        (
            Instant,
            Vec<(bitcoin::Txid, usize, [u8; 32], String)>,
            Vec<(u32, String, arb::Bond, Transaction, [u8; 32])>,
        ),
    > = HashMap::new();
    // arbitration, per case: the current tier, who escalated it and at what height
    let mut esc: HashMap<String, (u32, String, u32)> = HashMap::new();
    let mut offers: HashMap<(String, u32), HashMap<String, (bool, String, u32, String)>> = HashMap::new(); // sender -> (bond ok, payout, its height when offering, bond)
    let mut panels: HashMap<(String, u32), Vec<String>> = HashMap::new();
    // who published each counted draw: its carrier pays the seats (tier 1 from its own posting)
    let mut panel_by: HashMap<(String, u32), String> = HashMap::new();
    let mut fees_ok: std::collections::HashSet<(String, u32)> = Default::default();
    // the height at which each seat's fee confirmed: its commit deadline runs from there (§10.4)
    let mut fee_at: HashMap<(String, u32, String), u32> = HashMap::new();
    // the height at which this member saw a tier's last commit: the reveal deadline runs from there
    let mut all_committed_at: HashMap<(String, u32), u32> = HashMap::new();
    // who may carry each tier: its opener and every party or dissenter who appealed it too
    let mut carriers: HashMap<(String, u32), std::collections::HashSet<String>> = HashMap::new();
    let mut last_commit_h: HashMap<(String, u32), u32> = HashMap::new();
    let mut deadlock_at: HashMap<String, u32> = HashMap::new();
    let mut vcommits: HashMap<(String, u32), HashMap<String, String>> = HashMap::new();
    let mut btc_pool_commits: HashMap<(String, u32, String), Vec<crate::wire::Envelope>> = HashMap::new();
    let mut vreveals: HashMap<(String, u32), Vec<(String, Ballot)>> = HashMap::new();
    let mut verdicts: HashMap<String, Ballot> = HashMap::new();
    // the tier each case's recorded verdict comes from (commitments can arrive out of order)
    let mut verdict_tier: HashMap<String, u32> = HashMap::new();
    #[allow(clippy::type_complexity)]
    // per escalated case: when it lapses if never seated, the escalation it replaced, and the deemed-
    // consent height it cancelled (given back if it lapses: an unpaid escalation must not send a case
    // the ballots settled to the refund, review finding)
    #[allow(clippy::type_complexity)]
    // (keyed by the tier it waits on; whether that tier lapsed is read from the chain by the replay,
    // never from this member's clock: public signet run, 2026-11-24, the members lapsed tier 1 by
    // the clock while the party, by the chain, carried the case on to tier 2)
    let mut lapse: HashMap<String, (u32, Option<(u32, String, u32)>, Option<u32>)> = HashMap::new();
    let mut lapse_seen: u32 = 0;
    let mut doubts = Doubts::default();
    let idle = num("--exit-after", 900u64);
    let mut last = Instant::now();
    // the setup again every hour (real time: the relays' day is real time), so a node joining
    // later finds the pool even after its first announcements were dropped
    let every = Duration::from_secs(num("--reannounce", crate::config::var("BITAID_REANNOUNCE").ok().and_then(|v| v.parse().ok()).unwrap_or(3600u64)));
    let mut announced = Instant::now();
    loop {
        if ready_at.is_empty() && protected_pending.is_empty() && last.elapsed() > secs(idle) {
            return 0;
        }
        if announced.elapsed() >= every {
            announced = Instant::now();
            m.reannounce(&mut n);
        }
        let tip = n.tip();
        let dead: Vec<String> = deadlock_at
            .iter()
            .filter(|(_, h)| tip >= **h)
            .map(|(c, _)| c.clone())
            .collect();
        for c in dead {
            deadlock_at.remove(&c);
            n.log(&format!(
                "case {}: no party re-rolled the hung tier; the deadlock stands (refund path)",
                crate::pre(&c, 8)
            ));
            n.send_case(&c, &[], Msg::Deadlock { case_id: c.clone() }, false);
        }
        // a tier lapses when the replay finds it lapsed (its draw never anchored, a seat unstaked
        // with no offer left, or a panel never paid) and its escalation window has closed with no
        // tier above it opened, or when its escalation proves late (this member took it up before it
        // had the ruling it appeals); looked at once a block
        let lapsed: Vec<String> = if tip != lapse_seen {
            lapse_seen = tip;
            let grace = 2 * crate::checkpoint_blocks() + 2;
            let lapsed = lapse
                .iter()
                .filter(|(c, (k, _, _))| esc.get(*c).is_some_and(|x| x.0 == *k))
                .filter(|(c, (k, _, _))| {
                    let (Some(a), Some(r)) = (alerts.get(*c), rosters.get(*c)) else { return false };
                    match arb::Replay::build(&n.history, a, r, &n.rpc).and_then(|rp| rp.tiers.get(k).map(|t| t.lapsed_at)) {
                        // the tier is open: whether an appeal of it was late no longer matters
                        Some(l) => l.is_some_and(|l| tip >= l + a.template.dispute_blocks + grace),
                        None => {
                            let Some((_, by, h)) = esc.get(*c) else { return false };
                            let who = if a.caller == *by || r.seats.contains(by) { by.as_str() } else { "" };
                            doubts.over(arb::late(&n.history, &n.rpc, a, *k, *h), c, *k, who, tip)
                        }
                    }
                })
                .map(|(c, _)| c.clone())
                .collect();
            for c in doubts.to_read(tip) {
                n.fetch_case(&c, tip, true);
            }
            lapsed
        } else {
            vec![]
        };
        for c in lapsed {
            let (_, prev, consent) = lapse.remove(&c).unwrap();
            match prev {
                Some(p) => esc.insert(c.clone(), p),
                None => esc.remove(&c),
            };
            if verdicts.contains_key(&c) {
                n.log(&format!(
                    "case {}: the escalation lapsed and no tier above it opened; the last verdict stands",
                    crate::pre(&c, 8)
                ));
                ready_at.insert(c.clone(), 0);
            } else if let Some(h) = consent {
                // the ballots had settled it: deemed consent comes back, at the height it had
                n.log(&format!(
                    "case {}: the escalation lapsed and no tier above it opened; the ballots stand (block {h})",
                    crate::pre(&c, 8)
                ));
                ready_at.insert(c.clone(), h);
            } else {
                n.log(&format!("case {}: the escalation lapsed and no tier above it opened; the deadlock stands (refund path)", crate::pre(&c, 8)));
            }
        }
        let tip_r = n.tip();
        let stale: Vec<String> = reserved_at
            .iter()
            .filter(|(c, h)| !cosigned.contains(*c) && tip_r > **h + RELEASE_BLOCKS)
            .map(|(c, _)| c.clone())
            .collect();
        for c in stale {
            // judged by the chain, not by this member's own co-signature: if the funding output is
            // spent, the incident went through without this member (or the case was refunded), and
            // its nonces stay used; only an unspent funding output frees them. A chain backend that
            // cannot be asked decides nothing this round.
            let Some(a) = alerts.get(&c) else { continue };
            match n.rpc.utxo_state(&a.funding) {
                Err(_) => continue,
                Ok(None) => {
                    reserved_at.remove(&c);
                    n.log(&format!("case {}: incident not co-signed here, but its funding is spent; its nonces stay used", crate::pre(&c, 8)));
                    continue;
                }
                Ok(Some(_)) => {}
            }
            reserved_at.remove(&c);
            if let Some(ix) = assigned.remove(&c) {
                for j in ix {
                    if taken.get(&j) == Some(&c) {
                        taken.remove(&j);
                    }
                }
            }
            released.insert(c.clone());
            n.log(&format!("case {}: no incident co-signed in {RELEASE_BLOCKS} blocks; its nonces go back to the batch", crate::pre(&c, 8)));
        }
        draws.answer(&mut n, &okey, &m.view.identities(), false);
        // the unsigned-case exit (§3.6): this member's list of who came in time, for the log, once its
        // window has closed; then what the log makes of the case
        for c in stalls.open_cases() {
            let Some(a) = alerts.get(&c) else { continue };
            let me = n.me();
            if let Some(mine) = accept_witnesses.get(&(c.clone(), 0)).and_then(|x| x.get(&me)).filter(|_| !intake_sent.contains(&c)) {
                let raws = accepted_raw.get(&c);
                let mut l: Vec<(String, String, String)> = mine
                    .iter()
                    .filter_map(|w| Some((w, raws?.get(w)?)))
                    .filter(|(w, x)| {
                        let staked = case::open_signed_accept(a, w, x).is_some_and(|i| arb::accept_stake(a, &i, |op| n.rpc.output(op)).is_some());
                        if !staked {
                            n.log(&format!("case {}: accept of {} not listed: it does not put its bond at stake", crate::pre(&c, 8), crate::pre(w, 8)));
                        }
                        staked
                    })
                    .map(|(w, x)| (w.clone(), signed_accept_hash(x), b64(x)))
                    .collect();
                l.sort();
                l.truncate(stall_live::MAX_ACCEPTS);
                let raw = l.iter().map(|x| x.2.clone()).collect();
                let accepts = l.into_iter().map(|x| (x.0, x.1)).collect();
                intake_sent.insert(c.clone());
                n.send_case(&c, &[], Msg::IntakeList { case_id: c.clone(), accepts, raw }, false);
            }
            if let Some(why) = stalls.look(a, &n.history, &n.rpc, &m.view.identities(), &|f, t| n.knows_log(f, t)) {
                n.log(&format!("case {}: {why}", crate::pre(&c, 8)));
            }
            if stalls.wants_log(&c) && last_fetch.get(&c) != Some(&tip_r) {
                last_fetch.insert(c.clone(), tip_r);
                n.fetch_case(&c, tip_r, true);
            }
            if gaps_read.insert(c.clone(), tip_r) != Some(tip_r) {
                fill_gaps(&mut n, a, tip_r);
            }
            adopt_unsigned(&n, &alerts, &mut rosters, &c);
        }
        // a panel's ruling on such a case is final: nothing is attested, since no payout was signed
        // beforehand, but what the ruling owes the arbitrators and takes from them is co-signed as always
        for c in stalls.ruled() {
            if done.contains(&c) || !stalls.ruling(&c).is_some_and(|x| x.record.row == stall_live::Row::Panel) {
                continue;
            }
            let (Some(a), Some(r)) = (alerts.get(&c), rosters.get(&c)) else { continue };
            let list = arb_due(&n, a, r);
            n.log(&format!("case {}: a panel ruled on a case nobody signed; {} co-signature(s) due besides its payout", crate::pre(&c, 8), list.len()));
            due_arb.insert(c.clone(), list);
            due_arb_at.insert(c.clone(), n.tip());
            ruled_at.entry(c.clone()).or_insert(n.tip());
            done.insert(c);
        }
        // Publish each member's signed AcceptWitness list for set_version 0 at its local
        // joining-window close (Addendum 2 #2), so callers can embed them before issuing Roster v0.
        let due_witness: Vec<(String, Instant, Option<Instant>, Duration)> = alerts
            .iter()
            .filter(|(cid, _)| {
                !cosigned.contains(*cid)
                    && !done.contains(*cid)
                    && !witness_published.contains(&((*cid).clone(), 0))
            })
            .filter_map(|(cid, a)| {
                let seen = accept_seen_at.get(cid);
                let (stretch, slack, window_cutoff, first_acc) = local_join_window(
                    a,
                    join_window,
                    alert_seen_at.get(cid).copied(),
                    loc_req_seen_at.get(cid).copied(),
                    seen,
                );
                let fa = first_acc?;
                // Reserving nonces announces the caller's early close. Keep the two
                // receipt cuts in one signed packet, even on a stretched window.
                let local_close = if !a.template.seat_classes.is_empty() && assigned.contains_key(cid) {
                    (fa + stretch).min(Instant::now())
                } else {
                    fa + stretch
                };
                if Instant::now() >= local_close {
                    Some((cid.clone(), local_close, window_cutoff, slack))
                } else {
                    None
                }
            })
            .collect();
        for (cid, local_close, window_cutoff, slack) in due_witness {
            let Some(a) = alerts.get(&cid) else { continue };
            let empty_acc = HashMap::new();
            let empty_seen = HashMap::new();
            let acc = accepted.get(&cid).unwrap_or(&empty_acc);
            let seen_map = accept_seen_at.get(&cid).unwrap_or(&empty_seen);
            let mut effective_rel = seat_releases.get(&cid).cloned().unwrap_or_default();
            if let Some(fs) = seat_faults.get(&cid) {
                effective_rel.extend(fs.iter().cloned());
            }
            publish_local_accept_witness(
                &mut n,
                &okey,
                a,
                &cid,
                0,
                local_close,
                window_cutoff,
                slack,
                acc,
                seen_map,
                &effective_rel,
                &accepted,
                &cosigned,
                &done,
                &ruled_at,
                &due_arb,
                TAKE_BLOCKS,
                &mut witness_published,
                &mut accept_witnesses,
                &mut accept_witness_raw,
            );
        }
        // the attending vote closes when every seat's reveal is anchored, or when the reveal window
        // ends with seats still silent (they count as no agreement: settle::decide takes 80% of the
        // seats); the dispute window runs from that block. All of it is read from anchored messages
        // and the incident's block, so every member closes the same vote at the same height
        let voting: Vec<String> = first_reveal
            .keys()
            .filter(|c| !ready_at.contains_key(*c) && !done.contains(*c) && !esc.contains_key(*c))
            .cloned()
            .collect();
        for c in voting {
            let (Some(a), Some(r)) = (alerts.get(&c), rosters.get(&c)) else { continue };
            let mine: Vec<&wire::Envelope> = n.history.iter().filter(|e| e.msg.case_id() == Some(c.as_str())).collect();
            let Some(v) = arb::attending_vote(&mine, a, r, &n.rpc) else { continue };
            let Some(f) = v.close else { continue };
            let h = f + a.template.dispute_blocks;
            n.log(&format!(
                "case {}: the attending vote closed at block {f} with {} of {} ballots; deemed consent at block {h} unless escalated",
                crate::pre(&c, 8),
                v.ballots.len(),
                r.seats.len()
            ));
            reveals.insert(c.clone(), v.ballots.into_iter().collect());
            ready_at.insert(c.clone(), h);
            first_reveal.remove(&c);
        }
        // deemed consent: every seat revealed and the dispute window has passed; each member reads
        // the outcome from the ballots itself and releases its own share
        // not while an escalation of the case waits here to be judged: links reorder messages, and
        // one that came before the commitment of the tier it appeals may be the reason the verdict
        // is not final (lagged run, 2026-11-15: a member attested a verdict the others saw appealed)
        // Nor while an appeal of it is held until a block anchors it, and not until the anchors of the
        // window's last blocks have had time to be listed: an appeal counts from its anchor (§7), and
        // a checkpoint's list can reach a member some blocks after the checkpoint itself
        let held: std::collections::HashSet<String> = deferred
            .iter()
            .filter_map(|(_, e, _)| match &e.msg {
                Msg::Escalate { case_id, .. } => Some(case_id.clone()),
                _ => None,
            })
            .collect();
        // an appeal still waiting for its anchor holds the case only as long as an unexplained anchor
        // may: anyone can send one that is never anchored in time, or one after another, and an
        // appeal anchored after the window counts for nothing anyway (review finding: a stream of
        // unanchored escalations held a case from finality for good)
        let parked_esc = n.parked_cases("escalate");
        let grace = 2 * crate::checkpoint_blocks() + 2;
        // before a case is attested over anchors this member cannot account for, or over a tier
        // record on the chain it holds no log for, it reads the case's log from the archive: a
        // member whose links dropped (the tablet in the 2026-11-22 public run) otherwise attests the
        // verdict below an appeal it never received. Once read, what the archive also lacks no
        // longer holds the case (anyone may anchor a root, or record a tier, that stands for nothing)
        let ripe: Vec<(String, u32)> = ready_at
            .iter()
            .filter(|(c, h)| tip >= **h + grace && !held.contains(*c))
            .map(|(c, h)| (c.clone(), *h))
            .collect();
        // a case escalated and waiting for its tier, with a tier record on the chain that this member
        // holds no commitment for: its links dropped the tier's messages, so it reads the case's
        // log from the archive (else it would never see the tier end, and never attest)
        let waiting: Vec<String> = esc.keys().filter(|c| !ready_at.contains_key(*c)).cloned().collect();
        for c in waiting {
            if n.unread_tier_records(&c, last_fetch.get(&c).copied()) > 0 && last_fetch.get(&c) != Some(&tip) {
                last_fetch.insert(c.clone(), tip);
                n.fetch_case(&c, tip, true);
            }
        }
        // (a case whose log was just read waits a round, so that what it brought is handled first)
        let mut just_read: std::collections::HashSet<String> = Default::default();
        for (c, h) in ripe {
            let unknown = n.unexplained_anchors(h.saturating_sub(64), h) > 0
                || n.missing_listed(h.saturating_sub(64), h) > 0
                || n.unread_tier_records(&c, last_fetch.get(&c).copied()) > 0;
            if unknown && last_fetch.get(&c) != Some(&tip) {
                last_fetch.insert(c.clone(), tip);
                if n.fetch_case(&c, tip, true) + n.fill_gaps(h.saturating_sub(64), h) > 0 {
                    just_read.insert(c.clone());
                }
            }
        }
        let due: Vec<String> = ready_at
            .iter()
            .filter(|(c, h)| {
                tip >= **h + grace && !held.contains(*c) && !just_read.contains(*c) && (!parked_esc.contains(*c) || tip >= **h + 4 * grace)
            })
            .filter(|(c, h)| {
                // every anchor up to the window's close accounted for. One nobody can account for
                // (anyone may anchor a root that lists nothing) holds the case four times the grace
                // and no longer
                let unknown = n.unexplained_anchors(h.saturating_sub(64), **h) + n.missing_listed(h.saturating_sub(64), **h);
                // and only once the archive has been asked since the window closed
                let asked = last_fetch.get(*c).copied();
                let read = asked.is_some_and(|at| at >= **h + grace);
                (unknown == 0 || (tip >= **h + 4 * grace && read)) && n.unread_tier_records(c, asked) == 0
            })
            .map(|(c, _)| c.clone())
            .collect();
        for c in due {
            ready_at.remove(&c);
            // only a case whose incident this member co-signed, with its nonces still reserved, is
            // attested (review N1: a released case must never reach this point)
            if !cosigned.contains(&c) || !assigned.contains_key(&c) {
                n.log(&format!("case {}: no co-signed incident with reserved nonces; nothing to attest", crate::pre(&c, 8)));
                continue;
            }
            let (Some(a), Some(r)) = (alerts.get(&c), rosters.get(&c)) else { continue };
            // an arbitrated case settles on its last tier's verdict; otherwise on the ballots
            let mut ruled = verdicts.contains_key(&c);
            let mut ballots: Vec<Ballot> = match verdicts.get(&c) {
                Some(v) => vec![v.clone()],
                None => reveals.get(&c).map(|m| m.values().cloned().collect()).unwrap_or_default(),
            };
            // an arbitrated case: the ruling attested is the one this member's replay of the whole
            // record (log and chain) finds, not only what it followed live — a member that missed or
            // misjudged a step along the way still attests what the record shows
            let rp_opt = if esc.contains_key(&c) || verdicts.contains_key(&c) {
                arb::Replay::build(&n.history, a, r, &n.rpc)
            } else {
                None
            };
            if let Some((ft, v)) = rp_opt.as_ref().and_then(|rp| rp.final_ruling()) {
                if verdicts.get(&c).map(arb::verdict_key) != Some(arb::verdict_key(&v)) {
                    n.log(&format!(
                        "case {}: the record's final ruling is tier {ft}'s {}; attesting that",
                        crate::pre(&c, 8),
                        verdict_classes(&v)
                    ));
                }
                ballots = vec![v];
                ruled = true;
            }
            if !ballots.is_empty() {
                if let Some(rp) = rp_opt.as_ref() {
                    ballots = ballots.into_iter().map(|b| rp.resolve_ballot(&b)).collect();
                } else {
                    let mine: Vec<&wire::Envelope> = n
                        .history
                        .iter()
                        .filter(|e| e.msg.case_id() == Some(c.as_str()))
                        .collect();
                    let cat = arb::clip_catalog_with_rpc(&mine, a, r, &n.rpc);
                    ballots = ballots
                        .into_iter()
                        .map(|b| arb::resolve_ballot_or_clear(&b, &cat))
                        .collect();
                }
            }
            let fb_seed = arb::fallback_draw_seed(&n.history, a, r, &n.rpc, rp_opt.as_ref());
            let seed_ref = fb_seed.as_ref().map(|(h, id)| (h.as_str(), id.as_str()));
            // a panel's ruling settles by the panel rules (a misuse ruling seizes); ballots by §9
            let decision = if ruled && ballots.len() == 1 {
                crate::settle::decide_panel_with_seed(
                    r.seats.len(),
                    a.template.pots,
                    &a.template,
                    &ballots[0],
                    seed_ref,
                )
            } else if !ruled && ballots.is_empty() && cancelled.contains_key(&c) {
                // Caller cancelled after seating (§11.5, PR #50) and no one escalated within
                // dispute_blocks: split arrival bounty (pot[2]) equally among non-released seats.
                let rel = seat_releases.get(&c);
                let eligible: Vec<usize> = r
                    .seats
                    .iter()
                    .enumerate()
                    .filter(|(_, pk)| !rel.is_some_and(|rs| rs.contains(*pk)))
                    .map(|(i, _)| i)
                    .collect();
                crate::settle::decide_cancel_with_seed(
                    r.seats.len(),
                    a.template.pots,
                    &eligible,
                    seed_ref,
                )
            } else {
                // the window closed and no one paid a panel: an unpaid dissent is dropped (§9)
                crate::settle::decide_unpaid_dissent_with_seed(
                    r.seats.len(),
                    a.template.pots,
                    &a.template,
                    &ballots,
                    seed_ref,
                )
            };
            match decision {
                Decision::Settled(ends) => {
                    let has_protected = ends
                        .iter()
                        .any(|e| e.kind == bitaid_core::endings::EndingKind::Protected);
                    let plans: Vec<case::ProtectedChildPlan> = if has_protected {
                        let parties = case::terms(a, r).parties;
                        let exact = if ruled && ballots.len() == 1 {
                            crate::settle::exact_panel_outputs(
                                r.seats.len(),
                                a.template.pots,
                                &a.template,
                                &parties,
                                &ballots[0],
                            )
                        } else {
                            crate::settle::exact_unpaid_dissent_outputs(
                                r.seats.len(),
                                a.template.pots,
                                &a.template,
                                &parties,
                                &ballots,
                            )
                        };
                        exact
                            .and_then(|ex| case::protected_child_plans(a, r, &ends, &ex).ok())
                            .unwrap_or_default()
                    } else {
                        vec![]
                    };
                    for e in ends {
                        if e.kind == bitaid_core::endings::EndingKind::Protected {
                            let Some(plan) = plans.iter().find(|p| p.pot == e.pot).cloned() else {
                                n.log(&format!(
                                    "case {}: refusing to attest {} \"{}\": could not build protected distribution child plan",
                                    crate::pre(&c, 8),
                                    e.pot.name(),
                                    e.label
                                ));
                                continue;
                            };
                            let pot_u8 = e.pot.index() as u8;
                            protected_cosign.insert((c.clone(), plan.child_txid), (plan.digest, pot_u8));
                            protected_pending.insert((c.clone(), pot_u8), (e.clone(), plan));
                            n.log(&format!(
                                "case {}: holding {} protected parent attestation until signed, replicated distribution child passes B.1 gate",
                                crate::pre(&c, 8),
                                e.pot.name()
                            ));
                            continue;
                        }
                        // built on the set-bound case id: it completes only this roster's payouts
                        let msg = e.message(&case::bound_id(a, r), r.set_version);
                        let index = assigned[&c][e.pot.index()] as usize;
                        match m.attest(index, &msg) {
                            Ok(share) => {
                                n.log(&format!(
                                    "attestation share for {} \"{}\"{}",
                                    e.pot.name(),
                                    e.label,
                                    if m.cfg.liar {
                                        " (lying: a different outcome)"
                                    } else {
                                        ""
                                    }
                                ));
                                n.send_case(
                                    &c,
                                    &[],
                                    Msg::AttestShare {
                                        case_id: c.clone(),
                                        pot: e.pot.index() as u8,
                                        share,
                                    },
                                    false,
                                );
                            }
                            Err(err) => {
                                n.log(&format!("refused to attest {}: {err}", e.pot.name()))
                            }
                        }
                    }
                    // an arbitrated case: replay it now, so co-signing its penalties later is immediate
                    if verdicts.contains_key(&c) {
                        let list = arb_due(&n, a, r);
                        n.log(&format!("case {}: the final ruling calls for {} co-signature(s) on forfeitures and the seizure distribution", crate::pre(&c, 8), list.len()));
                        due_arb.insert(c.clone(), list);
                        due_arb_at.insert(c.clone(), n.tip());
                    }
                    ruled_at.entry(c.clone()).or_insert(n.tip());
                    done.insert(c);
                }
                Decision::Escalate(why) => {
                    n.log(&format!("case {}: escalation needed: {why}", crate::pre(&c, 8)))
                }
            }
        }
        let prot_keys: Vec<(String, u8)> = protected_pending.keys().cloned().collect();
        for (c, pot_u8) in prot_keys {
            let Some((e, plan)) = protected_pending.get(&(c.clone(), pot_u8)).cloned() else {
                continue;
            };
            let (Some(a), Some(r)) = (alerts.get(&c), rosters.get(&c)) else {
                continue;
            };
            if !cosigned.contains(&c) || !assigned.contains_key(&c) {
                continue;
            }
            let acked: std::collections::HashSet<String> = n
                .history
                .iter()
                .filter_map(|ev| match &ev.msg {
                    Msg::ProtectedChildAck { case_id, pot, txid }
                        if *case_id == c
                            && *pot == pot_u8
                            && *txid == plan.child_txid.to_string()
                            && wire::xonly(&ev.sender)
                                .is_some_and(|pk| plan.tpl.archivists.devices.contains(&pk)) =>
                    {
                        Some(ev.sender.clone())
                    }
                    _ => None,
                })
                .collect();
            let replicated = acked.len() >= plan.tpl.archivists.threshold;
            let verified_child = n.history.iter().rev().find_map(|ev| {
                let Msg::ProtectedChild { case_id, pot, tx } = &ev.msg else {
                    return None;
                };
                if *case_id != c || *pot != pot_u8 {
                    return None;
                }
                let parsed = deserialize_hex::<Transaction>(tx).ok()?;
                if parsed.compute_txid() != plan.child_txid {
                    return None;
                }
                bitaid_core::protected::verify_child_before_parent_release(
                    &plan.tpl,
                    plan.parent_txid,
                    plan.pot_val,
                    &parsed,
                    replicated,
                    bitaid_core::outputs::PROTECTED_COLD_DELAY,
                )
                .ok()?;
                Some(parsed)
            });
            if verified_child.is_some() {
                let msg = e.message(&case::bound_id(a, r), r.set_version);
                let index = assigned[&c][e.pot.index()] as usize;
                match m.attest(index, &msg) {
                    Ok(share) => {
                        n.log(&format!(
                            "case {}: verified signed, replicated distribution child {} ({} archivist acks); attesting {} \"{}\"",
                            crate::pre(&c, 8),
                            crate::pre(&plan.child_txid.to_string(), 16),
                            acked.len(),
                            e.pot.name(),
                            e.label
                        ));
                        n.send_case(
                            &c,
                            &[],
                            Msg::AttestShare {
                                case_id: c.clone(),
                                pot: pot_u8,
                                share,
                            },
                            false,
                        );
                    }
                    Err(err) => {
                        n.log(&format!("refused to attest {}: {err}", e.pot.name()));
                    }
                }
                protected_pending.remove(&(c, pot_u8));
            } else if last_prot_fetch.get(&c).is_none_or(|t| t.elapsed() > secs(5)) {
                last_prot_fetch.insert(c.clone(), Instant::now());
                n.fetch_case(&c, tip, true);
            }
        }
        // deferred messages whose time has come go back in the mailbox
        let now_i = Instant::now();
        let (back, keep): (Vec<_>, Vec<_>) = deferred.drain(..).partition(|x: &(Instant, wire::Envelope, crate::nostr::Event)| x.0 <= now_i);
        deferred = keep;
        // bounded: only messages of a case with a checked alert are deferred at all (a funded case
        // costs money, a fresh key does not), each case holds at most MAX_DEFERRED_CASE, and past
        // MAX_DEFERRED the case holding the most loses its oldest first
        deferred.retain(|x| {
            x.1.msg
                .case_id()
                .is_some_and(|c| alerts.contains_key(c) || c == arb::registry_case())
        });
        let mut per: HashMap<String, usize> = HashMap::new();
        for x in deferred.iter() {
            *per.entry(x.1.msg.case_id().unwrap_or_default().to_string()).or_default() += 1;
        }
        let mut cap = MAX_DEFERRED_CASE;
        while per.values().map(|v| (*v).min(cap)).sum::<usize>() > MAX_DEFERRED && cap > 1 {
            cap = cap * 9 / 10;
        }
        if per.values().any(|v| *v > cap) {
            // newest kept: count each case's entries from the end
            let mut seen: HashMap<String, usize> = HashMap::new();
            let mut keepv = vec![true; deferred.len()];
            for (i, x) in deferred.iter().enumerate().rev() {
                let k = seen.entry(x.1.msg.case_id().unwrap_or_default().to_string()).or_default();
                *k += 1;
                keepv[i] = *k <= cap;
            }
            let mut i = 0;
            deferred.retain(|_| {
                i += 1;
                keepv[i - 1]
            });
        }
        for (_, env, e) in back {
            n.defer(env, e);
        }
        let Some((env, ev)) = n.wait(Duration::from_millis(500), |env, e| Some((env.clone(), e.clone())))
        else {
            continue;
        };
        // a caller asks which committee the chain draws for its escrow: every member says what it reads
        if matches!(env.msg, Msg::StallDraw { .. }) {
            draws.ask(&n, &env, &okey);
            continue;
        }
        // (the date is the sender's to choose: one from the future would never grow old, and what waits here
        // for an hour would wait for good)
        let sent_at = if ev.created_at > crate::nostr::now() + crate::gossip::FUTURE_SECS { 0 } else { ev.created_at };
        // a message whose prerequisites this member does not hold yet (the escalation it belongs to,
        // the panel, a commitment not yet confirmed) goes back in the mailbox for 10 s, for up to an
        // hour (stretched with the blocks), instead of being dropped: what arrived out of order is
        // judged once the record behind it is in
        macro_rules! later {
            () => {{
                if crate::nostr::now().saturating_sub(sent_at) < crate::slow(3600) {
                    deferred.push((
                        Instant::now() + Duration::from_secs(10),
                        env.clone(),
                        ev.clone(),
                    ));
                }
                continue;
            }};
        }
        last = Instant::now();
        let s = env.sender.clone();
        match &env.msg {
            Msg::Alert { .. } => match Alerted::check(&s, &env.msg, chain_view(&n.rpc), &opid) {
                Ok(a) => {
                    let rc = crate::relock::RelockChain::from_history(&n.history, &n.rpc, &okey);
                    if rc.is_frozen(&a.funding) {
                        n.log(&format!(
                            "alert {} ignored: funding output is frozen (re-lock or withdrawal)",
                            crate::pre(&a.case_hex, 8)
                        ));
                        continue;
                    }
                    alert_seen_at.entry(a.case_hex.clone()).or_insert_with(Instant::now);
                    n.log(&format!(
                        "alert {} in cell {} checked",
                        crate::pre(&a.case_hex, 8),
                        a.cell
                    ));
                    n.keep_under(&a.case_hex, &a.oracle_key, &a.caller);
                    stalls.open(&a);
                    alerts.insert(a.case_hex.clone(), a);
                }
                Err(e) => n.log(&format!("alert ignored: {e}")),
            },
            Msg::NonceRequest { case_id, indices } => {
                let Some(a) = alerts.get(case_id) else {
                    n.log(&format!(
                        "nonce request for {} from {} ignored: unknown case",
                        crate::pre(case_id, 8),
                        crate::pre(&s, 8)
                    ));
                    continue;
                };
                if a.caller != s {
                    n.log(&format!(
                        "nonce request for {} from {} ignored: not its caller ({})",
                        crate::pre(case_id, 8),
                        crate::pre(&s, 8),
                        crate::pre(&a.caller, 8)
                    ));
                    continue;
                }
                if indices.len() != 3 {
                    n.log(&format!(
                        "nonce request for {} ignored: {} indices (expected 3)",
                        crate::pre(case_id, 8),
                        indices.len()
                    ));
                    continue;
                }
                if released.contains(case_id) {
                    n.log(&format!(
                        "nonce request for {} ignored: case already released",
                        crate::pre(case_id, 8)
                    ));
                    continue;
                }
                // already reserved for this case: the same request is answered again (the first
                // answer may have come after the caller stopped waiting); other indices are not
                if let Some(mine) = assigned.get(case_id) {
                    if mine == indices {
                        let nonces = indices.iter().map(|j| point_hex(&m.batch.r[*j as usize])).collect();
                        n.send_case(
                            case_id,
                            std::slice::from_ref(&s),
                            Msg::NonceAssignment { case_id: case_id.clone(), member: me, indices: indices.clone(), nonces },
                            false,
                        );
                    }
                    continue;
                }
                // nonces are reserved for a case someone accepted, not for any alert: alerts cost
                // nothing, so reserving on an alert alone would let anyone drain the batch (finding 13)
                // ... by a responder whose bond is live and covers the case (review N8), and for a
                // funding output no other case holds reservations on
                let floor = case::exposure_bond(a, crate::sats(BOND_FLOOR));
                let seen_accepts = accepted.get(case_id).map(|m| m.len()).unwrap_or(0);
                let bonded = accepted.get(case_id).is_some_and(|m| {
                    m.values().any(|acc| {
                        acc.bond
                            .parse::<OutPoint>()
                            .ok()
                            .and_then(|op| n.rpc.utxo(&op))
                            .is_some_and(|u| u.value.to_sat() >= floor)
                    })
                });
                if !bonded {
                    n.log(&format!(
                        "nonce request for {} deferred: no bonded acceptance yet ({seen_accepts} accept(s) seen)",
                        crate::pre(case_id, 8)
                    ));
                    later!();
                }
                let reused = assigned
                    .keys()
                    .any(|other| other != case_id && alerts.get(other).is_some_and(|o| o.funding == a.funding));
                if reused {
                    n.log(&format!("nonces for {} refused: its funding output already backs another case", crate::pre(&case_id, 8)));
                    continue;
                }
                if crate::relock::RelockChain::from_history(&n.history, &n.rpc, &okey).is_frozen(&a.funding) {
                    n.log(&format!("nonces for {} refused: its funding output is frozen for withdrawal/re-lock", crate::pre(&case_id, 8)));
                    continue;
                }
                // the funding output must stay locked well past the case: a caller whose wallet-alone
                // fallback is near could race the incident with it (review finding: fallback heights)
                if a.fallback_height < n.rpc.height() + funding_margin() {
                    n.log(&format!(
                        "alert {}: its funding fallback (block {}) is too near; no nonces reserved",
                        crate::pre(&case_id, 8),
                        a.fallback_height
                    ));
                    continue;
                }
                // reserve only indices this member has not given to another case
                let free = indices.iter().all(|j| {
                    (*j as usize) < m.batch.r.len()
                        && taken.get(j).map(|c| c == case_id).unwrap_or(true)
                });
                if !free {
                    n.log(&format!(
                        "nonce indices {indices:?} already reserved; refused"
                    ));
                    continue;
                }
                for j in indices {
                    taken.insert(*j, case_id.clone());
                }
                assigned.insert(case_id.clone(), indices.clone());
                reserved_at.insert(case_id.clone(), n.tip());
                let nonces = indices
                    .iter()
                    .map(|j| point_hex(&m.batch.r[*j as usize]))
                    .collect();
                n.send_case(
                    case_id,
                    std::slice::from_ref(&s),
                    Msg::NonceAssignment {
                        case_id: case_id.clone(),
                        member: me,
                        indices: indices.clone(),
                        nonces,
                    },
                    false,
                );
                n.log(&format!(
                    "nonces {indices:?} reserved for {}",
                    crate::pre(&case_id, 8)
                ));
            }
            Msg::LocationRequest { case_id, .. } => {
                loc_req_seen_at
                    .entry(case_id.clone())
                    .or_insert_with(Instant::now);
            }
            Msg::Accept {
                case_id,
                claimed_eta_secs,
                ..
            } => {
                // Opt-in 2FA (Spec B.4, PR #62): check BEFORE first-wins deduplication so malware
                // cannot pre-empt a responder's tapped Accept with an unsigned one.
                let tip_h = n.tip();
                if let Err(reason) = crate::twofa::verify_envelope(&n.history, &env, tip_h) {
                    n.log(&format!(
                        "accept from {} for {} ignored: {reason}",
                        crate::pre(&s, 8),
                        crate::pre(case_id, 8)
                    ));
                    continue;
                }
                // a responder's first Accept stands, as the replay reads it (review N3)
                let ck_acc = n.case_keys.get(case_id).copied();
                let raw_ev = event_raw_bytes(case_id, ck_acc, &ev);
                let id = if alerts.get(case_id).is_some_and(|a| a.stall.is_some() || !a.template.seat_classes.is_empty()) {
                    if raw_ev.is_empty() { continue; }
                    signed_accept_hash(&raw_ev)
                } else {
                    ev.id.clone()
                };
                if let Some(info) = case::AcceptInfo::from_event(&env.msg, &id) {
                    accepted.entry(case_id.clone()).or_default().entry(s.clone()).or_insert(info);
                    if !raw_ev.is_empty() {
                        accepted_raw.entry(case_id.clone()).or_default().entry(s.clone()).or_insert(raw_ev);
                    }
                }
                accepted_meta
                    .entry(case_id.clone())
                    .or_default()
                    .entry(s.clone())
                    .or_insert((env.height, *claimed_eta_secs));
                accept_seen_at
                    .entry(case_id.clone())
                    .or_default()
                    .entry(s.clone())
                    .or_insert_with(Instant::now);
            }
            Msg::AcceptWitness {
                case_id,
                set_version,
                witnessed,
                ..
            } => {
                if m.view.identities().contains(&s) {
                    accept_witnesses
                        .entry((case_id.clone(), *set_version))
                        .or_default()
                        .entry(s.clone())
                        .or_insert_with(|| witnessed.iter().cloned().collect());
                    let raw_ev = event_raw_bytes(case_id, None, &ev);
                    if !raw_ev.is_empty() {
                        accept_witness_raw
                            .entry((case_id.clone(), *set_version))
                            .or_default()
                            .entry(s.clone())
                            .or_insert(raw_ev);
                    }
                }
            }
            Msg::RosterOmission {
                case_id,
                set_version,
                reissue,
                missing_witnesses,
                ..
            } => {
                let pool_ids = m.view.identities();
                if pool_ids.contains(&s) {
                    let raw_ev = event_raw_bytes(case_id, None, &ev);
                    if !raw_ev.is_empty() {
                        let dig = hex::encode(case::roster_omission_digest(&raw_ev));
                        known_omissions
                            .entry((case_id.clone(), *set_version, *reissue))
                            .or_default()
                            .insert(dig);
                    }
                    cache_verified_witness_list(
                        case_id,
                        *set_version,
                        &pool_ids,
                        missing_witnesses,
                        &mut accept_witnesses,
                        &mut accept_witness_raw,
                    );
                }
            }
            Msg::UploadKey { case_id, .. } => {
                if let Some((a, r)) = alerts.get(case_id).zip(rosters.get(case_id)) {
                    take_case_key(&mut n, a, r, &env);
                }
            }
            Msg::SigNonces {
                case_id,
                set_version,
                ..
            } => {
                let ck_acc = n.case_keys.get(case_id).copied();
                let raw_ev = event_raw_bytes(case_id, ck_acc, &ev);
                if !raw_ev.is_empty() {
                    sig_nonces_seen
                        .entry((case_id.clone(), *set_version, s.clone()))
                        .or_insert(raw_ev);
                }
            }
            Msg::SigPartials {
                case_id,
                set_version,
                ..
            } => {
                let ck_acc = n.case_keys.get(case_id).copied();
                let raw_ev = event_raw_bytes(case_id, ck_acc, &ev);
                if !raw_ev.is_empty() {
                    sig_partials_seen
                        .entry((case_id.clone(), *set_version, s.clone()))
                        .or_insert(raw_ev);
                }
            }
            Msg::Release { case_id, at_height, .. } => {
                let rel_h = (*at_height).max(env.height);
                let acc_opt = accepted_meta.get(case_id).and_then(|m| m.get(&s)).copied();
                if crate::seat_rank::release_is_timely_at(acc_opt, roster_at.get(case_id).copied(), rel_h) {
                    seat_releases
                        .entry(case_id.clone())
                        .or_default()
                        .insert(s.clone());
                }
            }
            Msg::OnScene {
                case_id,
                lat,
                lon,
                accuracy_m,
                ..
            } => {
                if rosters.get(case_id).is_some_and(|r| r.seats.contains(&s))
                    && lat.is_finite()
                    && lon.is_finite()
                    && accuracy_m.is_finite()
                    && *accuracy_m >= 0.0
                {
                    on_scene
                        .entry(case_id.clone())
                        .or_default()
                        .entry(s.clone())
                        .and_modify(|h| *h = (*h).min(env.height))
                        .or_insert(env.height);
                    // Anti-gaming (§11.5): if a caller Cancel arrived before this anchored
                    // OnScene propagated, and the seat was already on scene at or before the
                    // cancel height, revoke the cancel and open the ballot window instead.
                    if let Some(&cancel_h) = cancelled.get(case_id) {
                        if env.height <= cancel_h && !done.contains(case_id) && !esc.contains_key(case_id) {
                            cancelled.remove(case_id);
                            ready_at.remove(case_id);
                            first_reveal.entry(case_id.clone()).or_insert(n.tip());
                            n.log(&format!(
                                "case {}: seat {} anchored OnScene at block {} <= cancel {cancel_h}; converting cancel to resolution (§11.5)",
                                crate::pre(case_id, 8),
                                crate::pre(&s, 8),
                                env.height
                            ));
                        }
                    }
                }
            }
            Msg::RelockRequest { .. }
            | Msg::Relocked { .. }
            | Msg::WithdrawalRequest { .. }
            | Msg::WithdrawalAuth { .. } => {
                due_arb.clear();
                later_due.clear();
            }
            Msg::Resolve { case_id, .. } => {
                let valid = alerts.get(case_id).is_some_and(|a| a.caller == s)
                    || rosters.get(case_id).is_some_and(|r| r.seats.contains(&s));
                if valid && !done.contains(case_id) {
                    first_reveal.entry(case_id.clone()).or_insert(n.tip());
                }
            }
            Msg::Cancel { case_id, at_height, .. } => {
                if let Some(a) = alerts.get(case_id) {
                    if a.caller == s && !done.contains(case_id) && !esc.contains_key(case_id) {
                        let ch = (*at_height).max(env.height).max(n.tip());
                        let seat_arrived = on_scene
                            .get(case_id)
                            .is_some_and(|m| m.values().any(|&oh| oh <= ch));
                        if seat_arrived {
                            first_reveal.entry(case_id.clone()).or_insert(n.tip());
                            n.log(&format!(
                                "case {}: caller Cancel at height {ch} after seat on scene treated as resolution (§11.5)",
                                crate::pre(case_id, 8)
                            ));
                        } else {
                            cancelled.entry(case_id.clone()).or_insert(ch);
                            if cosigned.contains(case_id) {
                                ready_at
                                    .entry(case_id.clone())
                                    .or_insert(ch + a.template.dispute_blocks);
                            }
                            n.log(&format!(
                                "case {}: caller cancelled at height {ch}; attestation at block {} unless escalated",
                                crate::pre(case_id, 8),
                                ch + a.template.dispute_blocks
                            ));
                        }
                    }
                }
            }
            Msg::Announce { role, .. } if role == "archivist" => {
                archivists_known.insert(s.clone());
            }
            Msg::Roster {
                case_id,
                dropped_releases,
                ..
            } => {
                let (Some(a), Some(r)) = (alerts.get(case_id), Rostered::from_msg(&env.msg)) else {
                    continue;
                };
                if a.caller != s {
                    continue;
                }
                if stalls.ruling(case_id).is_some() || stalls.unsigned(case_id).is_some() {
                    n.log(&format!("roster for {} refused: its deadline passed unsigned", crate::pre(case_id, 8)));
                    continue;
                }
                // Verify any self-contained BIP340-signed Msg::Release proofs attached to the
                // replacement roster so gossip reordering can never stall pre-confirmation replacement.
                for proof in dropped_releases {
                    if let Some(raw) = wire::unb64(proof) {
                        if let Ok(rel_env) = wire::verify(&raw) {
                            if let Msg::Release {
                                case_id: cc,
                                at_height,
                                ..
                            } = rel_env.msg
                            {
                                if cc == *case_id {
                                    let rel_h = at_height.max(rel_env.height);
                                    let acc_opt = accepted_meta
                                        .get(case_id)
                                        .and_then(|m| m.get(&rel_env.sender))
                                        .copied();
                                    if crate::seat_rank::release_is_timely_at(
                                        acc_opt,
                                        roster_at.get(case_id).copied(),
                                        rel_h,
                                    ) {
                                        seat_releases
                                            .entry(case_id.clone())
                                            .or_default()
                                            .insert(rel_env.sender);
                                    }
                                }
                            }
                        }
                    }
                }
                // links reorder messages (over Tor, a roster and its replacement can arrive either
                // way round): a version older than held is refused; for the same set_version,
                // allow only pre-cosign re-issues up to MAX_OMISSION_REISSUES with strictly
                // higher reissue.
                if r.reissue > case::MAX_OMISSION_REISSUES {
                    n.log(&format!(
                        "roster v{} reissue {} for {} refused: exceeds max {}",
                        r.set_version,
                        r.reissue,
                        crate::pre(&case_id, 8),
                        case::MAX_OMISSION_REISSUES
                    ));
                    continue;
                }
                if let Some(h) = rosters.get(case_id) {
                    if h.set_version > r.set_version {
                        continue;
                    }
                    if h.set_version == r.set_version
                        && (cosigned.contains(case_id) || r.reissue <= h.reissue)
                    {
                        continue;
                    }
                }
                if r.set_version > 0 && !r.dropped_faults.is_empty() && rosters.get(case_id).is_none() {
                    later!();
                }
                let mut new_proven_faults: std::collections::HashSet<String> = std::collections::HashSet::new();
                if r.set_version > 0 && !r.dropped_faults.is_empty() {
                    let silent_timeout = secs(crate::slow(120));
                    let known_faults = seat_faults.get(case_id);
                    let mut fault_err = None;
                    let mut deferred_prev = false;
                    for proof in &r.dropped_faults {
                        if known_faults.is_some_and(|fs| fs.contains(proof.seat())) {
                            continue;
                        }
                        let Some(prev) = prev_rosters
                            .get(&(case_id.clone(), proof.set_version()))
                            .or_else(|| rosters.get(case_id).filter(|pr| pr.set_version == proof.set_version()))
                        else {
                            deferred_prev = true;
                            break;
                        };
                        let confirmed_at = roster_confirmed_at
                            .get(&(case_id.clone(), prev.set_version))
                            .copied();
                        let silent_ok = |seat_pk: &str| -> bool {
                            let has_n = sig_nonces_seen.contains_key(&(case_id.clone(), prev.set_version, seat_pk.to_string()));
                            let has_p = sig_partials_seen.contains_key(&(case_id.clone(), prev.set_version, seat_pk.to_string()));
                            if has_n && has_p {
                                return false;
                            }
                            confirmed_at.is_some_and(|t| t.elapsed() >= silent_timeout)
                        };
                        match case::verify_signing_fault_proof(a, prev, proof, &silent_ok) {
                            Ok(pk) => {
                                new_proven_faults.insert(pk);
                            }
                            Err(e) => {
                                fault_err = Some(e);
                                break;
                            }
                        }
                    }
                    if deferred_prev {
                        later!();
                    }
                    if let Some(e) = fault_err {
                        n.log(&format!(
                            "roster v{} reissue {} for {} refused (fault proof): {e}",
                            r.set_version,
                            r.reissue,
                            crate::pre(&case_id, 8)
                        ));
                        continue;
                    }
                }
                let roster_seen = *roster_first_seen_at
                    .entry((case_id.clone(), r.set_version))
                    .or_insert_with(Instant::now);
                // once the incident is co-signed, the set is fixed unless the prior incident tx is
                // still unconfirmed (confirmations == 0), set_version <= 3, and every removed seat
                // explicitly signed a timely Msg::Release or has a verified fault proof (§5.2, PR #48)
                let was_replacement = cosigned.contains(case_id);
                if was_replacement {
                    let prev = rosters.get(case_id);
                    let prev_unconfirmed = prev
                        .map(|pr| n.rpc.confirmations(&pr.incident_txid) == 0)
                        .unwrap_or(false);
                    let rel = seat_releases.get(case_id);
                    let prior_faults = seat_faults.get(case_id);
                    let all_non_released_kept = prev.is_some_and(|pr| {
                        pr.seats.iter().all(|seat| {
                            r.seats.contains(seat)
                                || rel.is_some_and(|rs| rs.contains(seat))
                                || new_proven_faults.contains(seat)
                                || prior_faults.is_some_and(|fs| fs.contains(seat))
                        })
                    });
                    let changed = prev.is_some_and(|pr| r.seats != pr.seats);
                    if prev_unconfirmed && r.set_version <= 3 && changed && !all_non_released_kept && dropped_releases.is_empty() && r.dropped_faults.is_empty() {
                        // Backstop for callers without attached proofs: park briefly in case Release is in flight
                        later!();
                    }
                    let safe_replacement =
                        prev_unconfirmed && r.set_version <= 3 && all_non_released_kept && changed;
                    if !safe_replacement {
                        n.log(&format!(
                            "roster v{} for {} refused: the incident is already co-signed (prior unconfirmed {}, version ok {}, seats changed {}, every dropped seat released/faulted {}; {} release proof(s), {} fault proof(s), {} release(s) known)",
                            r.set_version,
                            crate::pre(&case_id, 8),
                            prev_unconfirmed,
                            r.set_version <= 3,
                            changed,
                            all_non_released_kept,
                            dropped_releases.len(),
                            r.dropped_faults.len(),
                            rel.map(|x| x.len()).unwrap_or(0)
                        ));
                        continue;
                    }
                    n.log(&format!(
                        "roster v{} for {} accepted as pre-confirmation replacement",
                        r.set_version,
                        crate::pre(&case_id, 8)
                    ));
                }
                // the case's archivists convene its review and hold its seizure output: each must be
                // an archivist the log knows, never a key the caller made up (review finding 12)
                let known = |k: &String| archivists_known.contains(k);
                if r.archivists.is_empty() || !r.archivists.iter().all(known) {
                    if r.archivists.iter().all(known) {
                        n.log(&format!("roster v{} for {} refused: no archivists", r.set_version, crate::pre(&case_id, 8)));
                        continue;
                    }
                    later!();
                }
                let empty = HashMap::new();
                let acc = accepted.get(case_id).unwrap_or(&empty);
                if r.seats.iter().chain(&r.candidates).any(|x| !acc.contains_key(x)) {
                    // an acceptance not yet seen here: look again shortly
                    later!();
                }
                let rc = crate::relock::RelockChain::from_history(&n.history, &n.rpc, &okey);
                let twofa_keys = crate::twofa::active_keys_at(&n.history, n.rpc.height());
                if let Err(e) = case::check_roster(
                    a,
                    &r,
                    acc,
                    |op| {
                        if rc.is_frozen(op) {
                            return None;
                        }
                        if rc.is_relock_output(op) {
                            return n.rpc.confirmed_utxo(op).map(|x| x.0);
                        }
                        n.rpc.utxo(op)
                    },
                    n.rpc.height(),
                    case::exposure_bond(a, crate::sats(BOND_FLOOR)),
                    fallback_blocks() / 2,
                    &twofa_keys,
                ) {
                    n.log(&format!("roster v{} for {} refused: {e}", r.set_version, crate::pre(&case_id, 8)));
                    continue;
                }
                // §5.2 pool-side standing & deterministic ranking check over committed candidates (SP1 + ordinary).
                {
                    let pool_h = n.rpc.height();
                    let pool_standings = crate::seat_rank::replay_responder_standings(&n.history);
                    let pool_test_labor_pk: Option<String> = if !crate::production() {
                        arg("--test-labor-pubkey-file")
                            .and_then(|p| std::fs::read_to_string(p).ok())
                            .map(|s| s.trim().to_string())
                            .filter(|s| !s.is_empty())
                    } else {
                        None
                    };
                    let seen = accept_seen_at.get(case_id);
                    let (_stretch, slack, window_cutoff, _) = local_join_window(
                        a,
                        join_window,
                        alert_seen_at.get(case_id).copied(),
                        loc_req_seen_at.get(case_id).copied(),
                        seen,
                    );

                    let mut effective_rel: std::collections::HashSet<String> = seat_releases
                        .get(case_id)
                        .cloned()
                        .unwrap_or_default();
                    if let Some(fs) = seat_faults.get(case_id) {
                        effective_rel.extend(fs.iter().cloned());
                    }
                    effective_rel.extend(new_proven_faults.iter().cloned());

                    let pool_ids = m.view.identities();
                    let pool_n = pool_ids.len();
                    let empty_seen = HashMap::new();
                    let seen_map = seen.unwrap_or(&empty_seen);
                    let local_witnessed = publish_local_accept_witness(
                        &mut n,
                        &okey,
                        a,
                        case_id,
                        r.set_version,
                        roster_seen,
                        window_cutoff,
                        slack,
                        acc,
                        seen_map,
                        &effective_rel,
                        &accepted,
                        &cosigned,
                        &done,
                        &ruled_at,
                        &due_arb,
                        TAKE_BLOCKS,
                        &mut witness_published,
                        &mut accept_witnesses,
                        &mut accept_witness_raw,
                    );
                    let embedded_witnesses = match case::parse_embedded_witness_lists(
                        case_id,
                        r.set_version,
                        &pool_ids,
                        &r.witness_lists,
                    ) {
                        Ok(em) => {
                            cache_verified_witness_list(
                                case_id,
                                r.set_version,
                                &pool_ids,
                                &r.witness_lists,
                                &mut accept_witnesses,
                                &mut accept_witness_raw,
                            );
                            em
                        }
                        Err(e) => {
                            n.log(&format!(
                                "roster v{} reissue {} for {} refused: {e}",
                                r.set_version,
                                r.reissue,
                                crate::pre(&case_id, 8)
                            ));
                            continue;
                        }
                    };
                    let majority = pool_n / 2 + 1;
                    let empty_witnesses: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
                    let wmap = accept_witnesses
                        .get(&(case_id.clone(), r.set_version))
                        .unwrap_or(&empty_witnesses);
                    let mut union_members: std::collections::HashSet<&str> = embedded_witnesses
                        .keys()
                        .map(String::as_str)
                        .collect();
                    for mp in wmap.keys() {
                        if pool_ids.contains(mp) {
                            union_members.insert(mp.as_str());
                        }
                    }
                    let any_omitted = local_witnessed.iter().any(|pk| !r.candidates.contains(pk))
                        || wmap.values().any(|ws| ws.iter().any(|pk| !r.candidates.contains(pk)))
                        || embedded_witnesses.values().any(|ws| ws.iter().any(|pk| !r.candidates.contains(pk)));
                    if any_omitted && union_members.len() < majority && roster_seen.elapsed() < Duration::from_secs(5) {
                        later!();
                    }

                    let empty_flagged: std::collections::HashSet<String> = std::collections::HashSet::new();
                    let prev_flagged = flagged_omissions
                        .get(&(case_id.clone(), r.set_version))
                        .unwrap_or(&empty_flagged);
                    let empty_omissions: std::collections::HashSet<String> = std::collections::HashSet::new();
                    let prev_om_digs = if r.reissue > 0 {
                        known_omissions
                            .get(&(case_id.clone(), r.set_version, r.reissue - 1))
                            .unwrap_or(&empty_omissions)
                    } else {
                        &empty_omissions
                    };
                    let tip_h = n.tip();
                    let min_bond_sats = case::exposure_bond(a, crate::sats(BOND_FLOOR));
                    let fall_margin = fallback_blocks() / 2;
                    let is_busy = |bond_s: &str| {
                        pool_bond_busy(
                            &n.rpc,
                            &rc,
                            &accepted,
                            &cosigned,
                            &done,
                            &ruled_at,
                            &due_arb,
                            case_id,
                            tip_h,
                            TAKE_BLOCKS,
                            bond_s,
                        )
                    };
                    let utxo_lookup = |op: &OutPoint| pool_utxo_at(&n.rpc, &rc, op);
                    let rank_ctx = case::RosterRankingCtx {
                        alerted: a,
                        roster: &r,
                        prev_roster: rosters.get(case_id),
                        accepts: acc,
                        standings: &pool_standings,
                        released: &effective_rel,
                        twofa_keys: &twofa_keys,
                        utxo: &utxo_lookup,
                        is_bond_busy: &is_busy,
                        check_height: pool_h,
                        min_bond: min_bond_sats,
                        fallback_margin: fall_margin,
                        test_labor_pk: pool_test_labor_pk.as_deref(),
                        omission_witness: Some(case::OmissionWitness {
                            direct_witnesses: wmap,
                            pool_members: &pool_ids,
                            previously_flagged: prev_flagged,
                            prev_omission_digests: prev_om_digs,
                        }),
                    };
                    // A withheld signed cut that changes priority needs a genuine
                    // correction, even when every applicant is already in the roster.
                    let mut refresh_cut = false;
                    if r.set_version == 0 && !a.template.seat_classes.is_empty() {
                        let mut union = r.witness_lists.clone();
                        if let Some(direct) = accept_witness_raw.get(&(case_id.clone(), 0)) {
                            for (pk, raw) in direct {
                                if !embedded_witnesses.contains_key(pk) {
                                    union.push(wire::b64(raw));
                                }
                            }
                        }
                        if union.len() > r.witness_lists.len() {
                            if let Ok(all) = case::bar_majority(case_id, &pool_ids, &union) {
                                refresh_cut = case::bar_majority(case_id, &pool_ids, &r.witness_lists)
                                    .map_or(true, |in_roster| in_roster != all);
                            }
                        }
                    }
                    let ranking = case::verify_roster_ranking(&rank_ctx);
                    let ranking = if refresh_cut && !matches!(&ranking, Err(case::RankingError::Omission { .. })) {
                        Err(case::RankingError::Omission {
                            missing: Vec::new(), detail: "missing signed bar cuts change priority".into(),
                        })
                    } else { ranking };
                    match ranking {
                        Err(case::RankingError::Omission { missing, detail }) => {
                            n.log(&format!(
                                "roster v{} reissue {} for {} refused: {detail}",
                                r.set_version,
                                r.reissue,
                                crate::pre(&case_id, 8)
                            ));
                            flagged_omissions
                                .entry((case_id.clone(), r.set_version))
                                .or_default()
                                .extend(missing.iter().cloned());
                            if omission_sent.insert((case_id.clone(), r.set_version, r.reissue)) {
                                let raw_map = accepted_raw.get(case_id);
                                let mut missing_accepts = Vec::new();
                                for pk in &missing {
                                    if let Some(raw) = raw_map.and_then(|rm| rm.get(pk)) {
                                        missing_accepts.push(wire::b64(raw));
                                    }
                                }
                                let mut missing_witnesses = Vec::new();
                                if let Some(wraw_map) = accept_witness_raw.get(&(case_id.clone(), r.set_version)) {
                                    let mut senders: Vec<&String> = wraw_map
                                        .keys()
                                        .filter(|k| !embedded_witnesses.contains_key(*k))
                                        .collect();
                                    senders.sort();
                                    for spk in senders {
                                        missing_witnesses.push(wire::b64(&wraw_map[spk]));
                                    }
                                }
                                let (_eid, raw_om) = n.send_case_raw(
                                    case_id,
                                    std::slice::from_ref(&a.caller),
                                    Msg::RosterOmission {
                                        case_id: case_id.clone(),
                                        set_version: r.set_version,
                                        reissue: r.reissue,
                                        roster_digest: hex::encode(case::roster_digest(a, &r)),
                                        missing,
                                        missing_accepts,
                                        missing_witnesses,
                                    },
                                );
                                let dig = hex::encode(case::roster_omission_digest(&raw_om));
                                known_omissions
                                    .entry((case_id.clone(), r.set_version, r.reissue))
                                    .or_default()
                                    .insert(dig);
                            }
                            continue;
                        }
                        Err(case::RankingError::Invalid(e)) => {
                            n.log(&format!(
                                "roster v{} reissue {} for {} refused: {e}",
                                r.set_version,
                                r.reissue,
                                crate::pre(&case_id, 8)
                            ));
                            continue;
                        }
                        Ok(ok) => {
                            if !ok.waived_omissions.is_empty() {
                                n.log(&format!(
                                    "roster v{} reissue {} for {} waived unflagged late omissions {:?} (review signal)",
                                    r.set_version,
                                    r.reissue,
                                    crate::pre(&case_id, 8),
                                    ok.waived_omissions
                                ));
                            }
                        }
                    }
                }
                // the roster must use the nonces this member reserved for the case
                let mine: Option<Vec<String>> = assigned.get(case_id).map(|v| {
                    v.iter()
                        .map(|j| point_hex(&m.batch.r[*j as usize]))
                        .collect()
                });
                let theirs: Vec<String> = r.oracle_nonces.iter().map(point_hex).collect();
                match &mine {
                    Some(m) if *m != theirs => {
                        n.log("roster ignored: oracle nonces are not the ones reserved for this case");
                        continue;
                    }
                    // this member reserved nothing for the case (the caller took the nonces of the
                    // others): it still records the roster and the case key, so it can co-sign the
                    // later steps and attest the outcome; only the incident is not its to sign.
                    // Ignoring it left the pool one honest member short whenever a liar was among
                    // those whose nonces were taken (local test, lagged links)
                    None => n.log(&format!(
                        "roster v{} for {} recorded without this member's nonces: it attests and co-signs later steps, not the incident",
                        r.set_version,
                        crate::pre(&case_id, 8)
                    )),
                    _ => {}
                }
                // a bond backs one open case at a time (resolved to canonical root op_0 across re-locks, PR #60):
                // a second pre-signed forfeiture of the same output would be void once the first is taken (review N6)
                let busy = r.seats.iter().any(|w| {
                    let Some(mine_b) = acc.get(w).map(|x| x.bond.clone()) else { return false };
                    let mine_root = OutPoint::from_str(&mine_b).ok().map(|op| rc.root_of(&op));
                    accepted.iter().any(|(other, m)| {
                        other != case_id
                            && cosigned.contains(other)
                            // open until ruled, and after that until every forfeiture the ruling
                            // calls for is taken: a forfeiture of that case spends this very output
                            // (review finding: a bond reused between a ruling and its forfeiture)
                            && (!done.contains(other)
                                || (ruled_at.get(other).is_some_and(|h| n.tip() <= h + TAKE_BLOCKS)
                                    && due_arb.get(other).is_some_and(|l| {
                                        l.iter().any(|x| n.rpc.confirmations(&x.0) == 0)
                                    })))
                            && m.values().any(|x| {
                                x.bond == mine_b
                                    || mine_root.is_some()
                                        && OutPoint::from_str(&x.bond).ok().map(|op| rc.root_of(&op)) == mine_root
                            })
                    })
                });
                if busy {
                    n.log(&format!("roster v{} for {} refused: a seat's bond already backs another open case", r.set_version, crate::pre(&case_id, 8)));
                    continue;
                }
                let pos = r.seats.len() + m.view.members.iter().position(|x| *x == me).unwrap();
                if let Some(k) = r.sealed_keys.get(pos).and_then(|k| hex::decode(k).ok()) {
                    if let Some(key) =
                        wire::unseal(&n.keys, &wire::xonly(&s).unwrap(), case_id.as_bytes(), &k)
                    {
                        // (with the exit the seats give the key too, and a wrong one here costs nothing)
                        if let Some(k) = <[u8; 32]>::try_from(key.as_slice()).ok().filter(|_| a.stall.is_some()) {
                            n.offer_case_key(case_id, &a.caller, k);
                        } else {
                            n.add_case_key(case_id, key);
                        }
                    }
                }
                commits.remove(case_id);
                reveals.remove(case_id);
                // tell the seats: they sign only a set a threshold of members has confirmed
                let ack = Msg::RosterAck {
                    case_id: case_id.clone(),
                    set_version: r.set_version,
                    reissue: r.reissue,
                    bound: hex::encode(case::roster_ack_id(a, &r)),
                };
                if !new_proven_faults.is_empty() {
                    seat_faults
                        .entry(case_id.clone())
                        .or_default()
                        .extend(new_proven_faults);
                }
                if was_replacement {
                    cosigned.remove(case_id);
                }
                let seats = r.seats.clone();
                roster_at.insert(case_id.clone(), n.rpc.height());
                roster_confirmed_at.insert((case_id.clone(), r.set_version), Instant::now());
                prev_rosters.insert((case_id.clone(), r.set_version), r.clone());
                take_logged_keys(&mut n, a, &r);
                rosters.insert(case_id.clone(), r);
                n.send_case(case_id, &seats, ack, false);
            }
            Msg::CosignRequest {
                case_id,
                session,
                tx,
                input,
                door,
            } => {
                // the certificate that a case ended unsigned (§10.7): only this member's own finding, put
                // on record before its share leaves
                if door == pool::UNSIGNED {
                    let Some(found) = stalls.unsigned(case_id) else {
                        n.log(&format!("no certificate for {}: this member's record does not find it unsigned", crate::pre(case_id, 8)));
                        continue;
                    };
                    let d = match stall_live::certify(&terminal, found) {
                        Ok(d) => d,
                        Err(e) => {
                            n.log(&format!("no certificate for {}: {e}", crate::pre(case_id, 8)));
                            continue;
                        }
                    };
                    let key = (case_id.clone(), *session);
                    let commitment = match (digests.get(&key), session_commits.get(&key)) {
                        (Some(prev), Some(c)) if *prev == d => c.clone(),
                        (Some(_), _) => continue,
                        _ => {
                            let (nonces, c) = m.commit();
                            digests.insert(key.clone(), d);
                            session_commits.insert(key.clone(), c.clone());
                            sessions.insert(key, nonces);
                            n.log(&format!("certifying that nobody signed {} for the caller", crate::pre(case_id, 8)));
                            c
                        }
                    };
                    n.send_case(case_id, std::slice::from_ref(&s), Msg::PoolCommit { case_id: case_id.clone(), session: *session, member: me, commitment }, false);
                    continue;
                }
                let preferred_door = door == "preferred";
                if !door.is_empty() && !preferred_door {
                    continue;
                }
                if preferred_door && m.preferred_key.is_none() {
                    n.log("preferred-door co-signature refused: this member holds no preferred share");
                    continue;
                }
                if *case_id == arb::registry_case() {
                    if preferred_door {
                        continue; // no two-door registry outputs
                    }
                    let Ok(t) = deserialize_hex::<Transaction>(tx) else {
                        continue;
                    };
                    if *input != 0 || crate::ledger::record_of(&t).is_some() {
                        n.log("bond exit co-signature refused: invalid input or unexpected OP_RETURN");
                        continue;
                    }
                    let key = (case_id.clone(), *session);
                    let d = if let Some((d, _)) = approved
                        .get(&(case_id.clone(), t.compute_txid(), *input, 0))
                        .filter(|x| n.tip() <= x.1 + REUSE_BLOCKS)
                    {
                        *d
                    } else {
                        let old_op_opt = t.input.first().map(|i| i.previous_output);
                        let txid = t.compute_txid();
                        if let Some((req_h, wkind)) = old_op_opt
                            .and_then(|op| crate::withdraw::find_matching_request(&n.history, &op, &txid))
                        {
                            if n.rpc.height() < req_h
                                || n.unexplained_anchors(req_h.saturating_sub(16), req_h) > 0
                            {
                                n.fill_gaps(req_h.saturating_sub(16), req_h);
                                n.log(&format!(
                                    "withdrawal co-sign deferred until block {req_h} replays cleanly"
                                ));
                                later!();
                            }
                            if wkind == crate::wire::WithdrawKind::Funding
                                && assigned.keys().any(|c| {
                                    !released.contains(c)
                                        && alerts.get(c).is_some_and(|a| Some(a.funding) == old_op_opt)
                                })
                            {
                                n.log("withdrawal co-signature refused: live nonce reservations exist for funding output");
                                continue;
                            }
                            match crate::withdraw::verify_withdrawal_cosign(
                                &n.history,
                                &n.rpc,
                                &t,
                                &okey,
                                &exit_store.relocked,
                                1,
                            ) {
                                Ok((d, auth_msg)) => {
                                    let op = t.input[0].previous_output;
                                    if let Err(why) = exit_store.record_withdraw(op, txid) {
                                        n.log(&format!(
                                            "withdrawal co-signature refused (exit store): {why}"
                                        ));
                                        continue;
                                    }
                                    n.send_case(case_id, &[], auth_msg, false);
                                    n.log(&format!(
                                        "co-signing {wkind:?} withdrawal {op} -> {txid}"
                                    ));
                                    d
                                }
                                Err(why) => {
                                    n.log(&format!("withdrawal co-signature refused: {why}"));
                                    continue;
                                }
                            }
                        } else {
                            let req_h = old_op_opt.and_then(|oop| {
                                n.history.iter().rev().find_map(|e| match &e.msg {
                                    Msg::RelockRequest { case_id: rc_id, old_op, .. }
                                        if *rc_id == *case_id
                                            && OutPoint::from_str(old_op).ok() == Some(oop) =>
                                    {
                                        Some(e.height)
                                    }
                                    _ => None,
                                })
                            });
                            if let Some(rh) = req_h {
                                if n.rpc.height() < rh
                                    || n.unexplained_anchors(rh.saturating_sub(16), rh) > 0
                                {
                                    n.fill_gaps(rh.saturating_sub(16), rh);
                                    n.log(&format!(
                                        "re-lock co-sign deferred until block {rh} replays cleanly"
                                    ));
                                    later!();
                                }
                            }
                            match crate::relock::verify_relock_cosign_with_preferred(
                                &n.history,
                                &n.rpc,
                                &t,
                                &okey,
                                &exit_store.relocked,
                                n.rpc.height() + fallback_blocks() / 2,
                                m.view.preferred_hex().as_deref(),
                            ) {
                                Ok((d, relocked_msg)) => {
                                    let old_op = t.input[0].previous_output;
                                    if exit_store.withdrawn.contains_key(&old_op) {
                                        n.log("re-lock co-signature refused: oracle already authorized withdrawal for old_op");
                                        continue;
                                    }
                                    if let Err(why) =
                                        exit_store.record_relock(old_op, t.compute_txid())
                                    {
                                        n.log(&format!(
                                            "re-lock co-signature refused (exit store): {why}"
                                        ));
                                        continue;
                                    }
                                    n.send_case(case_id, &[], relocked_msg, false);
                                    n.log(&format!(
                                        "co-signing bond re-lock {} -> {}",
                                        old_op,
                                        OutPoint::new(t.compute_txid(), 0)
                                    ));
                                    d
                                }
                                Err(why) => {
                                    n.log(&format!("re-lock co-signature refused: {why}"));
                                    continue;
                                }
                            }
                        }
                    };
                    approved.insert((case_id.clone(), t.compute_txid(), *input, 0), (d, n.tip()));
                    if let Some(prev) = digests.get(&key) {
                        if *prev != d {
                            n.log("co-signature refused: this session is already for another transaction");
                            continue;
                        }
                        if let Some(commitment) = session_commits.get(&key).cloned() {
                            n.send_case(
                                case_id,
                                std::slice::from_ref(&s),
                                Msg::PoolCommit { case_id: case_id.clone(), session: *session, member: me, commitment },
                                false,
                            );
                        }
                        continue;
                    }
                    digests.insert(key.clone(), d);
                    let (nonces, commitment) = m.commit();
                    session_commits.insert(key, commitment.clone());
                    sessions.insert((case_id.clone(), *session), nonces);
                    n.send_case(
                        case_id,
                        std::slice::from_ref(&s),
                        Msg::PoolCommit {
                            case_id: case_id.clone(),
                            session: *session,
                            member: me,
                            commitment,
                        },
                        false,
                    );
                    continue;
                }
                // the stall exit (§3.6): only the one transaction this member's own record comes to, and
                // only once a majority found the deadline passed
                // (a panel's own payments and forfeitures spend other outputs, and are checked below)
                let spends_a = |a: &Alerted| deserialize_hex::<Transaction>(tx).is_ok_and(|t| t.input.iter().any(|i| i.previous_output == a.funding));
                if let Some((a, x)) = alerts.get(case_id).filter(|a| spends_a(a)).zip(stalls.ruling(case_id)) {
                    let id = x.tx.compute_txid();
                    if *input != 0 || deserialize_hex::<Transaction>(tx).ok().map(|t| t.compute_txid()) != Some(id) {
                        n.log(&format!("co-signature refused for {}: not the stall payout its record comes to", crate::pre(case_id, 8)));
                        continue;
                    }
                    if exit_store.withdrawn.contains_key(&a.funding) {
                        n.log("stall co-signature refused: this funding output's withdrawal was authorized");
                        continue;
                    }
                    if let Err(e) = stall_live::authorize(&terminal, a, stall_live::terminal_of(x)) {
                        n.log(&format!("stall co-signature refused: {e}"));
                        continue;
                    }
                    let d = stall_live::door_digest(a, &x.tx, preferred_door);
                    let key = (case_id.clone(), *session);
                    let commitment = match (digests.get(&key), session_commits.get(&key)) {
                        (Some(prev), Some(c)) if *prev == d => c.clone(),
                        (Some(_), _) => {
                            n.log("co-signature refused: this session is already for another transaction");
                            continue;
                        }
                        _ => {
                            let Some((nonces, c)) = m.commit_door(preferred_door) else { continue };
                            digests.insert(key.clone(), d);
                            if preferred_door {
                                preferred_sessions.insert(key.clone());
                            }
                            session_commits.insert(key.clone(), c.clone());
                            sessions.insert(key, nonces);
                            n.log(&format!("co-signing the stall payout of {} ({} door)", crate::pre(case_id, 8), if preferred_door { "preferred" } else { "fallback" }));
                            c
                        }
                    };
                    n.send_case(case_id, std::slice::from_ref(&s), Msg::PoolCommit { case_id: case_id.clone(), session: *session, member: me, commitment }, false);
                    continue;
                }
                let (Some(a), Some(r)) = (alerts.get(case_id), rosters.get(case_id)) else {
                    continue;
                };
                let Ok(t) = deserialize_hex::<Transaction>(tx) else {
                    continue;
                };
                let is_incident = a.caller == s
                    && *input == 0
                    && t.compute_txid() == case::incident_tx(a, r).compute_txid()
                    && t.compute_txid() == r.incident_txid;
                // an incident record is the pool's word that a case exists (ledger `INCIDENT`): it is
                // signed only on the incident itself, never on any other transaction, whatever else
                // that transaction would be due
                if !is_incident
                    && crate::ledger::record_of(&t).is_some_and(|p| p.get(4) == Some(&crate::ledger::KIND_INCIDENT))
                {
                    n.log(&format!("co-signature refused for {}: the transaction carries an incident record and is not the incident", crate::pre(&case_id, 8)));
                    continue;
                }
                if is_incident && (released.contains(case_id) || !assigned.contains_key(case_id)) {
                    n.log(&format!("incident of {} not co-signed: its nonces were released", crate::pre(&case_id, 8)));
                    continue;
                }
                if is_incident && !cosigned.contains(case_id) {
                    // checked again now, not only when the roster came: a bond spent, frozen by re-lock,
                    // or a fallback come near since then would leave pots no bond answers for
                    let tip = n.rpc.height();
                    let empty = HashMap::new();
                    let rc = crate::relock::RelockChain::from_history(&n.history, &n.rpc, &okey);
                    let again = (!rc.is_frozen(&a.funding))
                        .then_some(())
                        .ok_or_else(|| "the funding output is frozen for withdrawal or re-lock".to_string())
                        .and_then(|_| {
                            let check_h = roster_at.get(case_id).copied().unwrap_or(tip).min(tip);
                            let twofa_keys = crate::twofa::active_keys_at(&n.history, check_h);
                            case::check_roster(
                                a,
                                r,
                                accepted.get(case_id).unwrap_or(&empty),
                                |op| {
                                    if rc.is_frozen(op) {
                                        return None;
                                    }
                                    if rc.is_relock_output(op) {
                                        return n.rpc.confirmed_utxo(op).map(|x| x.0);
                                    }
                                    n.rpc.utxo(op)
                                },
                                check_h,
                                case::exposure_bond(a, crate::sats(BOND_FLOOR)),
                                fallback_blocks() / 2,
                                &twofa_keys,
                            )
                        })
                    .and_then(|_| {
                        // the bonds' fallbacks, against the chain now
                        let acc = accepted.get(case_id).unwrap_or(&empty);
                        r.seats
                            .iter()
                            .all(|x| acc.get(x).is_some_and(|ac| ac.bond_fallback >= tip + fallback_blocks() / 2))
                            .then_some(())
                            .ok_or_else(|| "a seat's bond fallback has come too near".to_string())
                    })
                    .and_then(|_| {
                        (a.fallback_height >= tip + funding_margin())
                            .then_some(())
                            .ok_or_else(|| format!("the funding fallback (block {}) is too near", a.fallback_height))
                    });
                    if let Err(e) = again {
                        n.log(&format!("incident of {} not co-signed: {e}", crate::pre(&case_id, 8)));
                        continue;
                    }
                    // every seat has pre-signed its loser-pays forfeiture (§9) before the pots exist
                    // (with the unsigned-case exit the accept carries it, and the committee that will hold what is
                    // seized must be the one the chain drew)
                    if a.stall.is_some() {
                        if let Err(e) = stall_live::check_a(&n.history, &n.rpc, a, &m.view.identities()) {
                            n.log(&format!("incident of {} not co-signed: {e}", crate::pre(&case_id, 8)));
                            continue;
                        }
                    }
                    let seizure = arb::case_seizure(a, Some(r)).map(|t| t.0.script_pubkey());
                    let fee = arb::loser_fee(a);
                    let acc_map = accepted.get(case_id).cloned().unwrap_or_default();
                    let missing: Vec<String> = r
                        .seats
                        .iter()
                        .filter(|w| {
                            let ok = (|| {
                                let acc = acc_map.get(*w)?;
                                let op: OutPoint = acc.bond.parse().ok()?;
                                if rc.is_frozen(&op) {
                                    return None;
                                }
                                let u = if rc.is_relock_output(&op) {
                                    n.rpc.confirmed_utxo(&op)?.0
                                } else {
                                    n.rpc.utxo(&op)?
                                };
                                let value = u.value.to_sat();
                                let pol = wire::bond_policy_from_fields(
                                    &acc.bond_scoped,
                                    &acc.bond_scoped_keys,
                                    acc.bond_scoped_threshold,
                                )?;
                                let b = arb::Bond::with_policy(
                                    op,
                                    value,
                                    pol,
                                    wire::xonly(&acc.bond_cold)?,
                                    acc.bond_fallback,
                                    bitcoin::ScriptBuf::from_hex(&acc.payout_spk).ok()?,
                                );
                                let case_oracle = wire::xonly(&a.oracle_key)?;
                                if u.script_pubkey != b.tree(&case_oracle).script_pubkey() {
                                    return None;
                                }
                                if a.stall.is_some() {
                                    return arb::accept_stake(a, acc, |_| Some((value, u.script_pubkey.clone()))).map(|_| ());
                                }
                                let ds = arb::attendee_forfeit_digests_for_case(a, &b, &case_oracle, fee, seizure.as_ref()?);
                                n.history.iter().rev().find_map(|e| match &e.msg {
                                    Msg::Forfeits { case_id: cc, tier: 0, sigs, .. }
                                        if cc == case_id && e.sender == **w && sigs.len() == ds.len() =>
                                    {
                                        ds.iter()
                                            .zip(sigs)
                                            .all(|(d, sg)| b.verify_forfeit_sig(d, sg))
                                            .then_some(())
                                    }
                                    _ => None,
                                })
                            })();
                            ok.is_none()
                        })
                        .cloned()
                        .collect();
                    if !missing.is_empty() {
                        n.log(&format!(
                            "incident of {}: {} seat(s) without a valid loser-pays forfeiture yet",
                            crate::pre(&case_id, 8),
                            missing.len()
                        ));
                        later!();
                    }
                }
                let d = if is_incident {
                    // the template's incident transaction for this roster, whose roster this member
                    // checked; from now on the roster cannot be replaced
                    if a.stall.is_some() {
                        // only what the caller's side has signed, and A pays this one transaction ever (§3.6)
                        if let Err(e) = stalls.may_sign(a, &n.history, &n.rpc, &m.view.identities(), &|f, t| n.knows_log(f, t), &t.compute_txid()) {
                            n.log(&format!("incident of {} not co-signed: {e}", crate::pre(case_id, 8)));
                            continue;
                        }
                        let t = bitaid_core::stall::Terminal::Incident { txid: t.compute_txid().to_string() };
                        if let Err(e) = stall_live::authorize(&terminal, a, t) {
                            n.log(&format!("incident of {} not co-signed: {e}", crate::pre(&case_id, 8)));
                            continue;
                        }
                    }
                    cosigned.insert(case_id.clone());
                    // If caller cancelled before co-signing completed (PR #50), schedule cancel attestation now
                    if let Some(&ch) = cancelled.get(case_id) {
                        if !done.contains(case_id) && !esc.contains_key(case_id) {
                            ready_at
                                .entry(case_id.clone())
                                .or_insert(ch + a.template.dispute_blocks);
                        }
                    }
                    let tree = a.funding_tree();
                    txbuild::scriptspend_digest(
                        &t,
                        0,
                        &[txbuild::txout(a.funding_value, tree.script_pubkey())],
                        &tree.scripts[funding_leaf::ACCEPT],
                    )
                } else if let Some((d, _)) = approved
                    .get(&(case_id.clone(), t.compute_txid(), *input, u8::from(preferred_door)))
                    .filter(|x| n.tip() <= x.1 + REUSE_BLOCKS && !review_transactions.contains(&t.compute_txid()))
                {
                    // asked again in a later session (the requester retries when too few members
                    // committed in time): already checked, so answered at once — a replay over a slow
                    // link takes longer than a session waits
                    n.log(&format!("co-signing again for {} (checked before)", crate::pre(&case_id, 8)));
                    *d
                } else if let Some((d, what)) = (!done.contains(case_id))
                    .then(|| {
                        let key = (case_id.clone(), 1u32);
                        // the posting that pays is the carrier's whose draw counted: the opener's,
                        // or another party's that drew the tier when the opener did not (issue #39)
                        let opener = panel_by
                            .get(&(case_id.clone(), 1u32))
                            .or_else(|| esc.get(case_id).filter(|x| x.0 == 1).map(|x| &x.1));
                        // the seats whose stakes this member verified, from its own replay: the
                        // poster's escrow pays no seat that has put up none (§10.4)
                        let staked: Option<std::collections::HashSet<String>> = rosters.get(case_id).and_then(|r| {
                            arb::Replay::build(&n.history, a, r, &n.rpc)
                                .and_then(|rp| rp.tiers.get(&1).map(|t| t.forfeits.keys().cloned().collect()))
                        });
                        escrow_payout_due(&n, a, &t, *input, panels.get(&key), offers.get(&key), opener, staked.as_ref())
                    })
                    .flatten()
                {
                    n.log(&format!("co-signing {what} for {}", crate::pre(&case_id, 8)));
                    d
                } else if let Some((d, what)) = escrow_release_due(&n, a, &t, *input) {
                    n.log(&format!("co-signing {what} for {}", crate::pre(&case_id, 8)));
                    d
                } else if let Some((d, what)) = (!done.contains(case_id))
                    .then(|| seat_forfeit_due(&n, a, r, &t, *input, &vcommits, &fee_at, n.rpc.height()))
                    .flatten()
                {
                    // a seat that missed its commit deadline: its seat forfeiture refunds the fee
                    n.log(&format!("co-signing {what} for {}", crate::pre(&case_id, 8)));
                    d
                } else if done.contains(case_id) {
                    if let Some((d, pot_u8)) = (*input == 0)
                        .then(|| protected_cosign.get(&(case_id.clone(), t.compute_txid())).copied())
                        .flatten()
                    {
                        n.log(&format!(
                            "co-signing protected distribution child for {} (pot {})",
                            crate::pre(case_id, 8),
                            pot_u8
                        ));
                        d
                    } else {
                    // after the case is final: a forfeiture or the seizure distribution, only if this
                    // member's own replay of the log calls for exactly that transaction
                    let tip = n.tip();
                    let id = t.compute_txid();
                    let missing_from_cache = due_arb
                        .get(case_id)
                        .is_none_or(|l| !l.iter().any(|x| x.0 == id && x.1 == *input as usize))
                        && due_arb_at.get(case_id).is_none_or(|h| tip > *h);
                    if !due_arb.contains_key(case_id)
                        || due_arb_at.get(case_id).is_none_or(|h| tip > h + REUSE_BLOCKS)
                        || missing_from_cache
                    {
                        let list = arb_due(&n, a, r);
                        due_arb.insert(case_id.clone(), list);
                        due_arb_at.insert(case_id.clone(), tip);
                    }
                    match due_arb[case_id]
                        .iter()
                        .find(|x| x.0 == id && x.1 == *input as usize)
                        .cloned()
                    {
                        Some((_, _, d, what)) => {
                            n.log(&format!("co-signing {what} for {}", crate::pre(&case_id, 8)));
                            d
                        }
                        None => {
                            // a case unit's release: the case closed and the review draw passed
                            // over it (§10.2, §10.3), by this member's own replay
                            // replayed at most every few seconds per case (releases and a review's
                            // seizure come in bursts, and a replay is slow on a phone over Tor),
                            // unless the transaction asked for is not among those last found due
                            let stale = match later_due.get(case_id) {
                                None => true,
                                Some(x) => {
                                    let known = x.1.iter().any(|y| y.0 == id)
                                        || x.2.iter().any(|y| y.3.compute_txid() == id);
                                    x.1.iter().any(|y| y.0 == id) || x.0.elapsed() > secs(20) || (!known && x.0.elapsed() > secs(3))
                                }
                            };
                            if stale {
                                let rp = arb::Replay::build(&n.history, a, r, &n.rpc);
                                let rel = rp
                                    .as_ref()
                                    .map(|rp| rp.releasable(a, &n.rpc))
                                    .unwrap_or_default();
                                // after a confirmed review: the whole-unit forfeitures and their
                                // distribution
                                let rev = rp
                                    .as_ref()
                                    .map(|rp| rp.review_due(a, r))
                                    .unwrap_or_default();
                                later_due.insert(case_id.clone(), (Instant::now(), rev, rel));
                            }
                let (_, mut rev, rel) = later_due[case_id].clone();                            // the preferred door co-signs only what its own replay lists for it
                            let rev = if preferred_door {
                                arb::Replay::build(&n.history, a, r, &n.rpc)
                                    .map(|rp| rp.preferred_review_due(a, r))
                                    .unwrap_or_default()
                            } else {
                                std::mem::take(&mut rev)
                            };
                            // an entry bond answers for every reviewed case at once: nothing moves
                            // one while the record of another is still being read
                            let rev = if !rev.is_empty() && !n.reviews_unread(&a.oracle_key).is_empty() {
                                let bonds: Vec<bitcoin::Txid> = arb::Replay::build(&n.history, a, r, &n.rpc)
                                    .map(|rp| rp.entry_seizures(a, r).iter().flat_map(|x| [x.3.compute_txid(), x.5.compute_txid()]).collect())
                                    .unwrap_or_default();
                                rev.into_iter().filter(|x| !bonds.contains(&x.0)).collect()
                            } else {
                                rev
                            };
                            if let Some((_, _, d, what)) = rev
                                .iter()
                                .find(|x| x.0 == id && x.1 == *input as usize)
                                .cloned()
                            {
                                review_transactions.insert(id);
                                entry_sessions.insert((case_id.clone(), *session));
                                n.log(&format!("co-signing {what} for {}", crate::pre(&case_id, 8)));
                                d
                            } else {
                                match rel.iter().find(|x| x.3.compute_txid() == id && *input == 0) {
                                    Some((k, w, b, _, d)) => {
                                        n.log(&format!(
                                        "co-signing the release of {}'s tier-{k} unit ({} sats) for {}: the case is closed and its review let it go",
                                        crate::pre(&w, 8),
                                        b.value,
                                        crate::pre(&case_id, 8)
                                    ));
                                        *d
                                    }
                                    None => {
                                        n.log("co-signature refused: not a forfeiture, distribution or release the case calls for");
                                        continue;
                                    }
                                }
                            }
                        }
                    }
                    }
                } else {
                    n.log("co-signature refused: not the template's incident transaction");
                    continue;
                };
                let approval = (case_id.clone(), t.compute_txid(), *input, u8::from(preferred_door));
                // a session's nonces are made once: a request repeated (by anyone: requests are
                // public) gets the same commitment again, never fresh nonces that would void the
                // package the first requester builds; one for another transaction is refused
                // (review finding: echoing a request stalled every co-signature)
                let key = (case_id.clone(), *session);
                if let Some(prev) = digests.get(&key) {
                    if *prev != d {
                        n.log("co-signature refused: this session is already for another transaction");
                        continue;
                    }
                    if let Some(commitment) = session_commits.get(&key).cloned() {
                        n.send_case(
                            case_id,
                            std::slice::from_ref(&s),
                            Msg::PoolCommit { case_id: case_id.clone(), session: *session, member: me, commitment },
                            false,
                        );
                    }
                    continue;
                }
                // the preferred share signs nothing but a two-door distribution its replay lists
                if preferred_door
                    && !arb::Replay::build(&n.history, a, r, &n.rpc)
                        .is_some_and(|rp| rp.preferred_review_due(a, r).iter().any(|x| x.2 == d))
                {
                    n.log("preferred-door co-signature refused: not a two-door distribution the case calls for");
                    continue;
                }
                // cached only after the final per-door check
                approved.insert(approval, (d, n.tip()));
                digests.insert(key.clone(), d);
                let Some((nonces, commitment)) = m.commit_door(preferred_door) else {
                    continue;
                };
                if preferred_door {
                    preferred_sessions.insert(key.clone());
                }
                session_commits.insert(key, commitment.clone());
                sessions.insert((case_id.clone(), *session), nonces);
                n.send_case(
                    case_id,
                    std::slice::from_ref(&s),
                    Msg::PoolCommit {
                        case_id: case_id.clone(),
                        session: *session,
                        member: me,
                        commitment,
                    },
                    false,
                );
            }
            Msg::PoolPackage {
                case_id,
                session,
                package,
            } => {
                let (Some(_), Some(d)) = (
                    alerts.get(case_id).map(|_| ()).or_else(|| (*case_id == arb::registry_case()).then_some(())),
                    digests.get(&(case_id.clone(), *session)),
                ) else {
                    continue;
                };
                let Some(nonces) = sessions.remove(&(case_id.clone(), *session)) else {
                    continue;
                };
                // the test's staller withholds its signature in the first session it commits to
                // (the incident's), so the requester's replacement of a staller is shown; after that it
                // signs like the others: a pool that kept one member stalling for good had no member
                // to spare, and a single slow phone then failed every co-signature
                if m.cfg.stall && !stalled_once {
                    stalled_once = true;
                    n.log(&format!("stalling on co-signing session {session} (test)"));
                    continue;
                }
                let pref_session = preferred_sessions.contains(&(case_id.clone(), *session));
                // test fixture (regtest only): commit to the preferred round, then withhold the share,
                // so the preferred door fails after commitments and the fallback must carry the move
                if pref_session && flag("--withhold-preferred") && n.rpc.is_regtest() {
                    n.log(&format!("withholding my preferred share on session {session} after committing (test)"));
                    continue;
                }
                if entry_sessions.remove(&(case_id.clone(), *session)) {
                    // A late credit between the request and round two changes the holding spend.
                    let (Some(a), Some(r)) = (alerts.get(case_id), rosters.get(case_id)) else { continue };
                    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else { continue };
                    let due = if pref_session { rp.preferred_review_due(a,r) } else { rp.review_due(a,r) };
                    if !due.iter().any(|x| x.2 == *d) { continue; }
                }
                match m.sign_door(pref_session, package, &nonces, d) {
                    Ok(share) => {
                        n.send_case(
                            case_id,
                            std::slice::from_ref(&s),
                            Msg::PoolSigShare {
                                case_id: case_id.clone(),
                                session: *session,
                                member: me,
                                share,
                            },
                            false,
                        );
                        n.log(&format!(
                            "co-signed for {} (session {session})",
                            crate::pre(&case_id, 8)
                        ));
                    }
                    Err(why) => n.log(&format!("session {session}: {why}")),
                }
            }
            // review stages are checked by replay when the pool is asked to co-sign what they decide,
            // not followed message by message (§10.3)
            Msg::Escalate { tier, .. }
            | Msg::SeatOffer { tier, .. }
            | Msg::Reseated { tier, .. }
                if arb::is_review(*tier) => {}
            Msg::Escalate { case_id, tier, .. } => {
                adopt_unsigned(&n, &alerts, &mut rosters, case_id);
                let (Some(a), Some(r)) = (alerts.get(case_id), rosters.get(case_id)) else {
                    if alerts.get(case_id).is_some_and(|a| a.stall.is_some()) {
                        later!(); // the certificate is not read here yet
                    }
                    continue;
                };
                let cur = esc.get(case_id).map(|x| x.0).unwrap_or(0);
                let party = a.caller == s || r.seats.contains(&s);
                // one that came after the window opens nothing, whoever sent it, and holds nothing up:
                // taken for an appeal it cancelled the payout and waited for a panel that never comes
                if [cur, cur + 1].contains(tier) && !done.contains(case_id) && {
                    let l = arb::late(&n.history, &n.rpc, a, *tier, env.height);
                    let tip = n.rpc.height();
                    l == arb::Late::Sure
                        || l == arb::Late::AsRead && !doubts.running(case_id, *tier, if party { &s } else { "" }, tip) && {
                            // (what the archive brings is in the record as soon as it is read)
                            if doubts.fresh(case_id, tip) {
                                n.fetch_case(case_id, tip, true);
                            }
                            arb::late(&n.history, &n.rpc, a, *tier, env.height) != arb::Late::No
                        }
                } {
                    if party {
                        n.log(&format!("case {}: escalation to tier {tier} by {} ignored: it came after the window closed", crate::pre(&case_id, 8), crate::pre(&s, 8)));
                    }
                    continue;
                }
                // only the next tier, by a bonded party to the case or by a dissenting arbitrator of the
                // tier below buying the re-roll itself (§10.4), as this member's replay of the log finds
                let challenger = !party
                    && arb::Replay::build(&n.history, a, r, &n.rpc)
                        .and_then(|rp| rp.tiers.get(tier).map(|t| t.escalator == s && t.challenger))
                        .unwrap_or(false);
                // (below tier 1 there is no tier to dissent from: a stranger's holds nothing)
                if *tier == cur + 1 && *tier >= 2 && !party && !challenger && !done.contains(case_id) {
                    // perhaps a dissenter's re-roll whose tier below this member cannot yet see whole
                    // (its commitment still unconfirmed, or a message still on its way after a dropped
                    // link): looked at again every 10 s for an hour before it is ignored
                    let age = crate::nostr::now().saturating_sub(sent_at);
                    if age < crate::slow(3600) {
                        deferred.push((Instant::now() + Duration::from_secs(10), env.clone(), ev.clone()));
                    } else {
                        n.log(&format!("case {}: escalation to tier {tier} by {} ignored: neither a party nor a dissenter of the tier below", crate::pre(&case_id, 8), crate::pre(&s, 8)));
                    }
                    continue;
                }
                // a further appeal of a tier already opened: its sender may carry the tier, publishing
                // the draw if the opener does not (review finding: a winner opened the appeal and
                // stalled it). Its lapse clock starts again for the newcomer
                if *tier == cur && cur >= 1 && !done.contains(case_id) {
                    // tier 1: a party whose own posting for the case is on the chain (issue #39)
                    let ok = if cur == 1 {
                        let parties: Vec<&str> =
                            std::iter::once(a.caller.as_str()).chain(r.seats.iter().map(|x| x.as_str())).collect();
                        wire::xonly(&a.oracle_key)
                            .is_some_and(|o| arb::tier1_posters(&n.rpc, &o, case_id, &parties, None).contains(&s))
                    } else {
                        party
                            || arb::Replay::build(&n.history, a, r, &n.rpc).is_some_and(|rp| arb::may_appeal(&rp, *tier, &s))
                    };
                    // the tier's draw block runs from its earliest anchored appeal, whichever reached
                    // this member first
                    if ok && cur >= 2 && esc.get(case_id).is_some_and(|x| env.height < x.2) {
                        esc.insert(case_id.clone(), (*tier, s.clone(), env.height));
                    }
                    if ok && carriers.entry((case_id.clone(), *tier)).or_default().insert(s.clone()) {
                        n.log(&format!("case {}: {} may carry tier {tier} too", crate::pre(&case_id, 8), crate::pre(&s, 8)));
                    }
                    continue;
                }
                if *tier != cur + 1 || !(party || challenger) || done.contains(case_id) {
                    continue;
                }
                carriers.entry((case_id.clone(), *tier)).or_default().insert(s.clone());
                if challenger {
                    n.log(&format!(
                        "case {}: a dissenter of the tier below opens tier {tier}",
                        crate::pre(&case_id, 8)
                    ));
                }
                // an escalation whose panel is never seated lapses, and the verdict below stands
                lapse.insert(
                    case_id.clone(),
                    (
                        *tier,
                        esc.get(case_id).cloned(),
                        ready_at.get(case_id).copied(),
                    ),
                );
                // the height the draw must come after: the escalator's, as its signed envelope states
                // it. No member's own clock or arrival time enters (a phone that took the escalation up
                // late, or whose clock differs, rejected fair draws); an escalator that understates its
                // height gains nothing, since the draw must also come after every listed offer, and the
                // offering arbitrators state their own heights
                let h0 = env.height;
                // a fresh escalation whose draw block already exists is refused: its escalator could
                // have chosen it knowing the hash (an escalation replayed from the log is old and exempt)
                // (judged by this member's chain when it first sees it, never by the sender's stated
                // time, which it could backdate; a pool member never replays escalations from before
                // its own start, its keys living only as long as it runs)
                // tier 1 is opened on the chain (§10.6): by the party whose posting for the case came
                // first, at the height the market took the case up. Until the chain shows that, the
                // message is only a pointer, looked at again; what its sender states of its own
                // height decides nothing
                let h0 = if *tier == 1 {
                    let oracle = wire::xonly(&a.oracle_key);
                    let parties: Vec<&str> =
                        std::iter::once(a.caller.as_str()).chain(r.seats.iter().map(|x| x.as_str())).collect();
                    match oracle.and_then(|o| arb::tier1_opening(&n.rpc, &o, case_id, &parties)) {
                        Some((who, h)) if who == s => h,
                        Some(_) => {
                            // another party that posted too may carry tier 1, publishing the draw if
                            // the opener does not (Specification issue #39)
                            let posted = oracle
                                .map(|o| arb::tier1_posters(&n.rpc, &o, case_id, &parties, None).contains(&s))
                                .unwrap_or(false);
                            if posted && carriers.entry((case_id.clone(), 1)).or_default().insert(s.clone()) {
                                n.log(&format!("case {}: {} may carry tier 1 too", crate::pre(&case_id, 8), crate::pre(&s, 8)));
                            }
                            continue;
                        }
                        None => later!(),
                    }
                } else {
                    if h0 + crate::draw_blocks() <= n.rpc.height() {
                        n.log(&format!(
                            "case {}: escalation to tier {tier} refused: it states block {h0}, its draw block is already mined",
                            crate::pre(&case_id, 8)
                        ));
                        continue;
                    }
                    h0
                };
                esc.insert(case_id.clone(), (*tier, s.clone(), h0));
                ready_at.remove(case_id);
                deadlock_at.remove(case_id);
                n.log(&format!(
                    "case {} escalated to tier {tier} by {}",
                    crate::pre(&case_id, 8),
                    crate::pre(&s, 8)
                ));
            }
            Msg::SeatOffer {
                case_id,
                tier,
                bond,
                bond_scoped,
                bond_cold,
                bond_fallback,
                bond_scoped_keys,
                bond_scoped_threshold,
                bond_value,
                payout_spk,
                ..
            } => {
                if !alerts.contains_key(case_id) {
                    continue;
                };
                if let Err(reason) = crate::twofa::verify_envelope(&n.history, &env, env.height) {
                    n.log(&format!("tier {tier} seat offer ignored: {reason}"));
                    continue;
                }
                let secp = Secp256k1::verification_only();
                let rc = crate::relock::RelockChain::from_history(&n.history, &n.rpc, &okey);
                let op_parsed = OutPoint::from_str(bond).ok();
                let ok = (|| {
                    let op = op_parsed?;
                    if rc.is_frozen(&op) {
                        return None;
                    }
                    let u = if rc.is_relock_output(&op) {
                        n.rpc.confirmed_utxo(&op)?.0
                    } else {
                        n.rpc.utxo(&op)?
                    };
                    let pol = wire::bond_policy_from_fields(
                        bond_scoped,
                        bond_scoped_keys,
                        *bond_scoped_threshold,
                    )?;
                    let t = outputs::bond_with(
                        &secp,
                        &pol,
                        &wire::xonly(bond_cold)?,
                        &wire::xonly(&okey)?,
                        *bond_fallback,
                    );
                    // and its fallback far enough ahead: a bond its cold key can sweep before the case
                    // is ruled backs nothing (review finding: fallback heights unchecked)
                    (u.script_pubkey == t.script_pubkey()
                        && u.value.to_sat() == *bond_value
                        // the entry bond's floor, as the escalator checks it: the case itself is covered
                        // by the seat's case unit (review finding D-13)
                        && u.value.to_sat() >= crate::sats(ARB_BOND_FLOOR)
                        // judged at the offer's anchored height, so every member and the escalator
                        // read it the same whenever the offer reaches them
                        && *bond_fallback >= env.height + fallback_blocks() / 2)
                    .then_some(())
                })()
                .is_some();
                // one offer per bond root per tier, the first (as the replay and the escalator count them)
                let m = offers.entry((case_id.clone(), *tier)).or_default();
                if m.contains_key(&s) {
                    continue;
                }
                let root_op = op_parsed.map(|op| rc.root_of(&op));
                let dup = m.values().any(|x| {
                    x.3 == *bond
                        || root_op.is_some()
                            && OutPoint::from_str(&x.3).ok().map(|o| rc.root_of(&o)) == root_op
                });
                m.insert(s.clone(), (ok && !dup, payout_spk.clone(), env.height, bond.clone()));
            }
            Msg::Seated {
                case_id,
                tier,
                height,
                block_hash,
                offers: listed,
                seats,
                ..
            } => {
                let Some((t, by, h0)) = esc.get(case_id).cloned() else {
                    later!();
                };
                if *tier > t {
                    later!();
                }
                // the draw from the opener, or from any party or dissenter who appealed the tier too
                if *tier != t || (by != s && !carriers.get(&(case_id.clone(), *tier)).is_some_and(|c| c.contains(&s))) {
                    continue;
                }
                // one draw counts; another of the same tier (the same seats, by the rule) adds nothing
                if panels.contains_key(&(case_id.clone(), *tier)) {
                    continue;
                }
                let seen = offers
                    .get(&(case_id.clone(), *tier))
                    .cloned()
                    .unwrap_or_default();
                let size = crate::arb::panel_size(*tier);
                // the draw must be reproducible and leave the escalator no choice: the block the
                // escalation fixed (draw_blocks() after it), and exactly the offers with valid bonds
                // stated from the escalation to two blocks before that block, none left out
                let in_window = |oh: u32| oh + 2 <= *height;
                // an arbitrator suspended for inactivity as of the opening is left out by rule
                let mut off = arb::inactive(&n.history, h0);
                // barred for missed stakes as of the opening (§10.3, issue #38)
                off.extend(arb::stake_barred(&arb::stake_events(&n.history, &n.rpc, alerts.values()), h0));
                // and so is a seat of a lower tier of the case that put up no stake (issue #1)
                if let (Some(a), Some(r)) = (alerts.get(case_id), rosters.get(case_id)) {
                    if let Some(rp) = arb::Replay::build_core(&n.history, a, r, &n.rpc) {
                        off.extend(rp.nonstakers());
                    }
                }
                let block_ok = *height == h0 + crate::draw_blocks()
                    && n.rpc.block_hash(*height).as_deref() == Some(block_hash.as_str());
                let offers_ok = listed
                    .iter()
                    .all(|o| seen.get(o).map(|x| x.0 && in_window(x.2)).unwrap_or(false))
                    && seen
                        .iter()
                        .filter(|(o, x)| x.0 && in_window(x.2) && !off.contains(*o))
                        .all(|(o, _)| listed.contains(o));
                let draw_ok =
                    crate::arb::draw(block_hash, case_id, *tier, listed, size) == *seats;
                if block_ok && offers_ok && draw_ok {
                    panels.insert((case_id.clone(), *tier), seats.clone());
                    panel_by.insert((case_id.clone(), *tier), s.clone());
                    n.log(&format!("tier {tier} panel of {} checked: block {height}, draw reproduced, bonds above twice the case value", seats.len()));
                } else {
                    // not verifiable from what this member holds yet (an offer still on its way, a
                    // block not yet seen): looked at again every 10 s for an hour, never written off at
                    // once — the record decides, not the order things arrived in
                    let age = crate::nostr::now().saturating_sub(sent_at);
                    if age < crate::slow(3600) {
                        if !retried.contains(&(case_id.clone(), *tier)) {
                            retried.insert((case_id.clone(), *tier));
                            n.log(&format!("tier {tier} panel not verifiable yet (block {block_ok}, offers {offers_ok}, draw {draw_ok}); looking again"));
                        }
                        deferred.push((Instant::now() + Duration::from_secs(10), env.clone(), ev.clone()));
                    } else {
                        n.log(&format!("tier {tier} panel rejected: block {block_ok}, offers {offers_ok}, draw {draw_ok}"));
                    }
                }
            }
            Msg::Reseated {
                case_id,
                tier,
                replaced,
                seat,
                ..
            } => {
                let (Some(a), Some(r)) = (alerts.get(case_id), rosters.get(case_id)) else {
                    continue;
                };
                // this member's replay checks the draw from the offers left and that the replaced
                // seat never committed
                let ok = arb::Replay::build(&n.history, a, r, &n.rpc)
                    .and_then(|rp| {
                        rp.tiers
                            .get(tier)
                            .map(|t| (t.forfeited.contains(replaced) || t.unstaked.contains(replaced)) && t.seats.contains(seat))
                    })
                    .unwrap_or(false);
                let key = (case_id.clone(), *tier);
                match (ok, panels.get_mut(&key)) {
                    (true, Some(list)) => {
                        if let Some(p) = list.iter().position(|x| x == replaced) {
                            list[p] = seat.clone();
                        }
                        fees_ok.remove(&key);
                        n.log(&format!(
                            "tier {tier}: {} replaced by {} (missed its stake or commit deadline; replacement drawn)",
                            crate::pre(&replaced, 8),
                            crate::pre(&seat, 8)
                        ));
                    }
                    // the panel or the forfeiture behind it not yet verifiable here: looked at again
                    _ if crate::nostr::now().saturating_sub(sent_at) < crate::slow(3600) => {
                        deferred.push((Instant::now() + Duration::from_secs(60), env.clone(), ev.clone()));
                    }
                    _ => n.log("replacement seat rejected"),
                }
            }
            Msg::FeePaid {
                case_id,
                tier,
                txid,
            } => {
                let key = (case_id.clone(), *tier);
                let (Some(seats), Some(a)) = (panels.get(&key), alerts.get(case_id)) else {
                    later!();
                };
                let fee = crate::arb::seat_fee(a.template.arb_fee, *tier);
                let seen = offers.get(&key).cloned().unwrap_or_default();
                // a seat whose offer (its payout script) this member has not read yet cannot be
                // checked: the payment is looked at again, not set aside as paying nobody (an offer
                // counts from its anchor, and its checkpoint list may reach a member late)
                if seats.iter().any(|sid| !seen.contains_key(sid)) {
                    later!();
                }
                // fees may be paid in several transactions (a replacement seat is paid on its own)
                for sid in seats.clone() {
                    let ok = seen
                        .get(&sid)
                        .and_then(|x| bitcoin::ScriptBuf::from_hex(&x.1).ok())
                        .map(|spk| n.rpc.paid_to(txid, &spk) >= fee)
                        .unwrap_or(false);
                    if ok {
                        // the seat's commit deadline runs from the block that confirmed its fee: the
                        // same height for every member, whenever it saw the payment
                        let Some(h) = n.rpc.tx_height(txid) else {
                            later!();
                        };
                        fee_at.entry((case_id.clone(), *tier, sid)).or_insert(h);
                    }
                }
                if seats
                    .iter()
                    .all(|sid| fee_at.contains_key(&(case_id.clone(), *tier, sid.clone())))
                {
                    fees_ok.insert(key);
                    lapse.remove(case_id);
                } else {
                    // not every seat's fee read as paid yet (this payment may be one of several, or
                    // the chain or an offer not yet seen here): looked at again, so that a payment
                    // read too early is not lost (public signet run, 2026-11-17: one member never
                    // saw the tier-2 fees paid and could not attest the case)
                    later!();
                }
            }
            Msg::VerdictCommit {
                case_id,
                tier,
                commitment,
                ..
            } => {
                let key = (case_id.clone(), *tier);
                if !panels.contains_key(&key) {
                    later!();
                }
                // a seat not (yet) on the panel here: a replacement whose drawing this member has
                // not read, links reordering the two; looked at again
                if !panels.get(&key).is_some_and(|p| p.contains(&s)) {
                    later!();
                }
                if let Err(reason) = crate::twofa::verify_envelope(&n.history, &env, env.height) {
                    n.log(&format!("tier {tier} verdict commit ignored: {reason}"));
                    continue;
                }
                if panels.get(&key).map(|p| p.contains(&s)).unwrap_or(false) {
                    // a commit anchored after the seat's deadline does not count: the seat is forfeit
                    // (judged by the block that anchors it, the same for every member)
                    let late = fee_at
                        .get(&(case_id.clone(), *tier, s.clone()))
                        .zip(alerts.get(case_id))
                        .is_some_and(|(h, a)| env.height >= h + a.template.commit_blocks);
                    if late {
                        n.log(&format!(
                            "tier {tier}: the commit of {} came after its deadline; not counted",
                            crate::pre(&s, 8)
                        ));
                        continue;
                    }
                    // the first commitment of a seat stands, and one already recorded for another
                    // seat of the tier is refused
                    let is_btc_msg = matches!(
                        crate::twofa::active_key_at(&n.history, &s, env.height).map(|x| x.key),
                        Some(crate::twofa::TwoFaKey::BtcMessage { .. })
                    );
                    let m = vcommits.entry(key.clone()).or_default();
                    if m.iter().any(|(w, c)| *c == *commitment && *w != s) {
                        continue;
                    }
                    if is_btc_msg {
                        if !m.contains_key(&s) {
                            let cands = btc_pool_commits
                                .entry((case_id.clone(), *tier, s.clone()))
                                .or_default();
                            if cands.len() < 8 {
                                cands.push(env.clone());
                            }
                            let lh = last_commit_h.entry(key.clone()).or_insert(0);
                            *lh = (*lh).max(env.height);
                        }
                    } else {
                        if !m.contains_key(&s) {
                            m.insert(s.clone(), commitment.clone());
                            let lh = last_commit_h.entry(key.clone()).or_insert(0);
                            *lh = (*lh).max(env.height);
                        }
                        // every seat committed: the reveal deadline runs from the block anchoring the
                        // last commitment, the same for every member whenever it arrived (§10.4; review
                        // finding: each member's own tip on arrival made them disagree)
                        if m.len() >= panels[&key].len() {
                            let h = last_commit_h.get(&key).copied().unwrap_or(env.height);
                            all_committed_at.entry(key).or_insert(h);
                        }
                    }
                }
            }
            Msg::VerdictReveal {
                case_id,
                tier,
                verdict,
                salt,
            } => {
                let key = (case_id.clone(), *tier);
                let ckey = (case_id.clone(), *tier, s.clone());
                let want = hex::encode(verdict.commitment(&h32(salt).unwrap_or_default(), &s));
                let mut ok = vcommits
                    .get(&key)
                    .and_then(|m| m.get(&s))
                    .map(|c| *c == want)
                    .unwrap_or(false);
                if !ok {
                    if let Some(cands) = btc_pool_commits.get(&ckey) {
                        for c_env in cands {
                            if let Msg::VerdictCommit { commitment, .. } = &c_env.msg {
                                if *commitment == want
                                    && crate::twofa::verify_verdict_reveal_twofa(&n.history, c_env, &env).is_ok()
                                {
                                    let m = vcommits.entry(key.clone()).or_default();
                                    if !m.iter().any(|(w, c)| *c == want && *w != s) {
                                        m.entry(s.clone()).or_insert(commitment.clone());
                                        let lh = last_commit_h.entry(key.clone()).or_insert(0);
                                        *lh = (*lh).max(c_env.height);
                                        if panels.get(&key).is_some_and(|p| m.len() >= p.len()) {
                                            let h = last_commit_h.get(&key).copied().unwrap_or(c_env.height);
                                            all_committed_at.entry(key.clone()).or_insert(h);
                                        }
                                        ok = true;
                                    }
                                    break;
                                }
                            }
                        }
                    } else if vcommits.get(&key).and_then(|m| m.get(&s)).is_none() {
                        later!();
                    }
                }
                if ok {
                    let l = vreveals.entry(key).or_default();
                    if !l.iter().any(|x| x.0 == s) {
                        l.push((s.clone(), verdict.clone()));
                    }
                }
            }
            Msg::TierCommitted {
                case_id,
                tier,
                txid,
                revealed,
                committed,
            } => {
                let key = (case_id.clone(), *tier);
                let (Some(seats), Some(rv)) =
                    (panels.get(&key).cloned(), vreveals.get(&key).cloned())
                else {
                    later!();
                };
                // only the reveals the commitment lists count (a reveal after it does not)
                let rv: Vec<(String, Ballot)> = if revealed.is_empty() {
                    rv
                } else {
                    let c: Vec<(String, Ballot)> =
                        rv.into_iter().filter(|x| revealed.contains(&x.0)).collect();
                    if c.len() != revealed.len() {
                        // a listed reveal not yet seen here
                        later!();
                    }
                    c
                };
                let deadline_passed = all_committed_at
                    .get(&key)
                    .is_some_and(|h| n.tip() >= h + alerts[case_id].template.reveal_blocks);
                if (rv.len() < seats.len() && !deadline_passed)
                    || !fees_ok.contains(&key)
                    // a tier that has been opened: links reorder, so the next tier's escalation
                    // may have arrived first, and this commitment still counts for the case
                    || esc.get(case_id).is_none_or(|x| x.0 < *tier)
                {
                    if retried.insert((case_id.clone(), tier + 10_000)) {
                        n.log(&format!(
                            "tier {tier}: not attestable yet (reveals {}/{}, fees {}); looking again",
                            rv.len(),
                            seats.len(),
                            fees_ok.contains(&key)
                        ));
                    }
                    later!();
                }
                // of a tier's commitments, the one counting the most reveals stands (the first of
                // equals), as the replay reads them
                if commit_best.get(&key).is_some_and(|b| *b >= rv.len()) {
                    continue;
                }
                let cm = crate::arb::tier_commitment_with(case_id, *tier, &seats, &rv, committed);
                if !n.rpc.has_op_return(txid, &crate::ledger::tier_record(case_id, *tier, &cm)) {
                    if retried.insert((case_id.clone(), tier + 20_000)) {
                        n.log(&format!("tier {tier} commitment not on chain yet; looking again"));
                    }
                    later!();
                }
                // the window to appeal runs from the block that confirmed the tier's commitment
                let Some(ch) = n.rpc.tx_height(txid) else {
                    later!();
                };
                let w = alerts[case_id].template.dispute_blocks;
                commit_best.insert(key.clone(), rv.len());
                let votes: Vec<Ballot> = rv.iter().map(|x| x.1.clone()).collect();
                // a tier already appealed (its escalation came first): its verdict is recorded as
                // the one a hung higher tier would leave standing, and nothing becomes final on it
                if esc.get(case_id).is_some_and(|x| x.0 > *tier) {
                    if let Some(v) = crate::arb::supermajority(seats.len(), &votes) {
                        if verdict_tier.get(case_id).is_none_or(|t| *t < *tier) {
                            verdicts.insert(case_id.clone(), v.clone());
                            verdict_tier.insert(case_id.clone(), *tier);
                        }
                        n.log(&format!("tier {tier} verdict {} committed on chain in block {ch}; already appealed", verdict_classes(&v)));
                    }
                    continue;
                }
                // a hung tier is judged against the tier below, so that one is read first
                if *tier > 1
                    && crate::arb::supermajority(seats.len(), &votes).is_none()
                    && !commit_best.contains_key(&(case_id.clone(), tier - 1))
                    && !crate::arb::is_review(*tier)
                {
                    later!();
                }
                match crate::arb::supermajority(seats.len(), &votes) {
                    Some(v) => {
                        let k = crate::arb::verdict_key(&v);
                        let dissenters: Vec<&String> = rv
                            .iter()
                            .filter(|x| crate::arb::verdict_key(&x.1) != k)
                            .map(|x| &x.0)
                            .collect();
                        for d in &dissenters {
                            n.log(&format!("tier {tier}: dissenter {} owes {:.1}× the fee (provisional until the final ruling)", crate::pre(&d, 8), crate::arb::penalty_factor(seats.len(), dissenters.len())));
                        }
                        verdicts.insert(case_id.clone(), v.clone());
                        verdict_tier.insert(case_id.clone(), *tier);
                        n.log(&format!("tier {tier} verdict {} committed on chain in block {ch}; final at block {} unless appealed", verdict_classes(&v), ch + w));
                        ready_at.insert(case_id.clone(), ch + w);
                    }
                    // a hung tier decides nothing: the last verdict stands and the window to re-roll
                    // it reopens; a hung first tier leaves the attending deadlock, which only a re-roll
                    // or the refund path closes
                    None => match verdicts.get(case_id) {
                        Some(prev) => {
                            n.log(&format!("tier {tier}: no two-thirds verdict; the tier {} verdict {} stands, final at block {} unless re-rolled", tier - 1, verdict_classes(prev), ch + w));
                            ready_at.insert(case_id.clone(), ch + w);
                        }
                        None => {
                            n.log(&format!("tier {tier}: no two-thirds verdict; the deadlock stands at block {} unless a party re-rolls it, else the refund path", ch + w));
                            deadlock_at.insert(case_id.clone(), ch + w);
                        }
                    },
                }
            }
            // the attending vote is read from the log as the chain times it (`arb::attending_vote`);
            // a ballot message only marks its case as voting
            Msg::BallotCommit { case_id, .. } | Msg::BallotReveal { case_id, .. } => {
                if rosters.get(case_id).is_some_and(|r| r.seats.contains(&s)) && !done.contains(case_id) {
                    first_reveal.entry(case_id.clone()).or_insert(n.tip());
                }
            }
            _ => {}
        }
    }
}

#[derive(Default)]
struct ProtectedChildState {
    done: std::collections::HashSet<String>,
    signed: std::collections::HashSet<(String, u8, String)>,
    acked: std::collections::HashSet<(String, u8, String)>,
    attempts: HashMap<(String, u8), u32>,
    ready_at: HashMap<(String, u8), Instant>,
    last_try: HashMap<(String, u8), Instant>,
}

fn archivist_final_protected_plans(
    n: &Node,
    a: &Alerted,
    r: &Rostered,
) -> Option<(u32, Vec<case::ProtectedChildPlan>)> {
    use bitaid_core::endings::EndingKind;
    let tip = n.rpc.height();
    let grace = 2 * crate::checkpoint_blocks() + 2;
    let rp_opt = arb::Replay::build(&n.history, a, r, &n.rpc);
    if let Some(rp) = rp_opt.as_ref().filter(|rp| !rp.tiers.is_empty()) {
        let (ft, verdict) = rp.final_ruling()?;
        let max_k = *rp.tiers.keys().max()?;
        let fin_h = if ft == max_k {
            if !rp.tiers[&ft].committed {
                return None;
            }
            let ch = rp.tiers[&ft]
                .commit_txid
                .as_ref()
                .and_then(|x| n.rpc.tx_height(x))?;
            ch + a.template.dispute_blocks + grace
        } else {
            let l = rp.tiers[&max_k].lapsed_at?;
            l + a.template.dispute_blocks + grace
        };
        if tip < fin_h {
            return None;
        }
        let verdict = rp.resolve_ballot(&verdict);
        let fb_seed = arb::fallback_draw_seed(&n.history, a, r, &n.rpc, Some(rp));
        let seed_ref = fb_seed.as_ref().map(|(h, id)| (h.as_str(), id.as_str()));
        let Decision::Settled(ends) = crate::settle::decide_panel_with_seed(
            r.seats.len(),
            a.template.pots,
            &a.template,
            &verdict,
            seed_ref,
        ) else {
            return None;
        };
        if !ends.iter().any(|e| e.kind == EndingKind::Protected) {
            return Some((fin_h, vec![]));
        }
        let parties = case::terms(a, r).parties;
        let exact = crate::settle::exact_panel_outputs(
            r.seats.len(),
            a.template.pots,
            &a.template,
            &parties,
            &verdict,
        )?;
        let plans = case::protected_child_plans(a, r, &ends, &exact).ok()?;
        Some((fin_h, plans))
    } else {
        let mine: Vec<&wire::Envelope> = n
            .history
            .iter()
            .filter(|e| e.msg.case_id() == Some(a.case_hex.as_str()))
            .collect();
        let v = arb::attending_vote(&mine, a, r, &n.rpc)?;
        let f = v.close?;
        let fin_h = f + a.template.dispute_blocks + grace;
        if tip < fin_h {
            return None;
        }
        let oracle_xonly = wire::xonly(&a.oracle_key)?;
        let party_strs: Vec<&str> = std::iter::once(a.caller.as_str())
            .chain(r.seats.iter().map(|s| s.as_str()))
            .collect();
        if arb::tier1_posted(&n.rpc, &oracle_xonly, &a.case_hex, &party_strs).is_some() {
            return None;
        }
        let fb_seed = arb::fallback_draw_seed(&n.history, a, r, &n.rpc, rp_opt.as_ref());
        let seed_ref = fb_seed.as_ref().map(|(h, id)| (h.as_str(), id.as_str()));
        let ballots: Vec<Ballot> = v.ballots.into_values().collect();
        let Decision::Settled(ends) = crate::settle::decide_unpaid_dissent_with_seed(
            r.seats.len(),
            a.template.pots,
            &a.template,
            &ballots,
            seed_ref,
        ) else {
            return None;
        };
        if !ends.iter().any(|e| e.kind == EndingKind::Protected) {
            return Some((fin_h, vec![]));
        }
        let parties = case::terms(a, r).parties;
        let exact = crate::settle::exact_unpaid_dissent_outputs(
            r.seats.len(),
            a.template.pots,
            &a.template,
            &parties,
            &ballots,
        )?;
        let plans = case::protected_child_plans(a, r, &ends, &exact).ok()?;
        Some((fin_h, plans))
    }
}

fn process_protected_children(
    n: &mut Node,
    view: &PoolView,
    archive_dir: &std::path::Path,
    alerts: &HashMap<String, Alerted>,
    rosters: &mut HashMap<String, Rostered>,
    st: &mut ProtectedChildState,
    c: &str,
) {
    if st.done.contains(c) {
        return;
    }
    let Some(a) = alerts.get(c).cloned() else {
        return;
    };
    if let Some(pinned) = arb::pinned_roster(&n.history, &a, &n.rpc) {
        rosters.insert(c.to_string(), pinned);
    }
    let Some(r) = rosters.get(c).cloned() else {
        return;
    };
    if !r.archivists.contains(&n.me()) {
        return;
    }
    let Some((fin_h, plans)) = archivist_final_protected_plans(n, &a, &r) else {
        return;
    };
    if plans.is_empty() {
        st.done.insert(c.to_string());
        return;
    }
    let deposit_attested: std::collections::HashSet<&String> = n
        .history
        .iter()
        .filter(|e| matches!(&e.msg, Msg::AttestShare { case_id, pot: 0, .. } if case_id == c))
        .map(|e| &e.sender)
        .collect();
    let deposit_ready = a.template.pots[0] == 0
        || deposit_attested.len() >= view.t
        || n.rpc.height() >= fin_h + 1;
    let place = r.archivists.iter().position(|x| *x == n.me()).unwrap_or(0);
    let my_pk = n.keys.x_only_public_key().0;

    for plan in &plans {
        let pot_u8 = plan.pot.index() as u8;
        let tid = plan.child_txid.to_string();
        let mut signed_child: Option<Transaction> = n.history.iter().rev().find_map(|ev| {
            let Msg::ProtectedChild { case_id, pot, tx } = &ev.msg else {
                return None;
            };
            if case_id != c || *pot != pot_u8 {
                return None;
            }
            let parsed = deserialize_hex::<Transaction>(tx).ok()?;
            if parsed.compute_txid() != plan.child_txid {
                return None;
            }
            bitaid_core::protected::verify_child_before_parent_release(
                &plan.tpl,
                plan.parent_txid,
                plan.pot_val,
                &parsed,
                true,
                bitaid_core::outputs::PROTECTED_COLD_DELAY,
            )
            .ok()?;
            Some(parsed)
        });

        let my_sig = Secp256k1::new()
            .sign_schnorr(&bitcoin::secp256k1::Message::from_digest(plan.digest), &n.keys)
            .serialize();
        if signed_child.is_none() && st.signed.insert((c.to_string(), pot_u8, tid.clone())) {
            n.send_case(
                c,
                &[],
                Msg::ProtectedChildSig {
                    case_id: c.to_string(),
                    pot: pot_u8,
                    txid: tid.clone(),
                    sig: hex::encode(my_sig),
                },
                false,
            );
            n.log(&format!(
                "case {}: signed protected distribution child {} for {}",
                crate::pre(c, 8),
                crate::pre(&tid, 16),
                plan.pot.name()
            ));
        }

        if signed_child.is_none() {
            let mut arch_sigs: Vec<Option<[u8; 64]>> = vec![None; plan.tpl.archivists.devices.len()];
            for ev in &n.history {
                let Msg::ProtectedChildSig { case_id, pot, txid, sig } = &ev.msg else {
                    continue;
                };
                if case_id != c || *pot != pot_u8 || *txid != tid {
                    continue;
                }
                let Some(pk) = wire::xonly(&ev.sender) else {
                    continue;
                };
                let Some(idx) = plan.tpl.archivists.devices.iter().position(|d| *d == pk) else {
                    continue;
                };
                if arch_sigs[idx].is_some() {
                    continue;
                }
                let Ok(raw) = hex::decode(sig) else {
                    continue;
                };
                let Ok(arr): Result<[u8; 64], _> = raw.try_into() else {
                    continue;
                };
                if bitaid_core::oracle::verify_bip340(&pk.serialize(), &plan.digest, &arr) {
                    arch_sigs[idx] = Some(arr);
                }
            }
            if let Some(my_idx) = plan.tpl.archivists.devices.iter().position(|d| *d == my_pk) {
                arch_sigs[my_idx].get_or_insert(my_sig);
            }
            let valid_arch = arch_sigs.iter().filter(|s| s.is_some()).count();
            if valid_arch >= plan.tpl.archivists.threshold && deposit_ready {
                let ready_t = *st
                    .ready_at
                    .entry((c.to_string(), pot_u8))
                    .or_insert_with(Instant::now);
                let stagger_ok = place == 0 || ready_t.elapsed() >= secs(place as u64 * 15);
                let retry_ok = st
                    .last_try
                    .get(&(c.to_string(), pot_u8))
                    .is_none_or(|t| t.elapsed() >= secs(5));
                if stagger_ok && retry_ok {
                    let attempt = {
                        let e = st.attempts.entry((c.to_string(), pot_u8)).or_insert(0);
                        let cur = *e;
                        *e += 1;
                        cur
                    };
                    let session =
                        70_000 + (pot_u8 as u32) * 100 + (place as u32) * 10 + (attempt % 2) * 5;
                    st.last_try.insert((c.to_string(), pot_u8), Instant::now());
                    match pool::cosign(
                        n,
                        view,
                        c,
                        &serialize_hex(&plan.child),
                        0,
                        &plan.digest,
                        session,
                    ) {
                        Ok((osig, _, _)) => {
                            let mut candidate = plan.child.clone();
                            if bitaid_core::protected::attach_distribute_witness(
                                &plan.tpl,
                                &mut candidate,
                                osig,
                                &arch_sigs,
                            )
                            .is_ok()
                                && bitaid_core::protected::verify_child_before_parent_release(
                                    &plan.tpl,
                                    plan.parent_txid,
                                    plan.pot_val,
                                    &candidate,
                                    true,
                                    bitaid_core::outputs::PROTECTED_COLD_DELAY,
                                )
                                .is_ok()
                            {
                                n.send_case(
                                    c,
                                    &[],
                                    Msg::ProtectedChild {
                                        case_id: c.to_string(),
                                        pot: pot_u8,
                                        tx: serialize_hex(&candidate),
                                    },
                                    false,
                                );
                                n.log(&format!(
                                    "case {}: assembled oracle + {valid_arch}/{} archivist signatures on protected child {} ({})",
                                    crate::pre(c, 8),
                                    plan.tpl.archivists.devices.len(),
                                    crate::pre(&tid, 16),
                                    plan.pot.name()
                                ));
                                signed_child = Some(candidate);
                            }
                        }
                        Err(e) => {
                            n.log(&format!(
                                "case {}: protected child {} pool cosign pending ({e})",
                                crate::pre(c, 8),
                                plan.pot.name()
                            ));
                        }
                    }
                }
            }
        }

        if let Some(ref child_tx) = signed_child {
            let tmp = archive_dir.join(format!("protected-{c}-{pot_u8}.tx.tmp"));
            let dst = archive_dir.join(format!("protected-{c}-{pot_u8}.tx"));
            if std::fs::write(&tmp, bitcoin::consensus::serialize(child_tx)).is_ok() {
                let _ = std::fs::rename(&tmp, &dst);
            }
            if st.acked.insert((c.to_string(), pot_u8, tid.clone())) {
                n.send_case(
                    c,
                    &[],
                    Msg::ProtectedChildAck {
                        case_id: c.to_string(),
                        pot: pot_u8,
                        txid: tid.clone(),
                    },
                    false,
                );
                n.log(&format!(
                    "case {}: verified, persisted, and ACKed protected distribution child for {} ({})",
                    crate::pre(c, 8),
                    plan.pot.name(),
                    crate::pre(&tid, 16)
                ));
            }
        }
    }

    if plans.iter().all(|p| {
        st.acked
            .contains(&(c.to_string(), p.pot.index() as u8, p.child_txid.to_string()))
    }) {
        st.done.insert(c.to_string());
    }
}

/// Publishes this archive's price for a case once, and again whenever it holds more of its evidence.
/// `BITAID_STORAGE_PRICE`: satoshis per GiB and year.
fn quote_storage(n: &mut Node, dir: &std::path::Path, c: &str) {
    let me = n.me();
    let mut held: HashMap<String, u64> = HashMap::new();
    let mut last: Option<(u64, u64)> = None;
    for e in n.history.iter().filter(|e| e.msg.case_id().is_some_and(|x| x == c)) {
        match &e.msg {
            Msg::Evidence { blobs, .. } => {
                for (h, _) in blobs {
                    let size = (h.len() == 64 && h.bytes().all(|b| b.is_ascii_hexdigit()))
                        .then(|| std::fs::metadata(dir.join(h)).ok().map(|m| m.len()))
                        .flatten();
                    if let Some(x) = size {
                        held.insert(h.clone(), x);
                    }
                }
            }
            Msg::StorageQuote { sats_per_gib_year, bytes, .. } if e.sender == me => last = Some((*sats_per_gib_year, *bytes)),
            _ => {}
        }
    }
    let bytes: u64 = held.values().sum();
    if last.is_some_and(|l| l.1 >= bytes) {
        return;
    }
    // the price of the case is its first quote's: a later one only says what is held
    let price = last.map(|l| l.0).unwrap_or_else(|| {
        crate::config::var("BITAID_STORAGE_PRICE").ok().and_then(|v| v.parse().ok()).unwrap_or(1_000)
    });
    n.send_case(c, &[], Msg::StorageQuote { case_id: c.to_string(), sats_per_gib_year: price, bytes }, false);
}

/// Registers this archive as an independent host (§12 item 5, B.1): a bond on chain and its signed offer.
fn register_host(n: &mut Node, okey: &str) {
    let Some(oxo) = wire::xonly(okey) else { return };
    let (bs, bc) = (random_scalar(), random_scalar());
    let bf = n.rpc.height() + fallback_blocks();
    let spk = outputs::bond(&Secp256k1::new(), &xo(&bs), &xo(&bc), &oxo, bf).script_pubkey();
    keep_keys("host-bond", &name_of(n), &bs, &bc, okey, bf);
    let value = crate::sats(crate::hosts::HOST_BOND);
    let rec = crate::ledger::register_record(&xo(&bs), &xo(&bc), bf, 0);
    let op = match n.rpc.fund_with_record(&spk, value, &rec) {
        Ok(op) if op.vout == 0 => op.to_string(),
        Ok(_) => return n.check("host bond posted", false, "not the first output"),
        Err(e) => return n.check("host bond posted", false, &e.to_string()),
    };
    n.rpc.mine(1).ok();
    let reg = arb::registry_case();
    let d = crate::hosts::offer_digest(&n.me(), &op);
    let kp = bitcoin::secp256k1::Keypair::from_seckey_slice(&Secp256k1::new(), &bs.serialize()).unwrap();
    let sig = Secp256k1::new().sign_schnorr(&bitcoin::secp256k1::Message::from_digest(d), &kp);
    n.send_case(&reg, &[], Msg::HostOffer {
        case_id: reg.clone(),
        bond: op,
        value,
        scoped: xo(&bs).to_string(),
        cold: xo(&bc).to_string(),
        fallback: bf,
        sig: hex::encode(sig.serialize()),
    }, false);
    n.log(&format!("registered as an independent host with a bond of {value} sats"));
}

/// A case this archive was drawn to host: what to copy, and when to show it.
struct HostJob {
    challenge: u32,
    /// the last block whose proofs count
    until: u32,
    items: Vec<crate::hosts::Item>,
    copied: std::sync::Arc<std::sync::atomic::AtomicBool>,
    /// where to copy from: the archives that `from` announce, looked up again at every step, and any other
    urls: std::sync::Arc<std::sync::Mutex<Vec<String>>>,
    from: Vec<String>,
    /// items shown, by id
    shown: std::collections::HashSet<String>,
    done: bool,
}

/// The most a host copies for one case it is drawn for.
const HOST_MAX_BYTES: u64 = 16 << 30;

/// Where a case's footage may be: at the archives of `from`, which need not offer themselves to callers, and at
/// any that does.
fn sources(n: &Node, from: &[String]) -> Vec<String> {
    from.iter().filter_map(|w| n.addresses.get(w).map(|x| x.1.clone())).chain(n.archives.iter().cloned()).collect()
}

/// Copies a case's evidence from whichever archive serves it, off the message thread.
fn copy_case(n: &Node, from: Vec<String>, dir: &std::path::Path, (challenge, until): (u32, u32), items: Vec<crate::hosts::Item>) -> HostJob {
    let copied = std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false));
    let urls = std::sync::Arc::new(std::sync::Mutex::new(sources(n, &from)));
    let (done, dir, want, at) = (copied.clone(), dir.to_path_buf(), items.clone(), urls.clone());
    std::thread::spawn(move || {
        let mut left: Vec<(String, u64)> = want.into_iter().flat_map(|i| i.blobs).collect();
        for pass in 0..20u64 {
            let urls = at.lock().unwrap().clone();
            left.retain(|(h, size)| {
                let at = dir.join(h);
                if std::fs::metadata(&at).is_ok_and(|m| m.len() == *size) {
                    return false;
                }
                !urls.iter().any(|u| {
                    blossom::fetch(u, h).is_ok_and(|b| b.len() as u64 == *size && std::fs::write(&at, &b).is_ok())
                })
            });
            if left.is_empty() {
                break;
            }
            std::thread::sleep(secs(crate::slow(5 + 5 * pass)));
        }
        // whatever could be had is shown: an upload no archive holds is nobody's fault
        done.store(true, std::sync::atomic::Ordering::Release);
    });
    HostJob { challenge, until, items, copied, urls, from, shown: Default::default(), done: false }
}

/// Copies a case nobody signed that this node was drawn to keep (§3.6): its log, which it wrote itself, and
/// the footage, the small uploads first, as far as there is room.
fn keep_case(n: &mut Node, dir: &std::path::Path, a: &Alerted, kept: crate::keeping::Kept, when: (u32, u32)) -> HostJob {
    let c = &a.case_hex;
    if let Err(e) = std::fs::write(dir.join(&kept.log.blobs[0].0), &kept.bytes) {
        n.log(&format!("case {}: its log could not be stored: {e}", crate::pre(c, 8)));
    }
    let of = kept.uploads.len();
    let mut uploads = kept.uploads;
    uploads.sort_by_key(|i| i.bytes());
    let mut room = HOST_MAX_BYTES;
    uploads.retain(|i| i.bytes() <= room && { room -= i.bytes(); true });
    n.log(&format!("case {}: drawn to keep it: {} bytes of log and {} of {of} upload(s)", crate::pre(c, 8), kept.bytes.len(), uploads.len()));
    copy_case(n, committee_of(a), dir, when, [vec![kept.log], uploads].concat())
}

/// Once the block that picks the slices is buried, shows them for every upload held, each as soon as all of
/// it is here: one that cannot be had must not hold up the others.
fn show_copies(n: &mut Node, dir: &std::path::Path, jobs: &mut HashMap<String, HostJob>) {
    let tip = n.rpc.height();
    for (c, j) in jobs.iter_mut() {
        if !j.done {
            *j.urls.lock().unwrap() = sources(n, &j.from);
        }
        if j.done || tip < j.challenge + crate::draw_depth() {
            continue;
        }
        let copied = j.copied.load(std::sync::atomic::Ordering::Acquire);
        let Some(hash) = n.rpc.block_hash(j.challenge) else { continue };
        let me = n.me();
        for i in j.items.iter().filter(|i| !j.shown.contains(&i.id())).collect::<Vec<_>>() {
            if !i.blobs.iter().all(|b| std::fs::metadata(dir.join(&b.0)).is_ok_and(|m| m.len() == b.1)) {
                continue;
            }
            // (listed under a root that is not its bytes', it proves nothing: nothing to send)
            let good = i.show(&hash, &me, |h| std::fs::read(dir.join(h)).ok()).filter(|x| i.proved(&hash, &me, x));
            if let Some(shown) = good {
                n.send_case(c, &[], Msg::HostProof { case_id: c.clone(), item: i.id(), shown }, false);
                j.shown.insert(i.id());
            }
        }
        j.done = copied || j.shown.len() == j.items.len() || tip >= j.until;
        if j.done {
            n.log(&format!("case {}: hosting a copy, {} of {} uploads shown for block {}", crate::pre(c, 8), j.shown.len(), j.items.len(), j.challenge));
        }
    }
}

/// Tells a reviewed case's drawn hosts what to copy, again every minute until their proofs are due.
fn call_hosts(n: &mut Node, rp: &arb::Replay, first_seen: &mut HashMap<String, Instant>) {
    let (c, d) = (rp.case.clone(), rp.hosts.clone());
    let key = format!("hosts:{c}");
    if d.hosts.is_empty() || d.settled || first_seen.get(&key).is_some_and(|t| t.elapsed() < secs(60)) {
        return;
    }
    let items = {
        let mine: Vec<&wire::Envelope> = n.history.iter().filter(|e| e.msg.case_id() == Some(c.as_str())).collect();
        rp.evidence_items(&mine)
    };
    if items.is_empty() {
        return;
    }
    if first_seen.insert(key, Instant::now()).is_none() {
        n.log(&format!("case {}: {} independent host(s) drawn to copy its evidence", crate::pre(&c, 8), d.hosts.len()));
    }
    let items = items.into_iter().take(crate::hosts::MAX_ITEMS).collect();
    n.send_case(&c, &[], Msg::HostCall { case_id: c.clone(), hosts: d.hosts, challenge: d.challenge, items }, false);
}

/// Where this node keeps the one thing it signed for each funding output (§3.6). Unreadable: it signs
/// nothing at all rather than risk signing twice.
fn terminal_log(n: &Node) -> bitaid_core::stall::TerminalLog {
    let dir = crate::config::var("BITAID_LINK_DIR")
        .unwrap_or_else(|_| format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into())));
    let _ = std::fs::create_dir_all(&dir);
    bitaid_core::stall::TerminalLog::open(format!("{dir}/terminal_{}.json", crate::pre(&n.me(), 16)))
        .unwrap_or_else(|e| crate::stop(1, format!("record of authorized spends unreadable: {e}")))
}

/// Callers that asked which committee the chain draws for their escrow (§3.6, B.1), and wait for an answer.
#[derive(Default)]
struct Draws {
    /// caller, coin, output, and the block that anchored the request
    asked: Vec<(String, OutPoint, u32, u32)>,
    at: u32,
}

impl Draws {
    /// Takes a request, if its coin is there and is the caller's: naming one costs nothing.
    fn ask(&mut self, n: &Node, env: &wire::Envelope, okey: &str) {
        let Msg::StallDraw { funding_identity, output_index, pool, .. } = &env.msg else { return };
        let Ok(coin) = funding_identity.parse::<OutPoint>() else { return };
        if self.asked.len() < 1_024
            && wire::xonly(okey).is_some_and(|k| k.to_string() == *pool)
            && !self.asked.iter().any(|x| x.1 == coin)
            && n.rpc.output(&coin).is_some_and(|o| stall_live::identity_spk(&env.sender) == Some(o.1))
        {
            self.asked.push((env.sender.clone(), coin, *output_index, env.height));
        }
    }

    /// Says which committee this node reads, once the block that draws it is buried. A request it reads
    /// otherwise waits a day of blocks: a registration may still be on its way here. `drawn`: only if this node
    /// is one of the five.
    fn answer(&mut self, n: &mut Node, okey: &str, ids: &[String], drawn: bool) {
        let tip = n.rpc.height();
        let Some(o) = wire::xonly(okey).filter(|_| !self.asked.is_empty() && self.at != tip) else { return };
        self.at = tip;
        for (who, coin, index, h) in std::mem::take(&mut self.asked) {
            if tip < h + 1 + crate::draw_depth() {
                self.asked.push((who, coin, index, h));
                continue;
            }
            match stall_live::committee_for(&n.history, &n.rpc, &o, ids, &who, &coin, index) {
                Ok((_, committee)) if !drawn || committee.contains(&n.me()) => {
                    let t = vec![vec!["c".into(), stall_live::draw_topic(&coin)]];
                    n.send(kind::CASE, t, Msg::DrawSeen { identity: coin.to_string(), committee }, None);
                }
                Ok(_) => {}
                Err(_) if tip <= h + 144 => {
                    n.fill_gaps(h.saturating_sub(2 * (crate::checkpoint_blocks() + crate::draw_depth())), h);
                    self.asked.push((who, coin, index, h));
                }
                Err(e) => n.log(&format!("the draw asked for by {} is not one this node reads: {e}", crate::pre(&who, 8))),
            }
        }
    }
}

/// Whatever the chain anchored since a case opened, and buried, is asked for if it never came: until all of it
/// is here, no step of an unsigned case is safe to take (§3.6).
fn fill_gaps(n: &mut Node, a: &Alerted, tip: u32) {
    if let Ok(from) = stall_live::since(a, &n.rpc) {
        n.fill_gaps(from, tip.saturating_sub(crate::draw_depth()));
    }
}

/// One step of taking what an unsigned case's final ruling calls for (§3.6, §12), by an archivist of its
/// committee: each pre-signed forfeiture, co-signed by the pool, into the case's seizure output, then its
/// distribution. No party has to ask for it, the claimant least of all if it is the one at fault. True once
/// nothing is left to take.
fn penalty_step(n: &mut Node, view: &PoolView, a: &Alerted, r: &Rostered, first_seen: &mut HashMap<String, Instant>) -> bool {
    let c = a.case_hex.clone();
    let Some(turn) = a.stall.as_ref().and_then(|s| s.committee.iter().position(|k| *k == n.me())) else { return true };
    if first_seen.get(&format!("penlook:{c}")).is_some_and(|t| t.elapsed() < secs(5)) {
        return false;
    }
    first_seen.insert(format!("penlook:{c}"), Instant::now());
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else { return false };
    let pens = match arb::takeable(&rp, &n.rpc) {
        Ok(x) => x,
        Err(e) => {
            if first_seen.insert(format!("penask:{c}"), Instant::now()).is_none() {
                n.log(&format!("case {}: its forfeitures wait: {e}", crate::pre(&c, 8)));
            }
            return false;
        }
    };
    if rp.waits() {
        // (part of it is for the nodes that keep the case, and they may still prove that they do)
        return false;
    }
    let Some((mut dist, prev)) = rp.distribution(&pens) else { return true };
    let id = dist.compute_txid();
    if n.rpc.confirmations(&id) > 0 {
        let outs: Vec<u64> = dist.output.iter().map(|o| o.value.to_sat()).filter(|x| *x > 0).collect();
        n.check(&format!("case {}: seizure output of a case nobody signed distributed (§12): {outs:?}", crate::pre(&c, 8)), true, &id.to_string());
        return true;
    }
    let since = *first_seen.entry(format!("pen:{c}")).or_insert_with(Instant::now);
    // (a transaction the network refused is tried again, but not at once: each try costs a round and a fee)
    let refused = format!("penref:{c}");
    let waits = first_seen.get(&refused).is_some_and(|t| t.elapsed() < secs(120));
    if waits || n.rpc.knows(&id) || since.elapsed() < secs(crate::slow(90 * turn as u64)) {
        return false;
    }
    for p in &pens {
        let pid = p.tx.compute_txid();
        if n.rpc.confirmations(&pid) > 0 {
            continue;
        }
        if n.rpc.knows(&pid) {
            return false;
        }
        let mut tx = p.tx.clone();
        let mut rounds = std::mem::take(&mut n.rounds);
        let sig = rounds.poll_all(n, view, &c, &serialize_hex(&tx), &[p.digest]);
        n.rounds = rounds;
        let Some(sig) = sig else { return false };
        let sent = p
            .bond
            .witness_from_pre(&rp.bond_oracle(&p.bond.op), &mut tx, &p.pre, &sig[0])
            .then(|| n.rpc.package(&tx))
            .unwrap_or_else(|| Err("invalid forfeiture witness".into()));
        n.check(
            &format!(
                "case {}: {} {}: {} sats of its bond taken into the case's seizure output, though the caller never signed",
                crate::pre(&c, 8),
                if p.tier == 0 { "responder" } else { "arbitrator" },
                crate::pre(&p.arbitrator, 8),
                p.amount
            ),
            sent.is_ok(),
            &sent.as_ref().map_or_else(|e| e.clone(), |t| t.to_string()),
        );
        if sent.is_err() {
            first_seen.insert(refused, Instant::now());
        }
        return false;
    }
    if sign_distribution(n, view, &rp, &mut dist, &prev, first_seen).is_some() {
        if let Err(e) = n.rpc.package(&dist) {
            n.log(&format!("case {}: its distribution was not relayed: {e}", crate::pre(&c, 8)));
            first_seen.insert(refused, Instant::now());
        }
    }
    false
}

/// One step of a stalled case's payout, by an archivist of its committee: the pool's preferred key
/// first, and only after that failed the ordinary key with three of the five. The committee takes turns,
/// in its drawn order. True once the payout is on chain.
fn stall_step(
    n: &mut Node,
    view: &PoolView,
    a: &Alerted,
    x: &stall_live::Ruling,
    log: &bitaid_core::stall::TerminalLog,
    first_seen: &mut HashMap<String, Instant>,
) -> bool {
    let c = a.case_hex.clone();
    let Some(s) = a.stall.as_ref() else { return true };
    let me = n.me();
    let Some(turn) = s.committee.iter().position(|k| *k == me) else { return true };
    let id = x.tx.compute_txid();
    if n.rpc.confirmations(&id) > 0 {
        let door = n
            .rpc
            .raw_tx_and_block(&id.to_string())
            .and_then(|r| bitcoin::consensus::deserialize::<Transaction>(&r.0).ok())
            .and_then(|t| bitaid_core::stall::door_of(&a.funding_tree(), &t.input[0].witness));
        n.check(
            &format!(
                "case {}: unsigned case paid out on chain through the {} door ({:?}): {} host(s) paid a storage budget, {:?} sats in all outputs",
                crate::pre(&c, 8),
                door.map_or("unknown".into(), |d| format!("{d:?}")),
                x.record.row,
                x.record.hosts.len(),
                x.record.outs.iter().map(|o| o.0).collect::<Vec<_>>()
            ),
            door.is_some(),
            &id.to_string(),
        );
        return true;
    }
    if n.rpc.confirmed_spent(&a.funding) == Ok(true) {
        n.log(&format!("case {}: its funding output was spent otherwise; no stall payout", crate::pre(&c, 8)));
        return true;
    }
    if n.rpc.knows(&id) {
        n.rpc.mine(1).ok();
        return false;
    }
    let since = *first_seen.entry(format!("stall:{c}")).or_insert_with(Instant::now);
    if since.elapsed() < secs(crate::slow(90 * turn as u64)) {
        return false;
    }
    if let Err(e) = stall_live::authorize(log, a, stall_live::terminal_of(x)) {
        n.log(&format!("case {}: stall payout not signed: {e}", crate::pre(&c, 8)));
        return true;
    }
    let mut tx = x.tx.clone();
    // each archivist's sessions apart from the others' and from the caller's
    let session = 9_000 + 100 * turn as u32;
    let failed = format!("stallpref:{c}");
    if !first_seen.contains_key(&failed) {
        let d = stall_live::door_digest(a, &tx, true);
        match pool::cosign_preferred(n, view, &c, &serialize_hex(&tx), 0, &d, session, 2) {
            Ok((g, _, _)) => {
                if stall_live::witness(a, &mut tx, &g, None).is_none() {
                    return false;
                }
            }
            Err(e) => {
                n.log(&format!("case {}: the preferred door failed ({e}); the same payout goes to the fallback door", crate::pre(&c, 8)));
                first_seen.insert(failed, Instant::now());
                return false;
            }
        }
    } else {
        let d = stall_live::door_digest(a, &tx, false);
        let keys: Vec<_> = s.committee.iter().filter_map(|k| wire::xonly(k)).collect();
        let Some(sigs) = seizure_signatures(n, &c, &tx, &[d], &keys, first_seen) else { return false };
        // a round that fails is tried again with fresh sessions
        let round = first_seen.keys().filter(|k| k.starts_with(&format!("stallord:{c}:"))).count();
        match pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, session + 10 + 5 * (round as u32 % 15)) {
            Ok((g, _, _)) => {
                if stall_live::witness(a, &mut tx, &g, Some(&sigs[0])).is_none() {
                    return false;
                }
            }
            Err(e) => {
                n.log(&format!("case {}: the fallback door failed ({e}); tried again", crate::pre(&c, 8)));
                first_seen.insert(format!("stallord:{c}:{round}"), Instant::now());
                return false;
            }
        }
    }
    match n.rpc.package(&tx) {
        Ok(_) => {
            n.rpc.mine(1).ok();
        }
        Err(e) => n.log(&format!("case {}: stall payout not relayed: {e}", crate::pre(&c, 8))),
    }
    false
}

fn archivist(mut n: Node) -> i32 {
    let listen = arg("--listen").unwrap_or("0.0.0.0:7480".into());
    let dir = arg("--dir")
        .map(std::path::PathBuf::from)
        .unwrap_or_else(|| {
            // the system temporary folder (TMPDIR), which on Android/Termux is not /tmp
            std::env::temp_dir().join(format!("bitaid-archive-{}", crate::pre(&n.me(), 8)))
        });
    n.log_dir = Some(dir.clone());
    let archive_dir = dir.clone();
    n.follow_tiers = true;
    let policy = blossom::Policy::default();
    policy.sign_with(n.keys);
    let srv = blossom::spawn(&listen, dir, policy).expect("listen");
    // whom this archive, as one of a committee, has given the footage keys of a case nobody signed
    let mut served: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    // uploaders are admitted as their alert and roster arrive, even while the main loop is busy
    // convening a review (a case's parties upload within seconds of its roster)
    {
        let pol = srv.policy.clone();
        let mut callers: HashMap<String, String> = HashMap::new();
        n.observer = Some(Box::new(move |env: &wire::Envelope| match &env.msg {
            Msg::Alert { case_id, .. } => {
                callers.entry(case_id.clone()).or_insert(env.sender.clone());
                pol.allow(case_id, &env.sender);
            }
            Msg::Roster { case_id, seats, .. } if callers.get(case_id) == Some(&env.sender) => {
                for s in seats {
                    pol.allow(case_id, s);
                }
            }
            _ => {}
        }));
    }
    let port = srv.url.rsplit(':').next().unwrap_or("7480").to_string();
    let url = match arg("--public-url").as_deref() {
        // the address this machine uses to reach the relay, which is the one other devices can reach
        Some("auto") => {
            let host = relay_host(&args_all("--relay")[0]);
            let ip = std::net::UdpSocket::bind("0.0.0.0:0")
                .and_then(|u| u.connect(&host).map(|_| u))
                .and_then(|u| u.local_addr())
                .map(|a| a.ip().to_string())
                .unwrap_or("127.0.0.1".into());
            format!("http://{ip}:{port}")
        }
        Some(u) => u.to_string(),
        None => srv.url.clone(),
    };
    n.subscribe("all", vec![Filter::kinds(&[kind::ALERT, kind::CASE])]);
    std::thread::sleep(Duration::from_millis(300));
    let me = n.me();
    // --host-only: hosts what it is drawn for, and no caller picks it for a case of its own
    let role = if flag("--host-only") { "host" } else { "archivist" };
    announce(&mut n, role, &me, &url);
    n.log(&format!("Blossom server at {url}"));
    // the pool's key, to check alerts: the archivists co-sign a case's seizure output with the pool
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    let view = pool::discover(
        &mut n,
        &arg("--pool").unwrap_or("bitaid".into()),
        secs(num("--setup-wait", 3600u64)),
    );
    let opid = view.as_ref().map(|v| v.pool_id()).unwrap_or_default();
    if let Some(v) = view.as_ref().filter(|_| flag("--host-bond")) {
        register_host(&mut n, &v.key_hex());
    }
    let mut jobs: HashMap<String, HostJob> = HashMap::new();
    let mut stalls = stall_live::Tracker::default();
    let mut stall_read: HashMap<String, u32> = HashMap::new();
    let mut draws = Draws::default();
    // cases with an exit whose seats this archive already takes uploads from
    let mut admitted: std::collections::HashSet<String> = Default::default();
    let mut paid: std::collections::HashSet<String> = Default::default();
    let mut collect: std::collections::HashSet<String> = Default::default();
    let terminal = terminal_log(&n);
    let mut alive_at = n.rpc.height();
    let mut alerts: HashMap<String, Alerted> = HashMap::new();
    let mut rosters: HashMap<String, Rostered> = HashMap::new();
    let idle = num("--exit-after", 900u64);
    let mut last = Instant::now();
    // the staged review (§10.3): this archivist convenes it for the cases it holds first; cases whose
    // review is settled, and when each case was last looked at
    let mut settled: std::collections::HashSet<String> = Default::default();
    let mut looked: HashMap<String, Instant> = HashMap::new();
    let mut first_seen: HashMap<String, Instant> = HashMap::new();
    let mut relays: HashMap<(String, u32), Relay> = HashMap::new();
    let mut bill_rounds = pool::BillRounds::default();
    let mut protected_st = ProtectedChildState::default();
    let mut idle_ran = Instant::now();
    // announced again every hour, as the pool's setup is: relays forget, and a node joining later
    // must still learn where the logs are
    let every = Duration::from_secs(num("--reannounce", crate::config::var("BITAID_REANNOUNCE").ok().and_then(|v| v.parse().ok()).unwrap_or(3600u64)));
    let mut announced = Instant::now();
    loop {
        if announced.elapsed() >= every {
            announced = Instant::now();
            announce(&mut n, role, &me, &url);
        }
        if last.elapsed() > secs(idle) {
            n.log(&format!(
                "stored {}, refused {}",
                srv.stored.lock().unwrap(),
                srv.refused.lock().unwrap()
            ));
            return 0;
        }
        // the idle work below also runs every few seconds under steady traffic: a busy case
        // (two dozen arbitrators gossiping) otherwise left the staged review unconvened for good
        let idle_due = idle_ran.elapsed() > secs(5);
        let next = if idle_due { None } else { n.wait(secs(1), |env, ev| Some((env.clone(), ev.clone()))) };
        if let (Some((env, _)), Some(v)) = (&next, &view) {
            if matches!(env.msg, Msg::StallDraw { .. }) && flag("--host-bond") {
                draws.ask(&n, env, &v.key_hex());
            }
        }
        let Some((env, _)) = next else {
            idle_ran = Instant::now();
            show_copies(&mut n, &archive_dir, &mut jobs);
            if let Some(v) = view.as_ref() {
                draws.answer(&mut n, &v.key_hex(), &v.identities(), true);
            }
            // a bonded archive says it is there, so that it can be drawn for a stall committee
            if flag("--host-bond") && n.rpc.height() >= alive_at + stall_live::ALIVE_BLOCKS {
                alive_at = n.rpc.height();
                let reg = arb::registry_case();
                n.send_case(&reg, &[], Msg::HostAlive { case_id: reg.clone() }, false);
            }
            // the stall exits this archive's key answers for (§3.6)
            if let Some(v) = view.as_ref() {
                let ids = v.identities();
                for c in stalls.open_cases() {
                    let Some(a) = alerts.get(&c) else { continue };
                    if let Some(why) = stalls.look(a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t)) {
                        n.log(&format!("case {}: {why}", crate::pre(&c, 8)));
                    }
                    let tip = n.rpc.height();
                    if stall_read.insert(c.clone(), tip) != Some(tip) {
                        if stalls.wants_log(&c) {
                            n.fetch_case(&c, tip, true);
                        }
                        fill_gaps(&mut n, a, tip);
                    }
                    adopt_unsigned(&n, &alerts, &mut rosters, &c);
                    // the seats the closed intake gives may upload, whether or not the caller ever signs:
                    // footage must be safe before the deadline, not after it
                    if !admitted.contains(&c) {
                        if let Ok((_, seats)) = stall_live::canonical(a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t)) {
                            seats.iter().for_each(|s| srv.policy.allow(&c, &s.who));
                            admitted.insert(c.clone());
                        }
                    }
                    // drawn to keep it: copied now, and shown when a later block asks for its slices
                    if flag("--host-bond") && !jobs.contains_key(&c) {
                        let a = a.clone();
                        if let Some((kept, when)) = stalls.to_keep(&a, &n.history, &ids, &me) {
                            let j = keep_case(&mut n, &archive_dir, &a, kept, when);
                            jobs.insert(c.clone(), j);
                        }
                    }
                    if stalls.unsigned(&c).is_some() && first_seen.get(&format!("serve:{c}")).is_none_or(|t| t.elapsed() > secs(5)) {
                        serve_panels(&mut n, a, served.entry(c.clone()).or_default());
                        first_seen.insert(format!("serve:{c}"), Instant::now());
                    }
                }
                for c in stalls.ruled() {
                    if paid.contains(&c) {
                        continue;
                    }
                    if let (Some(a), Some(x)) = (alerts.get(&c), stalls.ruling(&c)) {
                        if stall_step(&mut n, v, a, x, &terminal, &mut first_seen) {
                            // what the panel found against anyone is collected like any other ruling's
                            if x.record.row == stall_live::Row::Panel {
                                collect.insert(c.clone());
                            }
                            paid.insert(c);
                        } else {
                            last = Instant::now();
                        }
                    }
                }
            }
            if let Some(v) = view.as_ref() {
                for c in collect.clone() {
                    if let Some((a, r)) = alerts.get(&c).zip(rosters.get(&c)) {
                        if penalty_step(&mut n, v, a, r, &mut first_seen) {
                            collect.remove(&c);
                        }
                    }
                }
            }
            // idle: sign/assemble/replicate protected distribution children (B.1) before review work
            if let Some(v) = view.as_ref() {
                let prot_cases: Vec<String> = rosters
                    .keys()
                    .filter(|c| !protected_st.done.contains(*c))
                    .cloned()
                    .collect();
                for c in prot_cases {
                    process_protected_children(
                        &mut n,
                        v,
                        &archive_dir,
                        &alerts,
                        &mut rosters,
                        &mut protected_st,
                        &c,
                    );
                }
                let due: Vec<String> = rosters
                    .iter()
                    .filter(|(c, r)| {
                        r.archivists.contains(&me)
                            && !settled.contains(*c)
                            && looked.get(*c).is_none_or(|t| t.elapsed() > secs(5))
                    })
                    .map(|(c, _)| c.clone())
                    .collect();
                // unused flags are returned whatever the case's review is doing, finished or not: the
                // chain says which cases have one, so nothing is replayed for the rest
                let flagged: Vec<String> = n.rpc.ledger(|l| l.flags.iter().map(|f| f.case.clone()).chain(l.bills.iter().map(|b| b.case.clone())).collect());
                let back = flagged.into_iter().find(|c| {
                    rosters.get(c).is_some_and(|r| r.archivists.contains(&me))
                        && first_seen.get(&format!("flagdone:{c}")).is_none_or(|t| t.elapsed() > secs(600))
                        && first_seen.get(&format!("flaglook:{c}")).is_none_or(|t| t.elapsed() > secs(if n.rounds.idle() { 30 } else { 3 }))
                });
                if let Some(c) = back {
                    first_seen.insert(format!("flaglook:{c}"), Instant::now());
                    if let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned()) {
                        if settle_deposits(&mut n, v, &a, &r, &mut first_seen) && settled.contains(&c) {
                            first_seen.insert(format!("flagdone:{c}"), Instant::now());
                        }
                    }
                }
                // this archive's price for keeping each case's evidence, fixed before anyone disputes it,
                // then what it came to hold (§12 item 4)
                let quote: Vec<String> = rosters
                    .iter()
                    .filter(|(c, r)| {
                        r.archivists.contains(&me)
                            && first_seen.get(&format!("quote:{c}")).is_none_or(|t| t.elapsed() > secs(20))
                    })
                    .map(|(c, _)| c.clone())
                    .collect();
                for c in quote {
                    first_seen.insert(format!("quote:{c}"), Instant::now());
                    quote_storage(&mut n, &archive_dir, &c);
                }
                // one case per idle second, so a slow replay never starves the archive's own work
                if let Some(c) = due.into_iter().next() {
                    looked.insert(c.clone(), Instant::now());
                    if let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned())
                    {
                        let t = Instant::now();
                        let bills_done = bill_step(&mut n, v, &a, &r, &mut bill_rounds, &mut first_seen);
                        if convene_review(&mut n, v, &a, &r, &mut first_seen, &mut relays) && bills_done {
                            settled.insert(c.clone());
                        }
                        if t.elapsed() > secs(5) {
                            n.log(&format!(
                                "review check of {} took {:.1} s",
                                crate::pre(&c, 8),
                                t.elapsed().as_secs_f64()
                            ));
                        }
                    }
                    last = Instant::now();
                }
            }
            continue;
        };
        last = Instant::now();
        match &env.msg {
            Msg::Alert { case_id, .. } => {
                srv.policy.allow(case_id, &env.sender);
                n.log(&format!("live case {}: caller may upload", crate::pre(&case_id, 8)));
                if let Ok(a) = Alerted::check(&env.sender, &env.msg, chain_seen(&n.rpc), &opid) {
                    n.keep_under(&a.case_hex, &a.oracle_key, &a.caller);
                    // (what came before the alert could not be read as this case's)
                    for e in n.history.iter().filter(|e| e.sender == a.caller && e.msg.case_id() == Some(&a.case_hex)).cloned().collect::<Vec<_>>() {
                        take_sealed_keys(&mut n, &a, &e);
                    }
                    if let Some(r) = arb::pinned_roster(&n.history, &a, &n.rpc) {
                        take_logged_keys(&mut n, &a, &r);
                        rosters.insert(a.case_hex.clone(), r);
                    }
                    stalls.open(&a);
                    alerts.insert(a.case_hex.clone(), a);
                }
            }
            Msg::Roster {
                case_id,
                seats,
                ..
            } => {
                for s in seats {
                    srv.policy.allow(case_id, s);
                }
                n.log(&format!(
                    "case {}: {} seated responders may upload",
                    crate::pre(&case_id, 8),
                    seats.len()
                ));
                if let Some(a) = alerts.get(case_id).filter(|a| a.caller == env.sender).cloned() {
                    take_sealed_keys(&mut n, &a, &env);
                    if let Some(r) = arb::pinned_roster(&n.history, &a, &n.rpc) {
                        take_logged_keys(&mut n, &a, &r);
                        rosters.insert(case_id.clone(), r);
                    }
                }
            }
            // drawn to host a case under review: only one of the case's own archivists may say what to
            // copy, and what it says is checked against the record by whoever counts the proof
            Msg::HostCall { case_id, hosts, challenge, items } => {
                let size = items.iter().fold(0u64, |s, i| s.saturating_add(i.bytes()));
                if flag("--host-bond")
                    && hosts.contains(&me)
                    && !jobs.contains_key(case_id)
                    && rosters.get(case_id).is_some_and(|r| r.archivists.contains(&env.sender))
                    && items.len() <= crate::hosts::MAX_ITEMS
                    && items.iter().all(|i| i.well_formed())
                    && size <= HOST_MAX_BYTES
                {
                    let when = (*challenge, challenge.saturating_add(crate::hosts::HOST_PROOF_BLOCKS));
                    let j = copy_case(&n, vec![], &archive_dir, when, items.clone());
                    jobs.insert(case_id.clone(), j);
                }
            }
            // the case's key from one of its parties, for the committee (the caller may have given none, or a
            // wrong one, and it is not only the caller's to give)
            Msg::UploadKey { case_id, .. } => {
                if let Some((a, r)) = alerts.get(case_id).zip(rosters.get(case_id)) {
                    take_case_key(&mut n, a, r, &env);
                }
            }
            // §12: sign the seizure output's distribution only as this archivist's own replay computes it,
            // and only once the pool has attested the case's final outcome
            Msg::SeizureRequest { case_id, tx } => {
                // a stall payout's fallback door: signed only as this archivist's own record has it
                if let Some((a, x)) = alerts.get(case_id).zip(stalls.ruling(case_id)) {
                    let id = x.tx.compute_txid();
                    let same = deserialize_hex::<Transaction>(tx).ok().map(|t| t.compute_txid()) == Some(id);
                    if same && a.stall.as_ref().is_some_and(|s| s.committee.contains(&me) && s.committee.contains(&env.sender)) {
                        if let Err(e) = stall_live::authorize(&terminal, a, stall_live::terminal_of(x)) {
                            n.log(&format!("stall payout not signed: {e}"));
                            continue;
                        }
                        let d = stall_live::door_digest(a, &x.tx, false);
                        let g = Secp256k1::new().sign_schnorr(&bitcoin::secp256k1::Message::from_digest(d), &n.keys);
                        n.log(&format!("signed the stall payout of {} for its fallback door", crate::pre(case_id, 8)));
                        let m = Msg::SeizureSig { case_id: case_id.clone(), txid: id.to_string(), sigs: vec![hex::encode(g.serialize())] };
                        n.send_case(case_id, std::slice::from_ref(&env.sender), m, false);
                    }
                    // (what its panel seized is distributed like any other case's, below)
                    if same || x.record.row != stall_live::Row::Panel {
                        continue;
                    }
                }
                let (Some(a), Some(r), Some(v)) =
                    (alerts.get(case_id), rosters.get(case_id), view.as_ref())
                else {
                    n.log(&format!(
                        "distribution of {} not signed yet: alert {}, roster {}, pool view {}",
                        crate::pre(case_id, 8),
                        alerts.contains_key(case_id),
                        rosters.contains_key(case_id),
                        view.is_some()
                    ));
                    continue;
                };
                let attested: std::collections::HashSet<&String> = n
                    .history
                    .iter()
                    .filter(
                        |e| matches!(&e.msg, Msg::AttestShare { case_id: c, .. } if c == case_id),
                    )
                    .map(|e| &e.sender)
                    .collect();
                // (a case nobody signed is never attested: its final ruling is what the log makes of it)
                let ruled = arb::is_unsigned(r) && stalls.ruling(case_id).is_some();
                if attested.len() < v.t && !ruled {
                    n.log("distribution not signed: the case's outcome is not attested yet");
                    continue;
                }
                let Ok(t) = deserialize_hex::<Transaction>(tx) else {
                    continue;
                };
                let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else {
                    n.log("distribution not signed: the case's log does not replay here");
                    continue;
                };
                // a seized entry bond's move out of the holding output: signed by a committee
                // archivist only if its own replay finds the confirmed review that calls for it (B.1)
                let me = n.keys.x_only_public_key().0;
                if let Some((w, mv, d2)) = rp
                    .entry_seizures(a, r)
                    .into_iter()
                    .find(|x| x.5.compute_txid() == t.compute_txid())
                    .map(|x| (x.0, x.5, x.6))
                {
                    let mine = rp
                        .entries
                        .get(&w)
                        .is_some_and(|e| e.2.contains(&me));
                    if !mine || !n.reviews_unread(&a.oracle_key).is_empty() {
                        continue;
                    }
                    let g = Secp256k1::new()
                        .sign_schnorr(&bitcoin::secp256k1::Message::from_digest(d2), &n.keys)
                        .serialize();
                    n.log(&format!(
                        "signed the move of {}'s seized entry bond into the seizure output of {}",
                        crate::pre(&w, 8),
                        crate::pre(&case_id, 8)
                    ));
                    n.send_case(
                        case_id,
                        std::slice::from_ref(&env.sender),
                        Msg::SeizureSig {
                            case_id: case_id.clone(),
                            txid: mv.compute_txid().to_string(),
                            sigs: vec![hex::encode(g)],
                        },
                        false,
                    );
                    continue;
                }
                let Ok(mut pens) = arb::takeable(&rp, &n.rpc) else { continue };
                let mut called = rp.distribution(&pens);
                // after a confirmed review, the distribution of what it seized (§12)
                if called.as_ref().map(|d| d.0.compute_txid()) != Some(t.compute_txid()) {
                    let rpens = rp.review_inputs(a, r);
                    if let Some(d) = rp.review_distribution(a, r, &rpens) {
                        if d.0.compute_txid() == t.compute_txid() {
                            pens = rpens;
                            called = Some(d);
                        }
                    }
                }
                // or one that settles a flag's budget (§10.3)
                if called.as_ref().map(|d| d.0.compute_txid()) != Some(t.compute_txid()) {
                    if let Some((d, prev, _)) = rp.deposit_settlements().into_iter().find(|x| x.0.compute_txid() == t.compute_txid()) {
                        called = Some((d, prev));
                    }
                }
                let Some((dist, prev)) = called else {
                    n.log("distribution not signed: the case calls for none");
                    continue;
                };
                if dist.compute_txid() != t.compute_txid() {
                    n.log("distribution not signed: not the one the case's log calls for");
                    continue;
                }
                let secp = Secp256k1::new();
                let sigs: Vec<String> = (0..dist.input.len())
                    .filter_map(|i| rp.distribution_digest(&dist, &prev, i))
                    .map(|d| {
                        hex::encode(
                            secp.sign_schnorr(
                                &bitcoin::secp256k1::Message::from_digest(d),
                                &n.keys,
                            )
                            .serialize(),
                        )
                    })
                    .collect();
                n.log(&format!(
                    "signed the seizure distribution of {} ({} inputs, {} sats from {} forfeitures)",
                    crate::pre(&case_id, 8),
                    sigs.len(),
                    pens.iter().map(|p| p.amount).sum::<u64>(),
                    pens.len()
                ));
                n.send_case(
                    case_id,
                    std::slice::from_ref(&env.sender),
                    Msg::SeizureSig {
                        case_id: case_id.clone(),
                        txid: dist.compute_txid().to_string(),
                        sigs,
                    },
                    false,
                );
            }
            Msg::ProtectedChildSig { case_id, .. } | Msg::ProtectedChild { case_id, .. } => {
                let cid = case_id.clone();
                if let Some(v) = view.as_ref() {
                    process_protected_children(
                        &mut n,
                        v,
                        &archive_dir,
                        &alerts,
                        &mut rosters,
                        &mut protected_st,
                        &cid,
                    );
                }
            }
            _ => {}
        }
    }
}

// =================================================================== shared by the signers

// Stable across direct relay receipt and RosterOmission re-delivery.
fn signed_accept_hash(raw: &[u8]) -> String {
    case::signed_accept_hash(raw)
}

fn event_raw_bytes(cid: &str, ck: Option<[u8; 32]>, ev: &crate::nostr::Event) -> Vec<u8> {
    let Some(raw) = wire::unb64(&ev.content) else {
        return vec![];
    };
    if ev.tag("enc") == Some("1") {
        ck.and_then(|k| wire::decrypt(&k, cid.as_bytes(), &raw))
            .unwrap_or_default()
    } else {
        raw
    }
}

enum WaitRosterResult {
    Confirmed(usize),
    Superseded((Rostered, Vec<u8>)),
    Timeout(String),
}

/// Runs both signing rounds for this signer over the relays and completes the set.
/// Returns the set, or a `SignSetError` carrying any provable fault evidence for the caller.
/// Waits until a threshold of the pool's members has confirmed this exact roster (`RosterAck` with
/// `set_version`, `reissue`, and `bound`), OR returns early if the caller publishes a superseding roster.
fn wait_roster_acks(n: &mut Node, view: &pool::PoolView, a: &Alerted, r: &Rostered) -> WaitRosterResult {
    let want = hex::encode(case::roster_ack_id(a, r));
    let ids: std::collections::HashSet<String> = view.identities().into_iter().collect();
    let (c, v, ri) = (a.case_hex.clone(), r.set_version, r.reissue);
    let mut acks = std::collections::HashSet::new();
    let mut superseded: Option<(Rostered, Vec<u8>)> = None;
    let t = view.t;
    let got = collect_saving(
        n,
        a,
        secs(crate::slow(60)),
        |env, ev| match &env.msg {
            Msg::RosterAck { case_id, set_version, reissue, bound }
                if *case_id == c && *set_version == v && *reissue == ri && *bound == want && ids.contains(&env.sender) =>
            {
                acks.insert(env.sender.clone()).then_some(true)
            }
            Msg::Roster { case_id, set_version, reissue, .. }
                if env.sender == a.caller
                    && *case_id == c
                    && (*set_version > v || (*set_version == v && *reissue > ri)) =>
            {
                if superseded.is_none() {
                    if let Some(nr) = Rostered::from_msg(&env.msg) {
                        let raw = wire::unb64(&ev.content)
                            .and_then(|raw| {
                                if ev.tag("enc") == Some("1") {
                                    None
                                } else {
                                    Some(raw)
                                }
                            })
                            .unwrap_or_default();
                        superseded = Some((nr, raw));
                        return Some(false);
                    }
                }
                None
            }
            _ => None,
        },
        |items| items.contains(&false) || items.iter().filter(|x| **x).count() >= t,
    );
    if let Some(pair) = superseded {
        return WaitRosterResult::Superseded(pair);
    }
    let count = got.into_iter().filter(|x| *x).count();
    if count >= view.t {
        WaitRosterResult::Confirmed(count)
    } else {
        WaitRosterResult::Timeout(format!("{count} of {} pool members confirmed the roster", view.t))
    }
}

fn collect_accept_witnesses(
    n: &mut Node,
    view: &pool::PoolView,
    case_id: &str,
    set_version: u32,
    max_wait: Duration,
    out: &mut HashMap<String, String>,
) {
    let ids: std::collections::HashSet<String> = view.identities().into_iter().collect();
    if ids.is_empty() || out.len() >= ids.len() {
        return;
    }
    let deadline = Instant::now() + max_wait;
    loop {
        if out.len() >= ids.len() {
            break;
        }
        let left = deadline.saturating_duration_since(Instant::now());
        let got = n.wait(left.min(Duration::from_millis(250)), |env, ev| {
            if !ids.contains(&env.sender) {
                return None;
            }
            match &env.msg {
                Msg::AcceptWitness {
                    case_id: cid,
                    set_version: sv,
                    ..
                } if *cid == case_id && *sv == set_version => {
                    let raw = event_raw_bytes(case_id, None, ev);
                    if raw.is_empty() || wire::verify(&raw).is_err() {
                        return None;
                    }
                    Some((env.sender.clone(), wire::b64(&raw)))
                }
                _ => None,
            }
        });
        if let Some((sender, b64_raw)) = got {
            out.entry(sender).or_insert(b64_raw);
            continue;
        }
        if Instant::now() >= deadline {
            break;
        }
    }
}

enum CallerRosterWait {
    Confirmed(usize),
    Omission {
        missing_accepts: Vec<String>,
        missing_witnesses: Vec<String>,
        omission_digests: Vec<String>,
    },
    Timeout(String),
}

fn wait_caller_roster_acks(
    n: &mut Node,
    view: &pool::PoolView,
    a: &Alerted,
    r: &Rostered,
) -> CallerRosterWait {
    let want = hex::encode(case::roster_ack_id(a, r));
    let want_digest = hex::encode(case::roster_digest(a, r));
    let ids: std::collections::HashSet<String> = view.identities().into_iter().collect();
    let (c, v, ri) = (a.case_hex.clone(), r.set_version, r.reissue);
    let mut acks = std::collections::HashSet::new();
    let mut omission_senders = std::collections::HashSet::new();
    let mut missing_accepts: Vec<String> = Vec::new();
    let mut missing_witnesses: Vec<String> = Vec::new();
    let mut omission_digests: Vec<String> = Vec::new();
    let mut first_omission_at: Option<Instant> = None;
    let quorum_impossible_nacks = ids.len().saturating_sub(view.t) + 1;
    let deadline = Instant::now() + secs(crate::slow(60));
    enum CallerAckEv {
        Ack(String),
        Omit(String, Vec<String>, Vec<String>, String),
    }
    loop {
        if acks.len() >= view.t {
            return CallerRosterWait::Confirmed(acks.len());
        }
        let have_payload = !omission_digests.is_empty()
            && (!missing_accepts.is_empty() || !missing_witnesses.is_empty());
        if omission_senders.len() >= quorum_impossible_nacks && have_payload {
            return CallerRosterWait::Omission {
                missing_accepts,
                missing_witnesses,
                omission_digests,
            };
        }
        let now = Instant::now();
        if now >= deadline {
            break;
        }
        if let Some(t_om) = first_omission_at {
            if t_om.elapsed() >= Duration::from_secs(3) && have_payload {
                return CallerRosterWait::Omission {
                    missing_accepts,
                    missing_witnesses,
                    omission_digests,
                };
            }
        }
        let step_wait = deadline
            .saturating_duration_since(now)
            .min(Duration::from_millis(400));
        let got = n.wait(step_wait, |env, ev| {
            if !ids.contains(&env.sender) {
                return None;
            }
            match &env.msg {
                Msg::RosterAck { case_id, set_version, reissue, bound }
                    if *case_id == c && *set_version == v && *reissue == ri && *bound == want =>
                {
                    Some(CallerAckEv::Ack(env.sender.clone()))
                }
                Msg::RosterOmission {
                    case_id,
                    set_version,
                    reissue,
                    roster_digest,
                    missing_accepts,
                    missing_witnesses,
                    ..
                } if *case_id == c
                    && *set_version == v
                    && *reissue == ri
                    && *roster_digest == want_digest =>
                {
                    let raw = event_raw_bytes(&c, None, ev);
                    if raw.is_empty() {
                        return None;
                    }
                    let dig = hex::encode(case::roster_omission_digest(&raw));
                    Some(CallerAckEv::Omit(
                        env.sender.clone(),
                        missing_accepts.clone(),
                        missing_witnesses.clone(),
                        dig,
                    ))
                }
                _ => None,
            }
        });
        if let Some(ev) = got {
            match ev {
                CallerAckEv::Ack(sender) => {
                    acks.insert(sender);
                }
                CallerAckEv::Omit(sender, accs, wits, dig) => {
                    omission_senders.insert(sender);
                    if first_omission_at.is_none() {
                        first_omission_at = Some(Instant::now());
                    }
                    if !omission_digests.contains(&dig) {
                        omission_digests.push(dig);
                    }
                    for a_b64 in accs {
                        if !missing_accepts.contains(&a_b64) {
                            missing_accepts.push(a_b64);
                        }
                    }
                    for w_b64 in wits {
                        if !missing_witnesses.contains(&w_b64) {
                            missing_witnesses.push(w_b64);
                        }
                    }
                }
            }
        }
    }
    if !omission_digests.is_empty()
        && (!missing_accepts.is_empty() || !missing_witnesses.is_empty())
    {
        CallerRosterWait::Omission {
            missing_accepts,
            missing_witnesses,
            omission_digests,
        }
    } else {
        CallerRosterWait::Timeout(format!(
            "{} of {} pool members confirmed the roster",
            acks.len(),
            view.t
        ))
    }
}

struct SignSetError {
    message: String,
    signer_idx: Option<usize>,
    fault: Option<wire::SigningFaultProof>,
}

/// Signs a roster's set with the others. Returns it with every signer's signed nonces and this signer's
/// signed partials: what shows anyone that it did its part.
#[allow(clippy::type_complexity)]
fn sign_set(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    my_index: usize,
    sk: &Scalar,
    corrupt: bool,
) -> Result<(bitaid_core::presign::IncidentSet, Vec<String>, String), SignSetError> {
    let err_plain = |msg: String| SignSetError {
        message: msg,
        signer_idx: None,
        fault: None,
    };
    let mut set = case::build_set(a, r);
    let parties: Vec<String> = std::iter::once(a.caller.clone())
        .chain(r.seats.iter().cloned())
        .collect();
    let nsig = parties.len();
    let t0 = Instant::now();
    let mut st = set.round1(sk);
    let c = a.case_hex.clone();
    let v = r.set_version;
    let my_nonces: Vec<String> = st
        .pubnonces
        .iter()
        .map(|p| hex::encode(p.serialize()))
        .collect();
    if a.stall.is_some() && my_index > 0 {
        // --no-part (a test): a seat that takes its place and then says nothing
        if flag("--no-part") {
            return Err(err_plain("(test) this seat does not do its part".into()));
        }
        n.send_case(&c, &[], Msg::SeatPart { case_id: c.clone(), incident: r.incident_txid.to_string(), nonces: my_nonces.clone() }, false);
    }
    n.send_case(
        &c,
        &[],
        Msg::SigNonces {
            case_id: c.clone(),
            set_version: v,
            signer: my_index as u8,
            nonces: my_nonces,
        },
        true,
    );
    let p2 = parties.clone();
    let sign_ck = n.case_keys.get(&c).copied();
    let got = collect_saving(
        n,
        a,
        secs(120),
        |env, ev| match &env.msg {
            Msg::SigNonces {
                case_id,
                set_version,
                signer,
                nonces,
            } if *case_id == c
                && *set_version == v
                && p2.get(*signer as usize) == Some(&env.sender) =>
            {
                let pn: Option<Vec<PubNonce>> = nonces
                    .iter()
                    .map(|h| PubNonce::from_bytes(&hex::decode(h).ok()?).ok())
                    .collect();
                let raw = event_raw_bytes(&c, sign_ck, ev);
                Some((*signer as usize, pn?, raw))
            }
            _ => None,
        },
        |v| v.iter().map(|x| x.0).collect::<std::collections::HashSet<_>>().len() >= nsig,
    );
    let mut all_nonces: Vec<Option<(Vec<PubNonce>, Vec<u8>)>> = vec![None; nsig];
    for (i, pn, raw) in got {
        if let Some((prev_pn, prev_raw)) = &all_nonces[i] {
            if *prev_pn != pn {
                return Err(SignSetError {
                    message: format!("signer {i}: two different nonce sets"),
                    signer_idx: Some(i),
                    fault: Some(wire::SigningFaultProof::NonceEquivocation {
                        seat: parties[i].clone(),
                        set_version: v,
                        first: wire::b64(prev_raw),
                        second: wire::b64(&raw),
                    }),
                });
            }
        }
        all_nonces[i] = Some((pn, raw));
    }
    let mut nonce_vecs = Vec::with_capacity(nsig);
    let mut nonce_raws = Vec::with_capacity(nsig);
    for (i, item) in all_nonces.into_iter().enumerate() {
        let Some((pn, raw)) = item else {
            return Err(SignSetError {
                message: format!("signer {i}: no nonces"),
                signer_idx: Some(i),
                fault: Some(wire::SigningFaultProof::SilentTimeout {
                    seat: parties[i].clone(),
                    set_version: v,
                }),
            });
        };
        nonce_vecs.push(pn);
        nonce_raws.push(wire::b64(&raw));
    }
    let all_nonces = nonce_vecs;
    let mut parts = set.round2(sk, &mut st, &all_nonces).map_err(err_plain)?;
    if corrupt {
        parts.swap(0, 1);
        n.log("sending corrupted partial signatures (test)");
    }
    let mine: Vec<String> = parts.iter().map(|p| hex::encode(p.serialize())).collect();
    let view = |ns: &[Vec<PubNonce>]| {
        let mut b = vec![];
        for x in ns.iter().flatten() {
            b.extend(x.serialize());
        }
        { use bitcoin::hashes::Hash as _; hex::encode(bitcoin::hashes::sha256::Hash::hash(&b).to_byte_array()) }
    };
    let my_view = view(&all_nonces);
    n.send_case(
        &c,
        &[],
        Msg::SigPartials {
            case_id: c.clone(),
            set_version: v,
            signer: my_index as u8,
            partials: mine,
            seen: my_view.clone(),
        },
        true,
    );
    let p2 = parties.clone();
    let got = collect_saving(
        n,
        a,
        secs(120),
        |env, ev| match &env.msg {
            Msg::SigPartials {
                case_id,
                set_version,
                signer,
                partials,
                seen,
            } if *case_id == c
                && *set_version == v
                && p2.get(*signer as usize) == Some(&env.sender) =>
            {
                let ps: Option<Vec<PartialSignature>> = partials
                    .iter()
                    .map(|h| MaybeScalar::from_slice(&hex::decode(h).ok()?).ok())
                    .collect();
                let raw = event_raw_bytes(&c, sign_ck, ev);
                Some((*signer as usize, ps?, seen.clone(), raw))
            }
            _ => None,
        },
        |v| v.iter().map(|x| x.0).collect::<std::collections::HashSet<_>>().len() >= nsig,
    );
    // a signer that signed with other nonces than mine: someone sent different nonces to different
    // parties. Every nonce message is signed and reaches every party, so the one who sent two is
    // found in the log, and blamed; never the signer who was misled (review finding)
    if got.iter().any(|x| !x.2.is_empty() && x.2 != my_view) {
        let until = Instant::now() + secs(60);
        loop {
            let mut sets: HashMap<usize, Vec<(String, String)>> = HashMap::new();
            for e in &n.history {
                if let Msg::SigNonces { case_id, set_version, signer, nonces } = &e.msg {
                    if *case_id == c && *set_version == v && p2.get(*signer as usize) == Some(&e.sender) {
                        let s = sets.entry(*signer as usize).or_default();
                        let k = nonces.concat();
                        if !s.iter().any(|(kk, _)| *kk == k) {
                            let b64 = wire::b64(&wire::sign(&n.keys, e.height, e.msg.clone()));
                            let _ = b64;
                            s.push((k, String::new()));
                        }
                    }
                }
            }
            if let Some((i, _)) = sets.iter().find(|x| x.1.len() > 1) {
                return Err(SignSetError {
                    message: format!("signer {i}: two different nonce sets"),
                    signer_idx: Some(*i),
                    fault: None,
                });
            }
            if Instant::now() >= until {
                return Err(err_plain("signers saw different nonces; no one's second set has arrived".into()));
            }
            n.collect(Duration::from_secs(2), |_, _| None::<()>, |_| false);
        }
    }
    let mut all_parts: Vec<Option<(Vec<PartialSignature>, Vec<u8>)>> = vec![None; nsig];
    for (i, p, _, raw) in got {
        if let Some((prev_p, prev_raw)) = &all_parts[i] {
            if *prev_p != p {
                return Err(SignSetError {
                    message: format!("signer {i}: two different partial signature sets"),
                    signer_idx: Some(i),
                    fault: Some(wire::SigningFaultProof::PartialEquivocation {
                        seat: parties[i].clone(),
                        set_version: v,
                        first: wire::b64(prev_raw),
                        second: wire::b64(&raw),
                    }),
                });
            }
        }
        all_parts[i] = Some((p, raw));
    }
    let mut part_vecs = Vec::with_capacity(nsig);
    let mut part_raws = Vec::with_capacity(nsig);
    for (i, item) in all_parts.into_iter().enumerate() {
        let Some((ps, raw)) = item else {
            return Err(SignSetError {
                message: format!("signer {i}: no partial signatures"),
                signer_idx: Some(i),
                fault: Some(wire::SigningFaultProof::SilentTimeout {
                    seat: parties[i].clone(),
                    set_version: v,
                }),
            });
        };
        part_vecs.push(ps);
        part_raws.push(wire::b64(&raw));
    }
    let all_parts = part_vecs;
    if let Err(e) = set.finish(&all_nonces, &all_parts) {
        let bad_j = (0..nsig).find(|&j| set.verify_signer_partials(j, &all_nonces, &all_parts[j]).is_err());
        let fault = bad_j.map(|j| wire::SigningFaultProof::BadPartial {
            seat: parties[j].clone(),
            set_version: v,
            sig_nonces: nonce_raws.clone(),
            sig_partial: part_raws[j].clone(),
        });
        return Err(SignSetError {
            message: e,
            signer_idx: bad_j,
            fault,
        });
    }
    n.log(&format!(
        "set v{v} complete: {} payouts + {} refunds, {} signers, {:.2} s",
        set.len(),
        set.refunds.len(),
        nsig,
        t0.elapsed().as_secs_f64()
    ));
    let mine = part_raws.swap_remove(my_index);
    Ok((set, nonce_raws, mine))
}

/// Interactive multi-party MuSig2 cooperative close exchange for exact outputs in one tx (PR #64).
pub fn coop_close_exchange(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    my_index: usize,
    sk: &Scalar,
    outs: Vec<(u64, bitcoin::ScriptBuf)>,
    wait: Duration,
) -> Result<bitcoin::Transaction, String> {
    let sess = case::CoopCloseSession::new(a, r, outs);
    let parties: Vec<String> = std::iter::once(a.caller.clone())
        .chain(r.seats.iter().cloned())
        .collect();
    let nsig = parties.len();
    let (secs_n, pubs_n) = sess.round1(sk);
    let c = a.case_hex.clone();
    let v = r.set_version;
    let oh = sess.outs_hash.clone();
    let my_nonces: Vec<String> = pubs_n.iter().map(|p| hex::encode(p.serialize())).collect();
    n.send_case(
        &c,
        &[],
        Msg::CoopCloseNonces {
            case_id: c.clone(),
            set_version: v,
            outs_hash: oh.clone(),
            signer: my_index as u8,
            nonces: my_nonces,
        },
        true,
    );
    let p2 = parties.clone();
    let got = n.collect(
        wait,
        |env, _| match &env.msg {
            Msg::CoopCloseNonces {
                case_id,
                set_version,
                outs_hash,
                signer,
                nonces,
            } if *case_id == c
                && *set_version == v
                && *outs_hash == oh
                && p2.get(*signer as usize) == Some(&env.sender) =>
            {
                let pn: Option<Vec<PubNonce>> = nonces
                    .iter()
                    .map(|h| PubNonce::from_bytes(&hex::decode(h).ok()?).ok())
                    .collect();
                Some((*signer as usize, pn?))
            }
            _ => None,
        },
        |collected| {
            collected
                .iter()
                .map(|x| x.0)
                .collect::<std::collections::HashSet<_>>()
                .len()
                >= nsig
        },
    );
    let mut all_nonces: Vec<Option<Vec<PubNonce>>> = vec![None; nsig];
    for (i, pn) in got {
        if all_nonces[i].as_ref().is_some_and(|x| *x != pn) {
            return Err(format!("signer {i}: two different coop-close nonce sets"));
        }
        all_nonces[i] = Some(pn);
    }
    let all_nonces: Vec<Vec<PubNonce>> = all_nonces
        .into_iter()
        .enumerate()
        .map(|(i, x)| x.ok_or(format!("signer {i}: no coop-close nonces")))
        .collect::<Result<_, _>>()?;
    let parts = sess.round2(sk, secs_n, &all_nonces)?;
    let mine: Vec<String> = parts.iter().map(|p| hex::encode(p.serialize())).collect();
    let my_view = {
        use bitcoin::hashes::Hash as _;
        let mut b = Vec::new();
        for x in all_nonces.iter().flatten() {
            b.extend(x.serialize());
        }
        hex::encode(bitcoin::hashes::sha256::Hash::hash(&b).to_byte_array())
    };
    n.send_case(
        &c,
        &[],
        Msg::CoopClosePartials {
            case_id: c.clone(),
            set_version: v,
            outs_hash: oh.clone(),
            signer: my_index as u8,
            partials: mine,
            seen: my_view.clone(),
        },
        true,
    );
    let p2 = parties;
    let got = n.collect(
        wait,
        |env, _| match &env.msg {
            Msg::CoopClosePartials {
                case_id,
                set_version,
                outs_hash,
                signer,
                partials,
                seen,
            } if *case_id == c
                && *set_version == v
                && *outs_hash == oh
                && p2.get(*signer as usize) == Some(&env.sender) =>
            {
                let ps: Option<Vec<PartialSignature>> = partials
                    .iter()
                    .map(|h| MaybeScalar::from_slice(&hex::decode(h).ok()?).ok())
                    .collect();
                Some((*signer as usize, ps?, seen.clone()))
            }
            _ => None,
        },
        |collected| {
            collected
                .iter()
                .map(|x| x.0)
                .collect::<std::collections::HashSet<_>>()
                .len()
                >= nsig
        },
    );
    if got.iter().any(|x| !x.2.is_empty() && x.2 != my_view) {
        return Err("signers saw different coop-close nonces".into());
    }
    let mut all_parts: Vec<Option<Vec<PartialSignature>>> = vec![None; nsig];
    for (i, p, _) in got {
        if all_parts[i].as_ref().is_some_and(|x| *x != p) {
            return Err(format!("signer {i}: two different coop-close partial sets"));
        }
        all_parts[i] = Some(p);
    }
    let all_parts: Vec<Vec<PartialSignature>> = all_parts
        .into_iter()
        .enumerate()
        .map(|(i, x)| x.ok_or(format!("signer {i}: no coop-close partials")))
        .collect::<Result<_, _>>()?;
    sess.finalize(&all_nonces, &all_parts)
}

/// Attempts an opt-in interactive MuSig2 cooperative close (`--coop-close`) before falling back to
/// oracle attestation. Immediately returns `None` unless `--coop-close` is enabled.
fn maybe_coop_close(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    my_index: usize,
    sk: &Scalar,
    broadcast: bool,
) -> Option<(bitcoin::Transaction, Vec<(u64, bitcoin::ScriptBuf)>)> {
    if !flag("--coop-close") {
        return None;
    }
    let c = a.case_hex.clone();
    let wait = secs(num("--coop-close-wait", 20u64));
    let deadline = Instant::now() + wait;
    let ballots = loop {
        let mine: Vec<&wire::Envelope> = n
            .history
            .iter()
            .filter(|e| e.msg.case_id() == Some(c.as_str()))
            .collect();
        if let Some(v) = arb::attending_vote(&mine, a, r, &n.rpc) {
            if v.close.is_some() && v.ballots.len() == r.seats.len() {
                break r
                    .seats
                    .iter()
                    .filter_map(|s| v.ballots.get(s).cloned())
                    .collect::<Vec<_>>();
            }
        }
        if Instant::now() >= deadline {
            n.log("cooperative close timed out waiting for complete attending vote; falling back to oracle");
            return None;
        }
        let _ = n.wait(Duration::from_millis(500), |_, _| None::<()>);
    };
    let parties = case::terms(a, r).parties;
    let Some(exact) = crate::settle::exact_cooperative_outputs(
        r.seats.len(),
        a.template.pots,
        &a.template,
        &parties,
        &ballots,
        &[],
    ) else {
        n.log("no unanimous exact cooperative outputs (escalating/dispute); falling back to oracle");
        return None;
    };
    let outs = exact.merged;
    match coop_close_exchange(n, a, r, my_index, sk, outs.clone(), wait) {
        Ok(tx) => {
            if broadcast && !n.rpc.knows(&tx.compute_txid()) {
                if let Err(e) = n.rpc.package(&tx) {
                    n.log(&format!("cooperative close broadcast note: {e}"));
                }
            }
            Some((tx, outs))
        }
        Err(e) => {
            n.log(&format!(
                "cooperative close skipped ({e}); falling back to oracle attestation"
            ));
            None
        }
    }
}

/// Waits for the oracle's attestations and completes and broadcasts the matching payouts.
/// How long to wait for the attested outcome: `--settle-wait` seconds, but never less than the
/// case's own windows (attending vote, reveal, dispute and review delay, plus a few blocks for the
/// pool to attest) at twice the chain's block spacing. A fixed wait in seconds ran out on a slower
/// chain seconds before the attestation came, and then no one broadcast the payouts.
fn settle_wait(n: &Node, a: &Alerted) -> Duration {
    let t = &a.template;
    let blocks = (t.endpoint_blocks + t.commit_blocks + t.reveal_blocks + t.dispute_blocks + t.review_delay + 6) as u64;
    let block_secs: u64 = match &n.light {
        Some(cl) => cl.median_block_spacing_secs().max(1),
        None => match n.rpc.network() {
            bitcoin::Network::Regtest => 2,
            _ => 600,
        },
    };
    secs(num("--settle-wait", 7200u64).max(blocks * block_secs * 2))
}

fn find_verified_protected_child(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    p: Pot,
    parent_txid: bitcoin::Txid,
    wait_secs: u64,
) -> Option<Transaction> {
    let tpl = case::protected_template(a, r)?;
    let pot_val = a.template.pots[p.index()];
    let pot_u8 = p.index() as u8;
    let verify_hex = |tx_hex: &str| -> Option<Transaction> {
        let tx = deserialize_hex::<Transaction>(tx_hex).ok()?;
        bitaid_core::protected::verify_child_before_parent_release(
            &tpl,
            parent_txid,
            pot_val,
            &tx,
            true,
            bitaid_core::outputs::PROTECTED_COLD_DELAY,
        )
        .ok()?;
        Some(tx)
    };
    let check_hist = |n: &Node| -> Option<Transaction> {
        n.history.iter().rev().find_map(|ev| match &ev.msg {
            Msg::ProtectedChild { case_id, pot, tx }
                if *case_id == a.case_hex && *pot == pot_u8 =>
            {
                verify_hex(tx)
            }
            _ => None,
        })
    };
    if let Some(tx) = check_hist(n) {
        return Some(tx);
    }
    if wait_secs == 0 {
        return None;
    }
    let half = wait_secs / 2;
    let (c, tip) = (a.case_hex.clone(), n.tip());
    if let Some(tx) = n.wait(secs(crate::reply(half.max(1))), |env, _| match &env.msg {
        Msg::ProtectedChild { case_id, pot, tx } if *case_id == c && *pot == pot_u8 => {
            verify_hex(tx)
        }
        _ => None,
    }) {
        return Some(tx);
    }
    n.fetch_case(&c, tip, true);
    if let Some(tx) = check_hist(n) {
        return Some(tx);
    }
    n.wait(secs(crate::reply((wait_secs - half).max(1))), |env, _| match &env.msg {
        Msg::ProtectedChild { case_id, pot, tx } if *case_id == c && *pot == pot_u8 => {
            verify_hex(tx)
        }
        _ => None,
    })
}

fn settle(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    set: &bitaid_core::presign::IncidentSet,
    view: &PoolView,
    broadcast: bool,
) -> Option<Vec<(Pot, String)>> {
    let pots: Vec<u8> = Pot::ALL
        .into_iter()
        .filter(|p| a.template.pots[p.index()] > 0)
        .map(|p| p.index() as u8)
        .collect();
    // the nonce index of each pot, from the points the set was signed against
    let indices: Vec<u32> = set
        .terms
        .oracle_nonces
        .iter()
        .map(|r| {
            view.batch
                .r
                .iter()
                .position(|x| x == r)
                .map(|j| j as u32)
                .unwrap_or(u32::MAX)
        })
        .collect();
    let (got, notes) = pool::attestations(
        n,
        view,
        &a.case_hex,
        &pots,
        &indices,
        // the outcome is attested once the case is final, which may be several tiers on: waited for
        // as long as a case may take, and over as soon as the attestations come
        settle_wait(n, a),
    );
    for note in &notes {
        n.log(note);
    }
    if notes.iter().any(|x| x.starts_with("deadlock")) {
        n.check(
            "no tier reached a verdict and no party re-rolled the last: the deadlock stands, and the incident output closes by its refund locktime (§10.5)",
            true,
            "",
        );
        return None;
    }
    let liars: Vec<&String> = notes
        .iter()
        .filter(|x| x.contains("different outcome"))
        .collect();
    if !liars.is_empty() {
        n.check(
            &format!("{} attestation share(s) for a different outcome caught and kept as evidence; t honest shares still combined", liars.len()),
            got.len() == pots.len(),
            "",
        );
    }
    let mut out = Vec::new();
    let mut protected_parents: Vec<(Pot, bitcoin::Txid)> = Vec::new();
    for (pot, (m, sc)) in got {
        let p = Pot::ALL[pot as usize];
        let Some(payout) = set.payouts.iter().find(|x| {
            x.ending.pot == p && x.ending.message(&set.bound, set.terms.set_version) == m
        }) else {
            n.check(
                &format!(
                    "{}: attested outcome is one of the pre-signed endings",
                    p.name()
                ),
                false,
                "",
            );
            continue;
        };
        let label = payout.ending.label.clone();
        let is_protected = payout.ending.kind == bitaid_core::endings::EndingKind::Protected;
        match set.complete(p, &label, sc) {
            Some(tx) => {
                if broadcast {
                    // another party may have broadcast it first: then it is already in the mempool or a block.
                    // Under `BITAID_CHAIN=core`, check via a single `LightAsk` (payout txid + pot outpoint)
                    // instead of `n.rpc.knows` (which falls back to block-by-block `Rpc::sync_now`).
                    let txid = tx.compute_txid();
                    let pot_op = tx.input.first().map(|i| i.previous_output);
                    let known = |n: &Node| {
                        if let Some(cl) = &n.light {
                            use crate::light_client::ChainSource;
                            let ops: Vec<String> = pot_op.iter().map(|o| o.to_string()).collect();
                            let now_ts = std::time::SystemTime::now()
                                .duration_since(std::time::UNIX_EPOCH)
                                .unwrap_or_default()
                                .as_secs() as u32;
                            let _ = cl.sync_once_at(
                                vec![txid.to_string()],
                                ops,
                                None,
                                0,
                                Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                                now_ts,
                            );
                            cl.confirmations(&txid) > 0
                                || pot_op.is_some_and(|op| {
                                    cl.output_status(&op)
                                        .is_some_and(|(unspent, _, _, _)| !unspent)
                                })
                        } else {
                            n.rpc.knows(&txid)
                        }
                    };
                    let (ok, how) = if known(n) {
                        (true, "already broadcast by another party".to_string())
                    } else {
                        match n.rpc.package(&tx) {
                            Ok(_) => (true, String::new()),
                            // if this node cannot pay the fee, another party's broadcast still settles it
                            Err(e) => {
                                // (an hour at public-signet scale: a phone on Tor can take that long to come back)
                                let mut k = false;
                                let end = Instant::now() + secs(crate::slow(120));
                                while Instant::now() < end {
                                    if known(n) {
                                        k = true;
                                        break;
                                    }
                                    std::thread::sleep(Duration::from_secs(5));
                                }
                                (
                                    k,
                                    if k {
                                        "broadcast by another party first".to_string()
                                    } else {
                                        e
                                    },
                                )
                            }
                        }
                    };
                    n.check(
                        &format!(
                            "{}: \"{label}\" completed by the attestation and broadcast",
                            p.name()
                        ),
                        ok,
                        &how,
                    );
                    if !ok {
                        continue;
                    }
                    if is_protected {
                        protected_parents.push((p, txid));
                    }
                } else {
                    n.check(
                        &format!("{}: \"{label}\" completes with the attestation", p.name()),
                        true,
                        "",
                    );
                }
                out.push((p, label));
            }
            None => n.check(
                &format!("{}: attestation completes the payout", p.name()),
                false,
                &label,
            ),
        }
    }
    if broadcast && !protected_parents.is_empty() {
        if n.light.is_none() {
            let parent_txids: Vec<bitcoin::Txid> =
                protected_parents.iter().map(|(_, txid)| *txid).collect();
            n.rpc.confirm(&parent_txids);
        }
        for (p, parent_txid) in protected_parents {
            let Some(child) = find_verified_protected_child(n, a, r, p, parent_txid, 30) else {
                n.check(
                    &format!("{}: protected distribution child broadcast", p.name()),
                    false,
                    "signed protected child not received",
                );
                continue;
            };
            let child_txid = child.compute_txid();
            let (ok, how) = if n.light.is_some() {
                (true, "light client deferred".to_string())
            } else if n.rpc.knows(&child_txid) {
                (true, "already broadcast by another party".to_string())
            } else {
                match n.rpc.package(&child) {
                    Ok(_) => (true, child_txid.to_string()),
                    Err(e) => {
                        let mut k = false;
                        let end = Instant::now() + secs(crate::slow(120));
                        while Instant::now() < end {
                            if n.rpc.knows(&child_txid) {
                                k = true;
                                break;
                            }
                            std::thread::sleep(Duration::from_secs(5));
                        }
                        (
                            k,
                            if k {
                                "broadcast by another party first".to_string()
                            } else {
                                e
                            },
                        )
                    }
                }
            };
            n.check(
                &format!("{}: protected distribution child broadcast", p.name()),
                ok,
                &how,
            );
        }
        if flag("--mine") {
            n.rpc.mine(1).ok();
        }
    }
    Some(out)
}

fn class_of(s: &str) -> Class {
    match s.trim() {
        "I" => Class::Intervention,
        "D" => Class::Documentation,
        "P" => Class::Present,
        _ => Class::None,
    }
}

/// A ballot from what the attendee says of each seat: exactly one class per seat, each `I`, `D` or
/// `N`, or no ballot at all.
fn ballot_of(seats: usize, classes: &[String], achieved: bool, misuse: bool) -> Option<Ballot> {
    if classes.len() != seats || !classes.iter().all(|c| matches!(c.trim(), "I" | "D" | "N")) {
        return None;
    }
    Some(Ballot {
        acts: (0..seats).map(|i| Act { seat: i as u8, class: class_of(&classes[i]), footage: None }).collect(),
        outcome_achieved: achieved,
        misuse,
        faults: vec![],
        q4_faults: vec![],
        package_ballots: vec![],
        disputed_items: vec![],
    })
}

fn ballot_from_args(seats: usize, my_seat: usize) -> Ballot {
    // --claim I|D: what this attendee says it did, every other seat --others (default D); this is
    // what a ballot asserts, which may differ from what the footage shows (--act)
    if let Some(me) = arg("--claim") {
        let others = class_of(&arg("--others").unwrap_or("D".into()));
        let acts = (0..seats)
            .map(|i| Act {
                seat: i as u8,
                class: if i == my_seat {
                    class_of(&me)
                } else {
                    others.clone()
                },
                footage: None,
            })
            .collect();
        return Ballot {
            acts,
            outcome_achieved: !flag("--not-achieved"),
            misuse: flag("--misuse"),
            faults: test_faults(),
            q4_faults: test_q4_faults(),
            package_ballots: test_package_ballots(),
            disputed_items: vec![],
        };
    }
    // --ballot "I,I,D" gives every seat's class as this attendee saw it; default: everyone intervened
    let spec = arg("--ballot").unwrap_or_default();
    let classes: Vec<Class> = spec
        .split(',')
        .filter(|s| !s.is_empty())
        .map(|s| match s.trim() {
            "I" => Class::Intervention,
            "D" => Class::Documentation,
            "P" => Class::Present,
            _ => Class::None,
        })
        .collect();
    let acts = (0..seats)
        .map(|i| Act {
            seat: i as u8,
            class: classes.get(i).cloned().unwrap_or(Class::Intervention),
            footage: if i == my_seat {
                Some((String::new(), 0))
            } else {
                None
            },
        })
        .collect();
    Ballot {
        acts,
        outcome_achieved: !flag("--not-achieved"),
        misuse: flag("--misuse"),
        faults: test_faults(),
        q4_faults: test_q4_faults(),
        package_ballots: test_package_ballots(),
        disputed_items: vec![],
    }
}

fn parse_package_code(s: &str) -> Option<bitaid_core::packages::PackageCode> {
    use bitaid_core::packages::PackageCode;
    let norm = s.trim().to_ascii_lowercase();
    if let Ok(n) = norm.parse::<u8>() {
        return PackageCode::from_u8(n);
    }
    match norm.as_str() {
        "security" | "personal-security" | "personal_security" => Some(PackageCode::PersonalSecurity),
        "property" => Some(PackageCode::Property),
        "medical" => Some(PackageCode::Medical),
        "fire" | "hazards" | "fire-and-hazards" | "fire_and_hazards" => {
            Some(PackageCode::FireAndHazards)
        }
        "search" => Some(PackageCode::Search),
        "transport" | "rescue" | "rescue-and-transport" | "rescue_and_transport" => {
            Some(PackageCode::RescueAndTransport)
        }
        "animal" | "animal-rescue" | "animal_rescue" => Some(PackageCode::AnimalRescue),
        "essential" | "assistance" | "essential-assistance" | "essential_assistance" => {
            Some(PackageCode::EssentialAssistance)
        }
        "witness" | "deterrence" | "witness-and-deterrence" | "witness_and_deterrence" => {
            Some(PackageCode::WitnessAndDeterrence)
        }
        _ => None,
    }
}

fn parse_package_list(spec: &str) -> Vec<bitaid_core::packages::PackageCode> {
    let mut out = Vec::new();
    for item in spec.split(',').filter(|s| !s.trim().is_empty()) {
        if let Some(code) = parse_package_code(item) {
            if !out.contains(&code) {
                out.push(code);
            }
        }
    }
    out
}

fn parse_capture_share_arg() -> Result<Option<u16>, String> {
    if let Some(raw) = arg("--capture-share-bps") {
        let bps: u16 = raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid --capture-share-bps \"{raw}\""))?;
        return Ok(Some(bps));
    }
    if let Some(raw) = arg("--capture-share-pct") {
        let pct: u16 = raw
            .trim()
            .parse()
            .map_err(|_| format!("invalid --capture-share-pct \"{raw}\""))?;
        if pct > 50 {
            return Err(format!("capture share {pct}% exceeds maximum 50%"));
        }
        return Ok(Some(pct * 100));
    }
    Ok(None)
}

fn parse_sp1_offer(
    spec: &str,
    pots: [u64; 3],
    intervener_pct: u8,
    good_faith_pct: u8,
    capture_share_bps: Option<u16>,
    max_seats: usize,
) -> Result<bitaid_core::packages::ServiceOffer, String> {
    let mut packages = Vec::new();
    for part in spec.split(',').filter(|s| !s.trim().is_empty()) {
        let segs: Vec<&str> = part.trim().splitn(3, ':').collect();
        if segs.len() < 2 {
            return Err(format!("invalid SP1 package spec \"{part}\" (expected code:bps[:endpoint])"));
        }
        let code = parse_package_code(segs[0])
            .ok_or_else(|| format!("unknown SP1 package code \"{}\"", segs[0]))?;
        let split_bps: u16 = segs[1]
            .trim()
            .parse()
            .map_err(|_| format!("invalid split_bps \"{}\"", segs[1]))?;
        let endpoint = segs
            .get(2)
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
            .unwrap_or_else(|| format!("{:?}-endpoint", code));
        packages.push(bitaid_core::packages::PackageSpec {
            code,
            endpoint,
            split_bps,
        });
    }
    let has_p01 = packages
        .iter()
        .any(|p| p.code == bitaid_core::packages::PackageCode::PersonalSecurity);
    let effective_capture_bps = match capture_share_bps {
        Some(v) => v,
        None if has_p01 => bitaid_core::packages::DEFAULT_CAPTURE_SHARE_BPS,
        None => 0,
    };
    let offer = bitaid_core::packages::ServiceOffer {
        catalogue_version: bitaid_core::packages::SP1_CATALOGUE_VERSION,
        packages,
        caller_bounty: pots[2],
        caller_reward: pots[1],
        intervener_pct,
        good_faith_pct,
        capture_share_bps: effective_capture_bps,
        max_seats,
        frozen: false,
        insurer_layers: vec![],
    };
    offer.validate()?;
    Ok(offer)
}

fn test_package_ballots() -> Vec<bitaid_core::packages::PackageBallot> {
    let Some(raw) = arg("--sp1-ballots")
        .or_else(|| crate::config::var("BITAID_TEST_SP1_BALLOTS").ok())
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
    else {
        return vec![];
    };
    let json_text = if let Some(path) = raw.strip_prefix('@') {
        std::fs::read_to_string(path).unwrap_or_else(|e| panic!("read {path}: {e}"))
    } else {
        raw
    };
    serde_json::from_str(&json_text)
        .unwrap_or_else(|e| panic!("invalid --sp1-ballots / BITAID_TEST_SP1_BALLOTS JSON: {e}"))
}

/// (tests) Seats a verdict finds Q4: `--q4` or BITAID_TEST_Q4, as "seat,seat". "@path" reads the
/// list from a file when the verdict is formed, so a test can name a seat once the roster is known.
fn test_q4_faults() -> Vec<u8> {
    let raw = arg("--q4").or_else(|| crate::config::var("BITAID_TEST_Q4").ok()).unwrap_or_default();
    let spec = match raw.strip_prefix('@') {
        Some(path) => std::fs::read_to_string(path).unwrap_or_default(),
        None => raw,
    };
    spec.split(',')
        .filter_map(|s| s.trim().parse::<u8>().ok())
        .collect()
}

/// (tests) Fault findings for a ballot or verdict: `--fault` or BITAID_TEST_FAULT, as
/// "seat:severity[:harmed seat]" with severity lapse, misconduct or bannable; several joined by ",".
fn test_faults() -> Vec<wire::Fault> {
    let spec = arg("--fault").or_else(|| crate::config::var("BITAID_TEST_FAULT").ok()).unwrap_or_default();
    spec.split(',')
        .filter_map(|f| {
            let mut it = f.trim().split(':');
            let seat = it.next()?.parse().ok()?;
            let severity = match it.next()? {
                "lapse" => wire::Severity::Lapse,
                "misconduct" => wire::Severity::Misconduct,
                "gross" | "q6" => wire::Severity::GrossNegligence,
                "bannable" => wire::Severity::Bannable,
                _ => return None,
            };
            let harmed = it.next().and_then(|h| h.parse().ok());
            Some(wire::Fault { seat, severity, harmed })
        })
        .collect()
}

/// Signs a responder's pre-signed forfeitures `ds` of `bond` with its scoped key, and with the Home Node's
/// where the bond needs both.
#[allow(clippy::too_many_arguments)]
fn sign_forfeits(
    n: &mut Node,
    a: &Alerted,
    bond: &arb::Bond,
    ds: &[[u8; 32]],
    scoped: &musig2::secp::Scalar,
    scoped_keys: &[String],
    threshold: u8,
    alert_raw: &[u8],
    roster_raw: &[u8],
) -> Result<Vec<String>, String> {
    if bond.policy().devices.len() == 1 && bond.policy().threshold == 1 {
        return Ok(ds.iter().map(|d| hex::encode(sign_bip340(scoped, d))).collect());
    }
    let link = n.client.local_link().ok_or("2-of-2 bond requires local link to Home Node")?;
    let id = hex::encode(rand::random::<[u8; 16]>());
    let req = Msg::ForfeitCosignRequest {
        id: id.clone(),
        case_id: a.case_hex.clone(),
        bond_op: bond.op.to_string(),
        bond_scoped_keys: scoped_keys.to_vec(),
        bond_scoped_threshold: threshold,
        bond_cold: hex::encode(bond.cold.serialize()),
        bond_fallback: bond.fallback,
        bond_payout_spk: bond.payout.to_hex_string(),
        alert_raw: alert_raw.to_vec(),
        roster_raw: roster_raw.to_vec(),
    };
    let signed = wire::sign(&n.keys, 0, req);
    let core = crate::config::var("BITAID_CORE_PEER").ok();
    let target = core.as_deref().and_then(|cp| link.outbound_peers().iter().find(|(_, p)| p == cp).map(|(id, _)| *id));
    match target {
        Some(l) => link.send_to(l, &signed),
        None => link.send_outbound(&signed).map(|_| ()),
    }
    .map_err(|e| format!("send ForfeitCosignRequest failed: {e}"))?;
    let core_key = crate::config::var("BITAID_CORE_KEY").ok().map(|s| s.trim().to_ascii_lowercase()).filter(|s| s.len() == 64);
    let (_, env) = link
        .recv_cosign_reply_for(&id, Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS))
        .ok_or("Home Node timed out waiting for ForfeitCosignReply")?;
    if core_key.is_some_and(|ck| env.sender != ck) {
        return Err("unexpected ForfeitCosignReply sender".into());
    }
    let home = match env.msg {
        Msg::ForfeitCosignReply { ok: true, sigs, .. } if sigs.len() == ds.len() => sigs,
        Msg::ForfeitCosignReply { ok: false, detail, .. } => return Err(format!("Home Node refused: {detail}")),
        _ => return Err("malformed ForfeitCosignReply".into()),
    };
    ds.iter()
        .zip(&home)
        .map(|(d, h)| {
            let h: [u8; 64] = hex::decode(h.trim()).ok().and_then(|b| b.try_into().ok()).ok_or("bad home signature")?;
            let enc = arb::Bond::encode_policy_sigs(&[Some(sign_bip340(scoped, d)), Some(h)]);
            bond.verify_forfeit_sig(d, &enc).then_some(enc).ok_or_else(|| "combined 2-of-2 forfeiture signature failed verification".to_string())
        })
        .collect()
}

fn upload_evidence(
    n: &mut Node,
    a: &Alerted,
    archivists: &[(String, String, String)],
    bytes: usize,
    // the uploader's own key, in a case nobody signed for the caller; otherwise the case's
    own: Option<[u8; 32]>,
) -> usize {
    let c = a.case_hex.clone();
    let key = tagged("Bitaid/evidence-key", own.as_ref().unwrap_or_else(|| &n.case_keys[&c]));
    // simulated footage: a header stating what this recorder actually did (what a camera would show,
    // --act, default I), then filler; arbitrators read it after decrypting
    let mut footage = format!(
        "BITAID-SIMULATED-FOOTAGE recorder={} act={}\n",
        n.me(),
        arg("--act").unwrap_or("I".into())
    )
    .into_bytes();
    footage.extend((footage.len()..bytes).map(|i| (i * 31 % 251) as u8 ^ n.keys.secret_bytes()[0]));
    let blobs = blossom::seal_footage(&key, &c, &footage, 256 * 1024);
    let t0 = Instant::now();
    // Upload off the message thread so Tor Blossom transfers never stall incoming case messages.
    let arch_urls: Vec<(String, String)> = archivists.iter().map(|(w, _, u)| (w.clone(), u.clone())).collect();
    let receipted = own.is_some();
    let hashes: Vec<String> = blobs.iter().map(|b| hex::encode(bitaid_core::hashes::sha256(b))).collect();
    let blobs_up = blobs.clone();
    let keys_up = n.keys;
    let case_up = c.clone();
    let node_name = n.name.clone();
    let max_wait = secs(crate::slow(120));
    let (tx_up, rx_up) = std::sync::mpsc::channel();
    std::thread::spawn(move || {
        let mut ok = 0usize;
        let mut urls = vec![];
        let mut signed: Vec<(String, String)> = vec![];
        for (who, url) in arch_urls {
            let mut all = true;
            for b in &blobs_up {
                // retried: a first connection to an onion service can time out while its circuit builds,
                // and an archivist busy convening a review may not have read the roster yet (401); a
                // refusal is retried with backoff for up to two minutes
                let mut r = blossom::upload(&url, &keys_up, &case_up, b);
                let t_up = Instant::now();
                let mut wait = 1u64;
                while let Err(e) = &r {
                    if t_up.elapsed() > max_wait {
                        break;
                    }
                    crate::say!("[{node_name}] upload to {url} failed ({e}); retrying in {wait} s");
                    std::thread::sleep(Duration::from_secs(wait));
                    wait = (wait * 2).min(15);
                    r = blossom::upload(&url, &keys_up, &case_up, b);
                }
                if let Err(e) = &r {
                    crate::say!("[{node_name}] upload to {url} failed: {e}");
                }
                if r.is_err() {
                    all = false;
                    break;
                }
            }
            if all && receipted {
                // (what an archive signs for is what later tells footage it lost from footage never sent)
                match blossom::ask_receipt(&url, &keys_up, &case_up, &hashes) {
                    Ok(g) => signed.push((who, g)),
                    Err(e) => crate::say!("[{node_name}] {url} gave no receipt: {e}"),
                }
            }
            if all {
                ok += 1;
                urls.push(url);
            }
        }
        let _ = tx_up.send((ok, urls, signed));
    });
    let (ok, urls, signed) = loop {
        match rx_up.try_recv() {
            Ok(res) => break res,
            Err(std::sync::mpsc::TryRecvError::Empty) => {
                n.pull(Duration::from_millis(250));
            }
            Err(std::sync::mpsc::TryRecvError::Disconnected) => break (0, vec![], vec![]),
        }
    };
    let list: Vec<(String, u64)> = blobs
        .iter()
        .map(|b| (hex::encode(bitaid_core::hashes::sha256(b)), b.len() as u64))
        .collect();
    let roots: Vec<String> = blobs
        .iter()
        .map(|b| hex::encode(blossom::slice_root(b)))
        .collect();
    n.check(
        &format!(
            "evidence: {} KiB encrypted in {} blobs, pinned on {ok}/{} archivists",
            bytes / 1024,
            blobs.len(),
            archivists.len()
        ),
        ok == archivists.len() && ok > 0,
        &format!("{:.2} s", t0.elapsed().as_secs_f64()),
    );
    let committee = a.stall.as_ref().map(|s| s.committee.clone()).unwrap_or_default();
    let safe = blossom::receipts(&c, &n.me(), &list, &roots, &signed, &committee);
    if ok == 0 && own.is_some() {
        return 0;
    }
    // (tests) BITAID_TEST_HIDE_FOOTAGE: this node names an address where nothing answers
    let hide = own.is_some() && crate::config::var("BITAID_TEST_HIDE_FOOTAGE").is_ok_and(|x| x == n.name);
    let urls = if hide { vec!["http://127.0.0.1:1".into()] } else { urls };
    n.send_case(
        &c,
        &[],
        Msg::Evidence {
            case_id: c.clone(),
            blobs: list,
            slice_roots: roots,
            archivists: urls,
            source_declaration: None,
            unit_member_note_hash: None,
            clips: vec![],
            receipts: signed,
        },
        // (only ciphertext is named: without a case key it goes in the open)
        own.is_none(),
    );
    safe
}

/// Commit, wait for every seat's commitment (or resolution + commit_blocks), reveal.
fn vote(n: &mut Node, a: &Alerted, r: &Rostered, ballot: Ballot) {
    let c = a.case_hex.clone();
    let salt: [u8; 32] = rand::random();
    n.send_case(
        &c,
        &[],
        Msg::BallotCommit {
            case_id: c.clone(),
            commitment: hex::encode(ballot.commitment(&salt, &n.me())),
        },
        true,
    );
    let seats = r.seats.clone();
    let mut seen = std::collections::HashSet::new();
    // A commitment is seen here once it is anchored; this seat reveals when every seat's is
    // anchored (early close) or when the commit window measured from resolution has ended (§9, PR #52).
    let inc_h = n
        .light
        .as_ref()
        .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &r.incident_txid).map(|t| t.value))
        .or_else(|| n.rpc.tx_height(&r.incident_txid.to_string()))
        .unwrap_or_else(|| n.tip());
    let wall_cap = Instant::now() + settle_wait(n, a);
    loop {
        for env in &n.history {
            if let Msg::BallotCommit { case_id, .. } = &env.msg {
                if *case_id == c && seats.contains(&env.sender) {
                    seen.insert(env.sender.clone());
                }
            }
        }
        if seen.len() >= seats.len() {
            break;
        }
        let mine: Vec<&wire::Envelope> = n
            .history
            .iter()
            .filter(|e| e.msg.case_id() == Some(c.as_str()))
            .collect();
        let (res_h, _) = arb::resolution_height(&mine, a, &r.seats, inc_h);
        let by = res_h.saturating_add(a.template.commit_blocks);
        if n.tip() > by || Instant::now() >= wall_cap {
            break;
        }
        let _ = n.wait(Duration::from_secs(2), |env, _| match &env.msg {
            Msg::BallotCommit { case_id, .. }
                if *case_id == c && seats.contains(&env.sender) =>
            {
                Some(())
            }
            _ => None,
        });
    }
    n.log(&format!(
        "{} of {} commitments in; revealing",
        seen.len(),
        seats.len()
    ));
    n.send_case(
        &c,
        &[],
        Msg::BallotReveal {
            case_id: c.clone(),
            ballot,
            salt: hex::encode(salt),
        },
        true,
    );
}

/// Every seat's revealed ballot (after `vote`), for the attendee's own reading of the outcome.
fn collect_reveals(n: &mut Node, a: &Alerted, r: &Rostered) -> Vec<Ballot> {
    let c = a.case_hex.clone();
    let seats = r.seats.clone();
    let inc_h = n
        .light
        .as_ref()
        .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &r.incident_txid).map(|t| t.value))
        .or_else(|| n.rpc.tx_height(&r.incident_txid.to_string()))
        .unwrap_or_else(|| n.tip());
    let mut out: std::collections::HashMap<String, Ballot> = std::collections::HashMap::new();
    let wall_cap = Instant::now() + settle_wait(n, a);
    loop {
        for env in &n.history {
            if let Msg::BallotReveal {
                case_id, ballot, ..
            } = &env.msg
            {
                if *case_id == c && seats.contains(&env.sender) {
                    out.entry(env.sender.clone()).or_insert_with(|| ballot.clone());
                }
            }
        }
        if out.len() >= seats.len() {
            break;
        }
        let mine: Vec<&wire::Envelope> = n
            .history
            .iter()
            .filter(|e| e.msg.case_id() == Some(c.as_str()))
            .collect();
        let (res_h, _) = arb::resolution_height(&mine, a, &r.seats, inc_h);
        let by = res_h
            .saturating_add(a.template.commit_blocks)
            .saturating_add(a.template.reveal_blocks);
        if n.tip() > by || Instant::now() >= wall_cap {
            break;
        }
        let _ = n.wait(Duration::from_secs(2), |env, _| match &env.msg {
            Msg::BallotReveal { case_id, .. }
                if *case_id == c && seats.contains(&env.sender) =>
            {
                Some(())
            }
            _ => None,
        });
    }
    out.into_values().collect()
}

/// Evidence as announced: recorder, blobs (hash, size), archivists.
type EvidenceItem = (String, Vec<(String, u64)>, Vec<String>);

use crate::arb::ENTRY_BOND as ARB_BOND_FLOOR; // the entry bond, 0.1 BTC provisional (§2.2, §10.2)

/// Waits for the pre-signed forfeitures of `who` and keeps those that verify: per seat, its stake and its
/// seat forfeiture's pre-signature.
#[allow(clippy::too_many_arguments)]
fn wait_forfeits(
    n: &mut Node,
    c: &str,
    tier: u32,
    who: &[String],
    offers: &[(String, bitcoin::ScriptBuf, arb::Bond)],
    oxo: &bitcoin::XOnlyPublicKey,
    fee: u64,
    seizure: Option<&bitcoin::ScriptBuf>,
    refund: &bitcoin::ScriptBuf,
    height: u32,
    case_value: u64,
    opid: &str,
    patience: Duration,
) -> HashMap<String, (arb::Bond, String)> {
    let mut out = HashMap::new();
    // each seat's momentum when seated decides how many steps it must have pre-signed (§10.4)
    let logs = arb::ledger(&n.history, &n.rpc, opid);
    let Some(spk) = seizure else {
        return out;
    };
    let (cc, ww) = (c.to_string(), who.to_vec());
    let pick = |env: &wire::Envelope| match &env.msg {
        Msg::Forfeits {
            case_id,
            tier: t,
            stake,
            value,
            sigs,
            ..
        } if *case_id == cc && *t == tier && ww.contains(&env.sender) => {
            Some((env.sender.clone(), stake.clone(), *value, sigs.clone()))
        }
        _ => None,
    };
    // seats send these as soon as they are seated: over slow links some arrive while this party
    // is still busy with the drawing, so what has already come is read first (public signet run,
    // 2026-11-17: all three came and this check, waiting only for new ones, saw none)
    let mut got: Vec<_> = n.history.iter().filter_map(|e| pick(e)).collect();
    got.sort_by(|a, b| a.0.cmp(&b.0));
    got.dedup_by(|a, b| a.0 == b.0);
    if got.len() < ww.len() && !patience.is_zero() {
        let have = got.len();
        got.extend(n.collect(patience, |env, _| pick(env), |v| v.len() + have >= ww.len()));
    }
    for (w, stake, value, sigs) in got {
        let Some(b) = offers.iter().find(|o| o.0 == w).map(|o| o.2.clone()) else {
            continue;
        };
        let max = arb::max_step(arb::momentum(&logs, &w, height));
        if let Some(st) = arb::verify_forfeits(
            &b, &stake, value, &sigs, oxo, fee, spk, refund, max, case_value, &n.rpc,
        ) {
            out.insert(w, (st, sigs.last().cloned().unwrap_or_default()));
        }
    }
    out
}

/// The arbitrators barred at `at` for missed stakes (§10.3), from every case of this pool this node
/// has read.
fn stake_struck(n: &Node, a: &Alerted, at: u32) -> std::collections::HashSet<String> {
    let opid = case::pool_id_full(&a.oracle_key, &a.attest_key, &a.preferred_key);
    let alerts: Vec<Alerted> = n
        .history
        .iter()
        .filter(|e| matches!(e.msg, Msg::Alert { .. }))
        .filter_map(|e| Alerted::check(&e.sender, &e.msg, chain_seen(&n.rpc), &opid).ok())
        .collect();
    arb::stake_barred(&arb::stake_events(&n.history, &n.rpc, alerts.iter()), at)
}

/// The block anchoring this node's own draw message `id` (a Seated or a Reseated): a seat's stake
/// deadline runs from it (§10.4), the same height for every node. None if no block has anchored it by
/// `by`, the draw block plus commit_blocks: a draw that never reaches the chain seats no one, and the
/// tier lapses.
fn told_at(n: &mut Node, id: &str, draw_h: u32, by: u32) -> Option<u32> {
    loop {
        n.rpc.sync();
        if let Some(h) = n.anchor_height(id) {
            return Some(h.max(draw_h));
        }
        let tip = n.rpc.height();
        if tip > by {
            return None;
        }
        n.rpc.mine(1).ok();
        n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
    }
}

/// Before any seat is paid, every seat puts up its stake (§10.4): a case unit and its pre-signed
/// forfeitures, anchored on chain within commit_blocks of the seat's draw block. A seat that has not
/// by then is replaced, unpaid, by a draw from the offers left: the i-th of the seats due at the same
/// deadline (in the order of their keys) from the block draw_blocks() + i after it, so the escalator
/// chooses neither whether nor from which block. Repeats until every seat has a verified stake; None
/// when the offers run out, or a seat's stake is put up but too small for its momentum (the tier
/// then lapses unpaid).
#[allow(clippy::too_many_arguments)]
fn stake_or_replace(
    n: &mut Node,
    c: &str,
    tier: u32,
    seats: &mut [String],
    seat_h: &mut HashMap<String, u32>,
    listed: &[String],
    out: &mut Vec<String>,
    stakes: &mut HashMap<String, (arb::Bond, String)>,
    offers: &[(String, bitcoin::ScriptBuf, arb::Bond)],
    oxo: &bitcoin::XOnlyPublicKey,
    fee: u64,
    seizure: Option<&bitcoin::ScriptBuf>,
    refund: &bitcoin::ScriptBuf,
    case_value: u64,
    opid: &str,
    cb: u32,
) -> Option<()> {
    let spk = seizure?.clone();
    let grace = 2 * crate::checkpoint_blocks() + 2;
    // a Forfeits message from `w`, anchored before `d`, with a well-formed stake (as every replay judges)
    let put_up = |n: &Node, w: &str, d: u32| -> bool {
        let Some(b) = offers.iter().find(|o| o.0 == w).map(|o| &o.2) else { return false };
        n.history.iter().any(|e| match &e.msg {
            Msg::Forfeits { case_id, tier: t, stake, value, sigs, .. }
                if case_id == c && *t == tier && e.sender == w && e.height < d =>
            {
                arb::stake_put_up(b, stake, *value, sigs, oxo, fee, &spk, refund, case_value, &n.rpc)
            }
            _ => false,
        })
    };
    loop {
        // the stakes in so far, each verified against its seat's momentum when seated
        let missing: Vec<String> = seats.iter().filter(|w| !stakes.contains_key(*w)).cloned().collect();
        for w in &missing {
            let h = seat_h.get(w).copied().unwrap_or(0);
            let got = wait_forfeits(n, c, tier, std::slice::from_ref(w), offers, oxo, fee, Some(&spk), refund, h, case_value, opid, Duration::ZERO);
            stakes.extend(got);
        }
        let missing: Vec<String> = seats.iter().filter(|w| !stakes.contains_key(*w)).cloned().collect();
        if missing.is_empty() {
            return Some(());
        }
        // until the earliest deadline among them is two blocks behind and every anchor before it is
        // accounted for (a stake anchored in time may still be on its way here)
        let d = missing.iter().map(|w| seat_h.get(w).copied().unwrap_or(0) + cb).min().unwrap_or(0);
        let from = missing.iter().map(|w| seat_h.get(w).copied().unwrap_or(0)).min().unwrap_or(0);
        let tip = n.rpc.height();
        let settled = tip >= d + 2 && (n.unexplained_anchors(from, d.saturating_sub(1)) == 0 || tip >= d + 2 + 4 * grace);
        if !settled {
            if tip < d + 2 {
                n.rpc.mine(1).ok();
            } else {
                n.fill_gaps(from, d.saturating_sub(1));
            }
            n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
            continue;
        }
        // the seats due at d with no stake put up in time: replaced, in the order of their keys
        let mut late: Vec<String> = missing
            .iter()
            .filter(|w| seat_h.get(*w).copied().unwrap_or(0) + cb == d && !put_up(n, w, d))
            .cloned()
            .collect();
        late.sort();
        if late.is_empty() {
            // put up in time but not verified for its momentum: not replaceable, not payable
            n.check(
                &format!("tier {tier}: every seat's stake large enough for its momentum"),
                false,
                &format!("{} put up a smaller one; the escalation lapses", missing.iter().map(|w| crate::pre(w, 8)).collect::<Vec<_>>().join(",")),
            );
            return None;
        }
        let key = n.case_keys[c];
        for (i, old) in late.iter().enumerate() {
            let hd = d + crate::draw_blocks() + i as u32;
            let bh = draw_hash(n, hd);
            let left: Vec<String> = listed.iter().filter(|o| !seats.contains(o) && !out.contains(o)).cloned().collect();
            let Some(new) = arb::draw(&bh, c, tier, &left, 1).pop() else {
                n.log(&format!("tier {tier}: no offer left to replace the unstaked seat; the tier lapses (§10.5)"));
                return None;
            };
            let pos = seats.iter().position(|x| x == old)?;
            seats[pos] = new.clone();
            out.push(old.clone());
            let rid = n.send_case(
                c,
                std::slice::from_ref(&new),
                Msg::Reseated {
                    case_id: c.to_string(),
                    tier,
                    height: hd,
                    block_hash: bh,
                    replaced: old.clone(),
                    seat: new.clone(),
                    sealed_key: hex::encode(wire::seal(&n.keys, &wire::xonly(&new).unwrap(), c.as_bytes(), &key)),
                    from: vec![],
                },
                false,
            );
            n.check(
                &format!("tier {tier}: seat {} put up no stake by block {d}; replaced, unpaid, by {} drawn from block {hd}", crate::pre(old, 8), crate::pre(&new, 8)),
                true,
                "",
            );
            // the replacement's stake deadline runs from the block anchoring its draw
            let Some(t) = told_at(n, &rid, hd, hd + cb) else {
                n.log(&format!("tier {tier}: the replacement draw was not anchored by its deadline; the tier lapses"));
                NO_CARRY.with(|x| x.set(true));
                return None;
            };
            seat_h.insert(new.clone(), t);
        }
    }
}

/// The fee market at `height`, read from the chain (§10.6).
fn market(n: &Node, oracle: &bitcoin::secp256k1::XOnlyPublicKey, height: u32) -> crate::market::Market {
    n.rpc.ledger(|l| arb::market_at(l, oracle, height))
}

/// Waits until the market has taken the case up, and gives the height at which it did: the block of
/// its posting if its fee met the market's, else the step at which the fee came down to its bid
/// (§10.7: a case posted below the fee waits as a standing bid). None if the posting's escrow
/// unlocks first (the case then ends by refund).
/// In a case nobody signed, the roster comes from the pool's certificate, not from the caller (§3.6): taken
/// up as soon as this node reads it on the chain, in place of any the caller sent.
fn adopt_unsigned(n: &Node, alerts: &HashMap<String, Alerted>, rosters: &mut HashMap<String, Rostered>, case: &str) {
    let Some(a) = alerts.get(case).filter(|a| a.stall.is_some()) else { return };
    if rosters.get(case).is_some_and(arb::is_unsigned) {
        return;
    }
    if let Some(r) = arb::unsigned_roster(&n.history, a, &n.rpc) {
        n.log(&format!("case {}: nobody signed for the caller; its {} seat(s) come from the pool's certificate", crate::pre(case, 8), r.seats.len()));
        rosters.insert(case.to_string(), r);
    }
}

/// The key of this seat's own footage in a case nobody signed: made from its identity key, so a restart
/// finds it again.
fn own_upload_key(n: &Node, case: &str) -> [u8; 32] {
    tagged("Bitaid/upload-key/v1", &[&n.keys.secret_bytes()[..], case.as_bytes()].concat())
}

/// The keys of each seat's footage that reached this node, from that seat or from whoever of `from` passed
/// them on: one from each sender, all of them tried, since only the right one opens the footage.
fn upload_keys(n: &Node, case: &str, seats: &[String], from: &[String]) -> BTreeMap<String, Vec<[u8; 32]>> {
    let mut v: BTreeMap<(String, String), [u8; 32]> = BTreeMap::new();
    for e in n.history.iter().filter(|e| from.contains(&e.sender)) {
        let Msg::UploadKey { case_id, uploader, to } = &e.msg else { continue };
        if case_id != case || !seats.contains(uploader) {
            continue;
        }
        let open = |s: &String| {
            let k = wire::unseal(&n.keys, &wire::xonly(&e.sender)?, upload_key_tag(case, uploader).as_bytes(), &hex::decode(s).ok()?)?;
            <[u8; 32]>::try_from(k.as_slice()).ok()
        };
        if let Some(k) = to.iter().find(|x| x.0 == n.me()).and_then(|x| open(&x.1)) {
            v.entry((uploader.clone(), e.sender.clone())).or_insert(k);
        }
    }
    let mut out: BTreeMap<String, Vec<[u8; 32]>> = BTreeMap::new();
    for ((who, _), k) in v {
        let l = out.entry(who).or_default();
        if !l.contains(&k) {
            l.push(k);
        }
    }
    out
}

fn upload_key_tag(case: &str, uploader: &str) -> String {
    format!("Bitaid/upload-key/{case}/{uploader}")
}

/// Passes every footage key this node holds, its own first if it filmed (it is one of `from`), to `readers`.
fn pass_upload_keys(n: &mut Node, case: &str, seats: &[String], from: &[String], readers: &[String]) {
    // (tests) BITAID_TEST_KEEP_KEYS: no party gives a panel any, as if every phone were gone
    let panel = readers.iter().all(|w| !seats.contains(w));
    if panel && from.contains(&n.me()) && crate::config::var("BITAID_TEST_KEEP_KEYS").is_ok() {
        return;
    }
    let mut keys = vec![];
    if from.contains(&n.me()) {
        keys.push((n.me(), own_upload_key(n, case)));
    }
    keys.extend(upload_keys(n, case, seats, seats).into_iter().filter(|x| x.0 != n.me()).flat_map(|(w, l)| l.into_iter().map(move |k| (w.clone(), k))));
    for (uploader, k) in keys {
        // (tests) a seat that keeps its keys from the panel, or gives it wrong ones of the others
        let k = match crate::config::var("BITAID_TEST_BAD_KEYS").ok() {
            Some(x) if x == n.name && uploader != n.me() => rand::random(),
            _ => k,
        };
        let tag = upload_key_tag(case, &uploader);
        let to: Vec<(String, String)> = readers
            .iter()
            .filter(|w| **w != n.me())
            .filter_map(|w| Some((w.clone(), hex::encode(wire::seal(&n.keys, &wire::xonly(w)?, tag.as_bytes(), &k)))))
            .collect();
        if !to.is_empty() {
            n.send_case(case, &[], Msg::UploadKey { case_id: case.into(), uploader, to }, false);
        }
    }
}

/// Seals the key of a signed case to `readers`, under the caller's name since it is the case's own.
fn pass_case_key(n: &mut Node, a: &Alerted, readers: &[String]) {
    let Some(k) = n.case_keys.get(&a.case_hex).copied() else { return };
    let tag = upload_key_tag(&a.case_hex, &a.caller);
    let to = readers
        .iter()
        .filter_map(|w| Some((w.clone(), hex::encode(wire::seal(&n.keys, &wire::xonly(w)?, tag.as_bytes(), &k)))))
        .collect();
    n.send_case(&a.case_hex, &[], Msg::UploadKey { case_id: a.case_hex.clone(), uploader: a.caller.clone(), to }, false);
}

/// A party's word on the key of a signed case, for the pool and A's committee.
fn take_case_key(n: &mut Node, a: &Alerted, r: &Rostered, env: &wire::Envelope) {
    let Msg::UploadKey { uploader, to, .. } = &env.msg else { return };
    if *uploader != a.caller || !(env.sender == a.caller || r.seats.contains(&env.sender)) {
        return;
    }
    let sealed = to.iter().find(|x| x.0 == n.me()).and_then(|x| hex::decode(&x.1).ok());
    let key = sealed.and_then(|k| wire::unseal(&n.keys, &wire::xonly(&env.sender)?, upload_key_tag(&a.case_hex, uploader).as_bytes(), &k));
    if let Some(k) = key.and_then(|k| <[u8; 32]>::try_from(k.as_slice()).ok()) {
        n.offer_case_key(&a.case_hex, &env.sender, k);
    }
}

/// The parties' words on it that came before this node knew who the parties are.
fn take_logged_keys(n: &mut Node, a: &Alerted, r: &Rostered) {
    if a.stall.is_none() {
        return;
    }
    let early: Vec<wire::Envelope> =
        n.history.iter().filter(|e| matches!(&e.msg, Msg::UploadKey { case_id, uploader, .. } if *case_id == a.case_hex && *uploader == a.caller)).cloned().collect();
    for e in early {
        take_case_key(n, a, r, &e);
    }
}

/// The case key that the caller's roster seals to this archive: as one of the case's archivists, or as one
/// of the committee that will sign the case's seizure and reads its ballots to replay it.
fn take_sealed_keys(n: &mut Node, a: &Alerted, env: &wire::Envelope) {
    let Msg::Roster { archivists, sealed_keys, .. } = &env.msg else { return };
    let (me, committee) = (n.me(), committee_of(a));
    // a roster with fewer sealed keys than readers is malformed: no panic
    let at = [
        archivists.iter().position(|x| *x == me).and_then(|i| (sealed_keys.len() + i).checked_sub(archivists.len())),
        committee.iter().position(|x| *x == me).and_then(|i| (sealed_keys.len() + i).checked_sub(archivists.len() + committee.len())),
    ];
    for pos in at.into_iter().flatten() {
        let raw = sealed_keys.get(pos).and_then(|k| hex::decode(k).ok());
        let Some(k) = raw.and_then(|k| wire::unseal(&n.keys, &wire::xonly(&env.sender)?, a.case_hex.as_bytes(), &k)) else { continue };
        match <[u8; 32]>::try_from(k.as_slice()) {
            Ok(k) if a.stall.is_some() => n.offer_case_key(&a.case_hex, &env.sender, k),
            _ => n.add_case_key(&a.case_hex, k),
        }
    }
}

/// Gives the footage keys to every arbitrator seated since the last time, whoever opened the tier. The
/// seats do it, the caller for its own footage, and A's committee for a seat whose phone is gone.
fn serve_panels(n: &mut Node, a: &Alerted, served: &mut std::collections::HashSet<String>) {
    let Some(r) = arb::unsigned_roster(&n.history, a, &n.rpc).filter(|r| r.seats.contains(&n.me()) || n.me() == a.caller || committee_of(a).contains(&n.me())) else { return };
    let Some(rp) = arb::Replay::build(&n.history, a, &r, &n.rpc) else { return };
    let new: std::collections::BTreeSet<String> = rp.tiers.values().flat_map(|t| t.seats.iter().cloned()).filter(|s| !served.contains(s)).collect();
    if new.is_empty() {
        return;
    }
    let new: Vec<String> = new.into_iter().collect();
    let filmed: Vec<String> = r.seats.iter().cloned().chain([a.caller.clone()]).collect();
    pass_upload_keys(n, &a.case_hex, &r.seats, &filmed, &new);
    served.extend(new);
}

/// This seat's footage while nobody has signed for the caller, to the archives of A's committee, under a
/// key of its own that goes to the other seats (simulated footage only, as everywhere in these runs).
///
/// How many archives of the committee signed for all of it; None if there is nothing to upload from here.
fn upload_unsigned(n: &mut Node, a: &Alerted, seats: &[String]) -> Option<usize> {
    let committee = committee_of(a);
    let to = archives_at(n, &committee);
    if crate::production() {
        n.log("no footage uploaded: this build has none of its own to upload");
        return None;
    }
    // (tests) BITAID_TEST_JUNK_FOOTAGE: what this node uploads opens with no key
    let junk = crate::config::var("BITAID_TEST_JUNK_FOOTAGE").is_ok_and(|x| x == n.name);
    let k = if junk { rand::random() } else { own_upload_key(n, &a.case_hex) };
    let safe = if to.is_empty() { 0 } else { upload_evidence(n, a, &to, num("--footage-kib", 512usize) * 1024, Some(k)) };
    // the caller's own goes to the panel alone: it may be about one of the seats
    if n.me() != a.caller {
        let to: Vec<String> = seats.iter().cloned().chain(committee).collect();
        pass_upload_keys(n, &a.case_hex, seats, seats, &to);
    }
    Some(safe)
}

/// Where each of these archives says it is found, with its key: its own latest word, whatever it calls
/// itself, waited for a little if it is missing.
fn archives_at(n: &mut Node, who: &[String]) -> Vec<(String, String, String)> {
    let end = Instant::now() + Duration::from_secs(10);
    while Instant::now() < end && !who.iter().all(|w| n.addresses.contains_key(w)) {
        n.pull(Duration::from_millis(500));
    }
    who.iter().filter_map(|w| n.addresses.get(w).map(|(k, u)| (w.clone(), k.clone(), u.clone()))).collect()
}

fn committee_of(a: &Alerted) -> Vec<String> {
    a.stall.as_ref().map(|s| s.committee.clone()).unwrap_or_default()
}

/// Saves this seat's footage once the signing deadline is half gone, and tries again until a majority of
/// A's committee has signed for it or the deadline has passed.
fn save_footage(n: &mut Node, a: &Alerted) {
    let (Some(ids), Some(t)) = (n.footage_due.clone(), &a.template.stall) else { return };
    if n.footage_retry.is_some_and(|x| Instant::now() < x) {
        return;
    }
    let Ok((i, seats)) = stall_live::canonical(a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t)) else {
        let tip = n.rpc.height();
        return fill_gaps(n, a, tip);
    };
    let seats: Vec<String> = seats.into_iter().map(|s| s.who).collect();
    // (the caller's side saves its own too: the only witness of what a lone responder did may be the caller)
    if n.tip() < i.h0 + t.sign_blocks / 2 || !(seats.contains(&n.me()) || n.me() == a.caller) {
        return;
    }
    let by = i.h0 + t.sign_blocks;
    let need = bitaid_core::stall::THRESHOLD;
    let safe = upload_unsigned(n, a, &seats);
    let h = n.rpc.height();
    if safe.is_some_and(|x| x < need) && h < by {
        n.log(&format!("footage held by {} of the committee's archives, {need} needed; trying again", safe.unwrap_or(0)));
        n.footage_retry = Some(Instant::now() + secs(crate::slow(30)));
        return;
    }
    n.footage_due = None;
    if let Some(x) = safe {
        let ok = x >= need && h <= by;
        n.check("footage saved with A's committee before the signing deadline", ok, &format!("{x} archives signed for it; block {h} of {by}"));
    }
}

/// As `Node::collect`, for a responder waiting on the caller's side. The caller may have gone silent after
/// it opened a roster, and the footage must not wait for it; other messages stay in the mailbox.
fn collect_saving<T>(
    n: &mut Node,
    a: &Alerted,
    timeout: Duration,
    mut f: impl FnMut(&wire::Envelope, &crate::nostr::Event) -> Option<T>,
    mut enough: impl FnMut(&[T]) -> bool,
) -> Vec<T> {
    let mut out = Vec::new();
    let end = Instant::now() + timeout;
    while !enough(&out) {
        let left = end.saturating_duration_since(Instant::now());
        if left.is_zero() {
            break;
        }
        if let Some(t) = n.wait(left.min(Duration::from_secs(2)), &mut f) {
            out.push(t);
        } else {
            save_footage(n, a);
        }
    }
    out
}

/// A seat's claim in a case nobody signed (§3.6, §10.7), once its posting is confirmed: the posting alone
/// already keeps the deposit from being paid out. The pool's certificate gives the case its one place in
/// the queue.
fn after_claim(n: &mut Node, a: &Alerted, view: &PoolView, found: &crate::ledger::UnsignedClaim) {
    let (c, me) = (a.case_hex.clone(), n.keys.x_only_public_key().0);
    n.pull(Duration::from_secs(3));
    let certified = |n: &Node| n.rpc.ledger(|l| l.unsigned(&c, &found.pool).is_some());
    if !certified(n) {
        let h = n.rpc.height();
        n.check("without the pool's certificate the claim has no place in the queue", !market(n, &found.pool, h).is_active(&c), "");
    }
    // another seat may have brought it already; if not, this one asks. Sessions of its own
    let first = 12_000 + 100 * found.seats.iter().position(|k| k.0 == me).unwrap_or(31) as u32;
    for round in 0..10 {
        if certified(n) {
            break;
        }
        match pool::certify(n, view, found, first + 5 * round, 2) {
            Ok(sig) => {
                let sent = found.record(&sig).ok_or("too long".to_string()).and_then(|r| n.rpc.record(&r));
                match sent {
                    Ok(id) => {
                        n.rpc.mine(1).ok();
                        n.rpc.confirm(&[id]);
                    }
                    Err(e) => n.log(&format!("the certificate was not relayed: {e}")),
                }
            }
            Err(e) => n.log(&format!("no certificate yet: {e}")),
        }
        n.pull(Duration::from_secs(5));
    }
    n.check("the pool certified on chain that nobody signed for the caller", certified(n), "");
}

fn wait_for_market(
    n: &mut Node,
    oracle: &bitcoin::secp256k1::XOnlyPublicKey,
    case: &str,
    bid: u64,
    lock: u32,
) -> Option<u32> {
    let mut said = false;
    loop {
        let h = n.rpc.height();
        let m = market(n, oracle, h);
        if let Some(at) = m.activated(case) {
            if said {
                n.log(&format!("STANDBY_PROMOTED: the market fee came down to the bid of {bid} sats at block {at}; opening tier 1"));
            }
            return Some(at);
        }
        if m.is_standby(case) && !said {
            n.log(&format!("STANDBY: seat fee {bid} sats is below the market's {} sats; waiting as a standing bid (until block {lock})", m.fee));
            said = true;
        }
        if h + crate::draw_blocks() + crate::draw_depth() >= lock {
            n.log("STANDBY_EXPIRED: the market fee never came down to the bid before the escrow unlocks; the case ends by refund");
            return None;
        }
        // (a block on demand on regtest, and then time for this node's ledger to read it: the
        // ledger is read at most every two seconds, and a loop that mined without waiting ran the
        // chain past the draw block before any offer could be anchored)
        n.rpc.mine(1).ok();
        n.collect(Duration::from_millis(2100), |_, _| None::<()>, |_| false);
        n.rpc.sync();
    }
}

/// Whether `t` is the payment of a case's tier-1 panel out of its posting's escrow, as this member
/// checked the panel: it spends a valid, unspent posting of the case and pays every seat drawn its
/// fee at the address it offered. The digest to co-sign if so.
fn escrow_payout_due(
    n: &Node,
    a: &Alerted,
    t: &Transaction,
    input: u32,
    seats: Option<&Vec<String>>,
    seen: Option<&HashMap<String, (bool, String, u32, String)>>,
    // who opened tier 1, as this member read it from the chain: only that party's posting pays the
    // panel (another party's posting for the same case is let go, never paid out a second time)
    opener: Option<&String>,
    staked: Option<&std::collections::HashSet<String>>,
) -> Option<([u8; 32], String)> {
    if input != 0 || t.input.len() != 1 {
        return None;
    }
    let oracle = wire::xonly(&a.oracle_key)?;
    let p = n.rpc.ledger(|l| {
        l.postings
            .iter()
            .find(|p| p.at.op == t.input[0].previous_output)
            .filter(|p| p.case == a.case_hex && p.at.spent.is_none() && arb::posting_valid(p, &oracle))
            .cloned()
    })?;
    if hex::encode(p.poster.serialize()) != *opener? {
        return None;
    }
    let (seats, seen) = (seats?, seen?);
    if !seats.iter().all(|w| staked.is_some_and(|k| k.contains(w))) {
        return None;
    }
    let fee = arb::seat_fee(a.template.arb_fee, 1);
    if p.fee < fee || seats.len() != arb::panel_size(1) {
        return None;
    }
    // each seat its own output (two seats may not share one)
    let mut used = vec![false; t.output.len()];
    for sid in seats {
        let spk = bitcoin::ScriptBuf::from_hex(&seen.get(sid)?.1).ok()?;
        let i = t
            .output
            .iter()
            .enumerate()
            .position(|(i, o)| !used[i] && o.script_pubkey == spk && o.value.to_sat() >= fee)?;
        used[i] = true;
    }
    let e = arb::escrow(&p.poster, p.lock, p.at.op, p.at.value, bitcoin::ScriptBuf::new());
    Some((
        e.spend_digest(&oracle, t),
        format!("the payment of the tier-1 panel ({} × {fee} sats) out of the posting's escrow", seats.len()),
    ))
}

/// Whether `t` hands a posting's escrow back to its poster before the lock height, and may: it
/// spends a valid, unspent posting of the case, carries the release record, and the case is not
/// waiting for its hearing (it stands by below the market's fee, or was heard on another posting, or
/// was never taken up). A posting whose case holds a place in the queue is not let go.
fn escrow_release_due(n: &Node, a: &Alerted, t: &Transaction, input: u32) -> Option<([u8; 32], String)> {
    if input != 0 || t.input.len() != 1 {
        return None;
    }
    let rec = crate::ledger::release_record();
    if !t.output.iter().any(|o| o.script_pubkey.is_op_return() && o.script_pubkey.as_bytes().ends_with(&rec) && o.script_pubkey.len() == rec.len() + 2) {
        return None;
    }
    let oracle = wire::xonly(&a.oracle_key)?;
    n.rpc.sync();
    let tip = n.rpc.height();
    let p = n.rpc.ledger(|l| {
        let p = l
            .postings
            .iter()
            .find(|p| p.at.op == t.input[0].previous_output)
            .filter(|p| p.case == a.case_hex && p.at.spent.is_none() && arb::posting_valid(p, &oracle))?;
        (!arb::market_at(l, &oracle, tip).is_active(&p.case)).then(|| p.clone())
    })?;
    let e = arb::escrow(&p.poster, p.lock, p.at.op, p.at.value, bitcoin::ScriptBuf::new());
    Some((e.spend_digest(&oracle, t), "the release of a posting's escrow (its case holds no place in the queue)".into()))
}

thread_local! {
    /// --stuff: the invented cases this party posted
    static STUFFED: std::cell::RefCell<Vec<String>> = const { std::cell::RefCell::new(Vec::new()) };
    static STUFFED_TX: std::cell::RefCell<Vec<bitcoin::Txid>> = const { std::cell::RefCell::new(Vec::new()) };
    /// an appeal of this party's came after the window closed: the case is final
    static CLOSED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// a tier this party carried lapsed by its own doing (its draw never anchored in time): that lapse
    /// opens no tier above it (review of issue #1), so the case is not taken on
    static NO_CARRY: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// the escrow of a posting that stood down for another party's, to be let go after the hearing
    static STOOD_DOWN: std::cell::RefCell<Option<arb::Bond>> = const { std::cell::RefCell::new(None) };
    /// an escalation this node already sent and saw anchored in time (a dissenter's carrying appeal):
    /// `escalate_tier` counts from it instead of sending a new one, which might anchor too late
    static SENT_ESC: std::cell::RefCell<Option<String>> = const { std::cell::RefCell::new(None) };
    /// this node carried a tier another appellant opened and never drew
    static CARRIED: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
    /// what this seat's record finds of a case nobody signed, for the claim it is about to post
    static CLAIM: std::cell::RefCell<Option<crate::ledger::UnsignedClaim>> = const { std::cell::RefCell::new(None) };
}

/// A party whose posting stood down asks the pool to let its escrow go, once the case holds no place
/// in the queue.
fn release_stood_down(n: &mut Node, a: &Alerted, view: &PoolView) {
    let Some(e) = STOOD_DOWN.with(|x| x.borrow_mut().take()) else { return };
    let c = a.case_hex.clone();
    let oxo = wire::xonly(&view.key_hex()).unwrap();
    let mut done = None;
    for _ in 0..120 {
        n.rpc.sync();
        let tip = n.rpc.height();
        if !n.rpc.ledger(|l| arb::market_at(l, &oxo, tip).is_active(&c)) {
            done = release_escrow(n, view, &c, &e, &oxo).ok();
            if done.is_some() {
                break;
            }
        }
        n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
    }
    n.check(
        "tier 1: another party's posting opened the case; this one's escrow was let go by the pool, whole",
        done.is_some(),
        &done.map(|t| t.to_string()[..16].to_string()).unwrap_or_default(),
    );
}

/// The poster's side of a release: the escrow back to its own wallet, with the pool's co-signature.
fn release_escrow(n: &mut Node, view: &PoolView, c: &str, e: &arb::Bond, oxo: &bitcoin::secp256k1::XOnlyPublicKey) -> Result<bitcoin::Txid, String> {
    let rec = bitcoin::script::PushBytesBuf::try_from(crate::ledger::release_record()).map_err(|e| e.to_string())?;
    let outs = vec![(e.value, e.payout.clone()), (0, bitcoin::ScriptBuf::new_op_return(&rec))];
    let (tx0, d) = e.spend_to(oxo, &outs);
    let pre = Secp256k1::new().sign_schnorr(&bitcoin::secp256k1::Message::from_digest(d), &n.keys).serialize();
    let mut res = Err("not asked".to_string());
    for i in 0..12u32 {
        let mut tx = tx0.clone();
        res = pool::cosign(n, view, c, &serialize_hex(&tx), 0, &d, 60_000 + 10 * i).and_then(|(osig, _, _)| {
            e.witness(oxo, &mut tx, &pre, &osig);
            n.rpc.package(&tx)
        });
        match &res {
            Err(x) if x.contains("members committed") => {
                n.collect(Duration::from_secs(10), |_, _| None::<()>, |_| false);
            }
            _ => break,
        }
    }
    res
}

/// The escalating party's side of one arbitration tier (§10.1–10.5): escalate, collect blind seat
/// offers, draw the panel from a block mined after offers close, disclose the case to the seats,
/// pay each its fee, then read the revealed verdicts and the tier commitment.
fn escalate_tier(
    n: &mut Node,
    a: &Alerted,
    view: &PoolView,
    tier: u32,
    reason: &str,
) -> Option<Ballot> {
    // drawing a panel takes every arbitrator's record (who is suspended): read what is missing
    n.follow_tiers = true;
    let c = a.case_hex.clone();
    let value: u64 = a.template.pots.iter().sum();
    let size = crate::arb::panel_size(tier);
    // a stage of the staged review (§10.3): seats unpaid and unstaked, a two-thirds finding
    let review = arb::is_review(tier);
    let okey = view.key_hex();
    let oxo = wire::xonly(&okey).unwrap();
    // tier 1 is opened on the chain (§10.6): a posting transaction records the case and its seat fee
    // and locks the whole panel's fees in an escrow that only the pool's co-signature (to pay the
    // seats drawn) or the lock height releases. The market takes the case up from that record, and
    // the height at which it does, not anything this node states, fixes the draw.
    let mut escrow: Option<arb::Bond> = None;
    let mut post = String::new();
    if tier == 1 {
        while flag("--post-late") && arb::late(&n.history, &n.rpc, a, 1, 0) == arb::Late::No {
            n.collect(Duration::from_millis(500), |_, _| None::<()>, |_| false);
            n.rpc.sync();
        }
        let fee1 = arb::seat_fee(a.template.arb_fee, 1);
        let me = n.keys.x_only_public_key().0;
        let lock = n.rpc.height() + arb::post_lock() + 6;
        let back = n.rpc.new_spk().unwrap_or_default();
        let e0 = arb::escrow(&me, lock, bitcoin::OutPoint::null(), fee1 * size as u64, back);
        let rec = crate::ledger::post_record(
            &wire::h32(&c).unwrap_or_default(),
            1,
            fee1.min(u32::MAX as u64) as u32,
            &me,
            lock,
        );
        // --stuff N (a test): first post N cases that do not exist, each with a full escrow, as
        // someone crowding the queue would
        for _ in 0..num("--stuff", 0u32) {
            let fake: [u8; 32] = rand::random();
            let r = crate::ledger::post_record(&fake, 1, fee1.min(u32::MAX as u64) as u32, &me, lock);
            // a posting counts only with its escrow as output 0, as for the real one: tried again
            // when the wallet puts it elsewhere
            for _ in 0..8 {
                if let Ok(op) = n.rpc.fund_with_record(&e0.tree(&oxo).script_pubkey(), e0.value, &r) {
                    if op.vout == 0 {
                        STUFFED.with(|x| x.borrow_mut().push(hex::encode(fake)));
                        STUFFED_TX.with(|x| x.borrow_mut().push(op.txid));
                        break;
                    }
                }
            }
        }
        match n.rpc.fund_with_record(&e0.tree(&oxo).script_pubkey(), e0.value, &rec) {
            Ok(op) if op.vout == 0 => {
                post = op.txid.to_string();
                escrow = Some(arb::Bond { op, ..e0 });
            }
            Ok(_) => {
                n.check("tier 1: posting on the fee market", false, "the escrow is not the first output");
                return None;
            }
            Err(e) => {
                n.check("tier 1: posting on the fee market", false, &e);
                return None;
            }
        }
    }
    // (a higher tier opens at the block that anchors its escalation on chain, §7)
    n.refresh_height();
    // (tier 1 is announced only once the chain shows this party's posting opens the case)
    let esc_msg = Msg::Escalate { case_id: c.clone(), tier, reason: reason.into(), post: post.clone() };
    let esc_id = if escrow.is_none() {
        SENT_ESC.with(|x| x.borrow_mut().take()).unwrap_or_else(|| n.send_case(&c, &[], esc_msg.clone(), false))
    } else {
        String::new()
    };
    let h_esc = match &escrow {
        Some(e) => {
            n.rpc.mine(1).ok();
            n.rpc.confirm(&[e.op.txid]);
            if let Some(found) = CLAIM.with(|x| x.borrow_mut().take()) {
                after_claim(n, a, view, &found);
            }
            let fee1 = arb::seat_fee(a.template.arb_fee, 1);
            let Some(h) = wait_for_market(n, &oxo, &c, fee1, e.fallback) else {
                return None;
            };
            n.check(
                &format!("tier 1: posted on the fee market at {fee1} sats a seat, the panel's fees locked in escrow; taken up at block {h}"),
                true,
                &post[..16],
            );
            let stuffed = STUFFED.with(|x| x.borrow().clone());
            if !stuffed.is_empty() {
                // the invented cases' postings, confirmed (the case may have been taken up on
                // another posting before this party's own and these were mined)
                let stx = STUFFED_TX.with(|x| x.borrow().clone());
                n.rpc.confirm(&stx);
                // the ledger is read at most every two seconds: read until it holds the chain's tip
                let want = n.rpc.height();
                for _ in 0..30 {
                    n.rpc.sync();
                    if n.rpc.ledger(|l| l.tip()).is_some_and(|t| t >= want) {
                        break;
                    }
                    n.collect(Duration::from_millis(700), |_, _| None::<()>, |_| false);
                }
                let tip = n.rpc.height();
                let (on_chain, counted, backlog, recorded) = n.rpc.ledger(|l| {
                    let m = arb::market_at(l, &oxo, tip);
                    let on = l.postings.iter().filter(|p| stuffed.contains(&p.case) && arb::posting_valid(p, &oxo)).count();
                    let rec = l.postings.iter().filter(|p| stuffed.contains(&p.case)).count();
                    let cn = stuffed.iter().filter(|c| m.is_active(c) || m.is_standby(c)).count();
                    (on, cn, m.backlog(), rec)
                });
                n.check(
                    &format!(
                        "{} postings for cases with no incident on chain, each a valid record with its escrow locked: none holds a place in the queue (backlog {backlog})",
                        stuffed.len()
                    ),
                    on_chain == stuffed.len() && counted == 0 && backlog <= 1,
                    &format!("{on_chain} valid on chain of {recorded} recorded, {counted} counted"),
                );
            }
            // another party's posting for the case came first on the chain: that party opens the
            // tier and its escrow pays the panel. This one stands down, and its escrow is let go
            // once the case holds no place in the queue (heard on the other posting)
            let me = n.me();
            let opener = arb::pinned_roster(&n.history, a, &n.rpc).and_then(|r| {
                let parties: Vec<&str> = std::iter::once(a.caller.as_str()).chain(r.seats.iter().map(|x| x.as_str())).collect();
                arb::tier1_opening(&n.rpc, &oxo, &c, &parties)
            });
            if let Some((who, oh)) = opener.filter(|o| o.0 != me) {
                // the opener draws; this party, posted too, carries tier 1 itself only if no draw is
                // anchored by the opener's turn (Specification issue #39): from the same block, paid
                // from its own posting's escrow
                let until = oh + crate::draw_blocks() + crate::carry_after();
                n.log(&format!(
                    "tier 1: {} posted first and opens the case; following it, and carrying it if it is not drawn by block {until}",
                    crate::pre(&who, 8)
                ));
                let drawn = |n: &Node| {
                    n.history.iter().any(|e| matches!(&e.msg, Msg::Seated { case_id, tier: 1, .. } if *case_id == c) && e.height > 0)
                };
                let cap = Instant::now() + secs(crate::slow(7200));
                while !drawn(n) && n.tip() < until && Instant::now() < cap {
                    n.rpc.mine(1).ok();
                    n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
                }
                if drawn(n) || flag("--no-carry") {
                    // the pool lets the escrow go once the case holds no place in the queue. That is
                    // asked for once the hearing is over (`release_stood_down`), so that waiting for it
                    // never costs this party its window to appeal
                    STOOD_DOWN.with(|x| *x.borrow_mut() = Some(e.clone()));
                    let until = n.tip() + a.template.dispute_blocks + a.template.commit_blocks + 2;
                    let v = watch_tier(n, a, 1, until).flatten();
                    return v;
                }
                CARRIED.with(|x| x.set(true));
                n.check(
                    "tier 1: the party that opened it never drew it; this party carries it from the same draw block, paid from its own posting",
                    true,
                    &format!("block {}", oh + crate::draw_blocks()),
                );
                n.send_case(&c, &[], esc_msg.clone(), false);
                oh
            } else {
                n.send_case(&c, &[], esc_msg.clone(), false);
                // --withhold-draw (a test): the opener of tier 1 never publishes the draw, as one that
                // disliked the panel would; another party that posted must carry it (issue #39)
                if flag("--withhold-draw") {
                    n.check("tier 1: opened it and withholding the draw (expected for this test)", true, "");
                    let until = n.tip() + 3 * a.template.commit_blocks + a.template.dispute_blocks + 20;
                    return watch_tier(n, a, 1, until).flatten();
                }
                h
            }
        }
        None => match n.wait_anchored(&esc_id, secs(crate::slow(1800))) {
            Some(h) => h,
            None => {
                n.check(&format!("tier {tier}: the escalation anchored on chain"), false, "");
                return None;
            }
        },
    };
    // (another's appeal in time opens the tier all the same. If only this node's log says late, the archive
    // is asked before this party gives its appeal up, or pays a panel for nothing)
    let is_late = |n: &Node| {
        let first = arb::first_appeal(&n.history, &n.rpc, a, tier).map_or(h_esc, |f| f.0.min(h_esc));
        arb::late(&n.history, &n.rpc, a, tier, first)
    };
    if is_late(n) == arb::Late::AsRead {
        let tip = n.rpc.height();
        n.fetch_case(&c, tip, true);
        n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
    }
    if is_late(n) != arb::Late::No {
        n.log(&format!("tier {tier}: the escalation was anchored at block {h_esc}, after the window of the tier below closed; the verdict below is final"));
        CLOSED.with(|x| x.set(true));
        return None;
    }
    // an appeal someone else anchored first: its draw block is the tier's, and its opener draws.
    // This party waits for that draw, and carries the tier itself only if none comes (review
    // finding: the winner below could open the appeal and never draw it)
    let mut h_esc = h_esc;
    if tier >= 2 && !review {
        let me = n.me();
        let first = arb::first_appeal(&n.history, &n.rpc, a, tier);
        if let Some((h1, who)) = first.filter(|f| f.1 != me && f.0 <= h_esc) {
            h_esc = h1;
            let grace = 2 * crate::checkpoint_blocks() + 2;
            let until = h1 + crate::draw_blocks() + crate::draw_depth() + 2 * grace + 2;
            n.log(&format!("tier {tier}: {} appealed first; waiting for its draw until block {until}", crate::pre(&who, 8)));
            let drawn = |n: &Node| {
                n.history.iter().any(|e| matches!(&e.msg, Msg::Seated { case_id, tier: t, .. } if *case_id == c && *t == tier))
            };
            let cap = Instant::now() + secs(crate::slow(7200));
            while !drawn(n) && n.tip() < until && Instant::now() < cap {
                n.rpc.mine(1).ok();
                n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
            }
            if drawn(n) {
                n.log(&format!("tier {tier}: drawn by another appellant; following it"));
                let end = n.tip() + a.template.dispute_blocks + a.template.commit_blocks + 4 * grace;
                return watch_tier(n, a, tier, end).flatten();
            }
            CARRIED.with(|x| x.set(true));
            n.check(
                &format!("tier {tier}: the first appellant never drew it; this party carries the tier from its draw block"),
                true,
                &format!("block {}", h1 + crate::draw_blocks()),
            );
        }
    }
    let draw_h = h_esc + crate::draw_blocks();
    n.log(&format!("ESCALATE tier {tier} ({size} seats): {reason}; drawn from block {draw_h}"));
    let t0 = Instant::now();
    // blind taking: offers name only a bond and a payout address
    let mut offers: Vec<(String, bitcoin::ScriptBuf, arb::Bond)> = vec![];
    let struck = if review { Default::default() } else { stake_struck(n, a, h_esc) };
    let cap = Instant::now() + secs(crate::slow(3600));
    // the offers already read first (a party carrying a tier late finds them there), then live ones
    let mut queued: std::collections::VecDeque<wire::Envelope> = n
        .history
        .iter()
        .filter(|e| matches!(&e.msg, Msg::SeatOffer { case_id, tier: t, .. } if *case_id == c && *t == tier))
        .cloned()
        .collect();
    while Instant::now() < cap {
        let item = match queued.pop_front() {
            Some(x) => Some(x),
            None => {
                if n.tip() >= draw_h {
                    break;
                }
                let cc = c.clone();
                n.wait(Duration::from_secs(2), |env, _| match &env.msg {
                    Msg::SeatOffer {
                        case_id, tier: t, ..
                    } if *case_id == cc && *t == tier => Some(env.clone()),
                    _ => None,
                })
            }
        };
        let Some(offer_env) = item else {
            continue;
        };
        let who = offer_env.sender.clone();
        let oh = offer_env.height;
        // Opt-in 2FA (Spec B.4, PR #62): drop invalid/missing 2FA BEFORE deduplicating.
        if let Err(reason) = crate::twofa::verify_envelope(&n.history, &offer_env, oh) {
            n.log(&format!(
                "seat offer from {} refused: {reason}",
                crate::pre(&who, 8)
            ));
            continue;
        }
        let offer = offer_env.msg;
        // stated at least two blocks before the draw, as every member checks (no lower bound: an offer
        // whose stated height is a little stale gains nothing, as every offer in the window counts)
        if oh + 2 > draw_h {
            continue;
        }
        // one offer per identity, and one per bond (as the replay counts them)
        if offers
            .iter()
            .any(|o| o.0 == who || arb::Bond::from_offer(&offer).is_some_and(|b| b.op == o.2.op))
        {
            continue;
        }
        // suspended for inactivity: no seats (§10.3)
        // (as of the tier's opening, so the pool's members, who check that no offer was left out,
        // read the same suspensions)
        if arb::inactive(&n.history, h_esc).contains(&who) {
            n.log(&format!(
                "seat offer from {} refused: suspended for inactivity",
                crate::pre(&who, 8)
            ));
            continue;
        }
        // barred for missed stakes, as of the tier's opening (§10.3, issue #38): read the same way by
        // the pool's members, who check that no offer was left out
        if !review && struck.contains(&who) {
            n.log(&format!(
                "seat offer from {} refused: barred for missed stakes",
                crate::pre(&who, 8)
            ));
            continue;
        }
        // an entry bond at the floor; what the case risks is the seat's case unit, checked with its
        // forfeitures (§10.2)
        let ok = (|| {
            let b = arb::Bond::from_offer(&offer)?;
            let u = n.rpc.utxo(&b.op)?;
            // and its fallback far enough ahead of the offer, as every member checks (review finding:
            // an offer the members refuse stalled the draw)
            (u.script_pubkey == b.tree(&oxo).script_pubkey()
                && u.value.to_sat() == b.value
                && b.value >= crate::sats(ARB_BOND_FLOOR)
                && b.fallback >= oh + fallback_blocks() / 2)
                .then_some(b)
        })();
        match ok {
            Some(b) => offers.push((who, b.payout.clone(), b)),
            _ => n.log(&format!(
                "seat offer from {} refused: entry bond missing or below the floor",
                crate::pre(&who, 8)
            )),
        }
    }
    if !review {
        // no one seated on a lower tier of the case who put up no stake (review of issue #1): the
        // replay refuses a draw that lists one
        let ns = arb::pinned_roster(&n.history, a, &n.rpc)
            .and_then(|r| arb::Replay::build_core(&n.history, a, &r, &n.rpc))
            .map(|rp| rp.nonstakers())
            .unwrap_or_default();
        offers.retain(|o| !ns.contains(&o.0));
    }
    if review {
        // independent panels: no one who sat on the case or an earlier stage (§10.3)
        let rk = arb::pinned_roster(&n.history, a, &n.rpc)
            .and_then(|r| arb::Replay::build_core(&n.history, a, &r, &n.rpc))
            .map(|rp| rp.review_excluded())
            .unwrap_or_default();
        offers.retain(|o| !rk.contains(&o.0));
    }
    if offers.len() < size {
        n.check(
            &format!("tier {tier}: at least {size} eligible arbitrators offered seats"),
            false,
            &format!("{} offered", offers.len()),
        );
        return None;
    }
    // the draw uses the block the escalation fixed, mined after it was published, so no one could aim
    // for a seat, and no one could try blocks until one suited them
    while n.rpc.height() < draw_h {
        n.rpc.mine(1).ok();
        std::thread::sleep(Duration::from_secs(2));
    }
    let h = draw_h;
    let bh = draw_hash(n, h);
    let ids: Vec<String> = offers.iter().map(|o| o.0.clone()).collect();
    let seats = crate::arb::draw(&bh, &c, tier, &ids, size);
    if a.stall.is_some() && !n.case_keys.contains_key(&c) {
        // the caller gave none: this one only covers what this tier says in private
        n.add_case_key(&c, rand::random::<[u8; 32]>());
    }
    let key = n.case_keys[&c];
    let sealed: Vec<String> = seats
        .iter()
        .map(|sid| {
            hex::encode(wire::seal(
                &n.keys,
                &wire::xonly(sid).unwrap(),
                c.as_bytes(),
                &key,
            ))
        })
        .collect();
    let mut seats = seats;
    // where a seat that misses its commit deadline refunds its fee (§10.4)
    let refund_spk = n.rpc.new_spk().unwrap_or_default();
    let seated_id = n.send_case(
        &c,
        &seats,
        Msg::Seated {
            case_id: c.clone(),
            tier,
            height: h,
            block_hash: bh.clone(),
            offers: ids.clone(),
            seats: seats.clone(),
            sealed_keys: sealed,
            refund_spk: refund_spk.to_hex_string(),
        },
        false,
    );
    if let Some(r) = arb::unsigned_roster(&n.history, a, &n.rpc) {
        let filmed: Vec<String> = r.seats.iter().cloned().chain([a.caller.clone()]).collect();
        pass_upload_keys(n, &c, &r.seats, &filmed, &seats);
    }
    n.check(&format!("tier {tier}: {size} of {} offering arbitrators drawn from block {h}, case disclosed only to them", ids.len()), true, &format!("{:.1} s after escalating", t0.elapsed().as_secs_f64()));
    // each seat pre-signs its bond's forfeitures before it is paid (§10.4, §12)
    let fee = crate::arb::seat_fee(a.template.arb_fee, tier);
    let r_last = arb::pinned_roster(&n.history, a, &n.rpc);
    let seizure = r_last.as_ref().and_then(|r| {
        arb::case_seizure(a, Some(r)).map(|t| t.0.script_pubkey())
    });
    let mut stakes: HashMap<String, (arb::Bond, String)> = HashMap::new();
    // per seat, the height its commit deadline counts from: the block that confirmed its fee (a
    // review seat, which this escalator does not pay, from its draw)
    let mut since: HashMap<String, u32> = seats.iter().map(|x| (x.clone(), h)).collect();
    if review {
        n.send_case(
            &c,
            &seats,
            Msg::FeePaid {
                case_id: c.clone(),
                tier,
                txid: String::new(),
            },
            false,
        );
    }
    // seats replaced for missing a deadline (stake or commit): never drawn again for this tier
    let mut forfeited: Vec<String> = vec![];
    let cb = a.template.commit_blocks;
    if !review {
        // every seat's stake before any seat is paid; a seat without one by its deadline is replaced
        // from the block anchoring the draw: the seats cannot stake before they are told (§10.4)
        let Some(told) = told_at(n, &seated_id, h, crate::draw_by(h, cb)) else {
            n.log(&format!("tier {tier}: the draw was not anchored by the draw block plus the stake deadline; the tier lapses"));
                NO_CARRY.with(|x| x.set(true));
            return None;
        };
        let mut seat_h: HashMap<String, u32> = seats.iter().map(|x| (x.clone(), told)).collect();
        let opid = case::pool_id_full(&a.oracle_key, &a.attest_key, &a.preferred_key);
        stake_or_replace(n, &c, tier, &mut seats, &mut seat_h, &ids, &mut forfeited, &mut stakes, &offers, &oxo, fee, seizure.as_ref(), &refund_spk, value, &opid, cb)?;
        n.check(
        &format!("tier {tier}: every seat committed a case unit of at least twice the case value ({} sats) under its bond's script and pre-signed its forfeitures (2× to 4×, into the case's seizure output) and its seat forfeiture", 2 * value),
        seats.iter().all(|w| stakes.contains_key(w)),
        &format!("{} of {}", seats.iter().filter(|w| stakes.contains_key(*w)).count(), seats.len()),
    );
        // each seat paid its fee directly by whoever escalated (§10.6, §11.11)
        let pay: Vec<(bitcoin::ScriptBuf, u64)> = seats
            .iter()
            .map(|sid| (offers.iter().find(|o| &o.0 == sid).unwrap().1.clone(), fee))
            .collect();
        // tier 1 out of the posting's escrow, with the pool's co-signature (it checks the panel
        // itself); a higher tier from this party's wallet
        let paid = match &escrow {
            Some(e) => {
                let mut outs: Vec<(u64, bitcoin::ScriptBuf)> = pay.iter().map(|x| (x.1, x.0.clone())).collect();
                let rest = e.value.saturating_sub(outs.iter().map(|o| o.0).sum());
                if rest > bitaid_core::payouts::DUST {
                    outs.push((rest, e.payout.clone()));
                }
                let (tx0, d) = e.spend_to(&oxo, &outs);
                let pre = Secp256k1::new()
                    .sign_schnorr(&bitcoin::secp256k1::Message::from_digest(d), &n.keys)
                    .serialize();
                let mut res = Err("not asked".to_string());
                for i in 0..12u32 {
                    let mut tx = tx0.clone();
                    res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, 50_000 + 10 * i).and_then(
                        |(osig, _, _)| {
                            e.witness(&oxo, &mut tx, &pre, &osig);
                            n.rpc.package(&tx)
                        },
                    );
                    match &res {
                        // the members check the panel from their own logs first: asked again
                        Err(x) if x.contains("members committed") => {
                            n.collect(Duration::from_secs(10), |_, _| None::<()>, |_| false);
                        }
                        _ => break,
                    }
                }
                res
            }
            None => n.rpc.pay_many(&pay),
        };
        match paid {
            Ok(txid) => {
                n.rpc.mine(1).ok();
                n.rpc.confirm(&[txid]);
                let fh = n.rpc.tx_height(&txid.to_string()).unwrap_or_else(|| n.rpc.height());
                for x in &seats {
                    since.insert(x.clone(), fh);
                }
                n.send_case(
                    &c,
                    &seats,
                    Msg::FeePaid {
                        case_id: c.clone(),
                        tier,
                        txid: txid.to_string(),
                    },
                    false,
                );
                n.check(
                    &format!("tier {tier}: {size} × {fee} sats paid to the seats"),
                    true,
                    &txid.to_string()[..16],
                );
            }
            Err(e) => {
                n.check(&format!("tier {tier}: fees paid"), false, &e);
                return None;
            }
        }
    }
    // §10.4: a seat that has not committed its vote by the deadline is forfeit — its pre-signed seat
    // forfeiture, co-signed by the pool, refunds its fee to the payer — and a replacement is drawn
    let mut committed_by: std::collections::HashSet<String> = Default::default();
    // each seat's first commitment, to check its reveal against before listing it
    let mut commit_of: HashMap<String, String> = HashMap::new();
    let mut btc_esc_commits: HashMap<String, Vec<crate::wire::Envelope>> = HashMap::new();
    let mut session = 400u32;
    // how often the pool did not agree that a seat was late
    let mut disagreed: HashMap<String, u32> = HashMap::new();
    loop {
        let (cc, ss) = (c.clone(), seats.clone());
        // until the earliest deadline among the seats that have not committed
        let until = seats
            .iter()
            .filter(|x| !committed_by.contains(*x))
            .map(|x| since.get(x).copied().unwrap_or(h) + cb)
            .min()
            .unwrap_or(0);
        // (past a deadline nothing more is read, not even what has already arrived: so read on for a
        // couple of blocks when the pool disagrees)
        let until = if disagreed.is_empty() { until } else { until.max(n.tip() + 2) };
        let have = committed_by.clone();
        for (c_env, comm) in n.collect_until(
            until,
            secs(86_400),
            |env, _| match &env.msg {
                Msg::VerdictCommit {
                    case_id, tier: t, commitment, ..
                } if *case_id == cc && *t == tier && ss.contains(&env.sender) => {
                    Some((env.clone(), commitment.clone()))
                }
                _ => None,
            },
            |v| {
                v.iter()
                    .map(|x| &x.0.sender)
                    .chain(have.iter())
                    .collect::<std::collections::HashSet<_>>()
                    .len()
                    >= ss.len()
            },
        ) {
            if let Err(reason) = crate::twofa::verify_envelope(&n.history, &c_env, c_env.height) {
                n.log(&format!(
                    "verdict commit from {} ignored: {reason}",
                    crate::pre(&c_env.sender, 8)
                ));
                continue;
            }
            let is_btc_msg = matches!(
                crate::twofa::active_key_at(&n.history, &c_env.sender, c_env.height).map(|x| x.key),
                Some(crate::twofa::TwoFaKey::BtcMessage { .. })
            );
            if is_btc_msg {
                let cands = btc_esc_commits.entry(c_env.sender.clone()).or_default();
                if cands.len() < 8 {
                    cands.push(c_env.clone());
                }
            }
            commit_of.entry(c_env.sender.clone()).or_insert(comm);
            committed_by.insert(c_env.sender);
        }
        let tip = n.tip();
        if seats.iter().all(|x| committed_by.contains(x)) {
            break;
        }
        // the seats whose deadline the chain has reached without their commit
        let missing: Vec<String> = seats
            .iter()
            .filter(|x| !committed_by.contains(*x) && tip >= since.get(*x).copied().unwrap_or(h) + cb)
            .cloned()
            .collect();
        if missing.is_empty() {
            continue;
        }
        for m in missing {
            if review {
                n.rpc.mine(1).ok();
                let h = n.rpc.height();
                let bh = draw_hash(n, h);
                let left: Vec<String> = ids
                    .iter()
                    .filter(|o| !seats.contains(o) && !forfeited.contains(o))
                    .cloned()
                    .collect();
                let Some(new) = crate::arb::draw(&bh, &c, tier, &left, 1).pop() else {
                    n.check(
                        &format!(
                            "review {}: an offer left to replace a reviewer who never committed",
                            review_stage_label(tier)
                        ),
                        false,
                        "none",
                    );
                    return None;
                };
                let pos = seats.iter().position(|x| *x == m).unwrap();
                seats[pos] = new.clone();
                since.insert(new.clone(), h);
                forfeited.push(m.clone());
                let key = n.case_keys[&c];
                n.send_case(
                    &c,
                    std::slice::from_ref(&new),
                    Msg::Reseated {
                        case_id: c.clone(),
                        tier,
                        height: h,
                        block_hash: bh,
                        replaced: m.clone(),
                        seat: new.clone(),
                        sealed_key: hex::encode(wire::seal(
                            &n.keys,
                            &wire::xonly(&new).unwrap(),
                            c.as_bytes(),
                            &key,
                        )),
                        from: vec![],
                    },
                    false,
                );
                n.send_case(
                    &c,
                    std::slice::from_ref(&new),
                    Msg::FeePaid {
                        case_id: c.clone(),
                        tier,
                        txid: String::new(),
                    },
                    false,
                );
                n.check(
                    &format!(
                        "review {}: reviewer {} never committed; {} drawn in its place",
                        review_stage_label(tier),
                        crate::pre(&m, 8),
                        crate::pre(&new, 8)
                    ),
                    true,
                    "",
                );
                continue;
            }
            let Some((stake, sig)) = stakes.get(&m).cloned() else {
                n.check(
                    &format!("tier {tier}: seat forfeiture of {}", crate::pre(&m, 8)),
                    false,
                    "no pre-signed seat forfeiture",
                );
                return None;
            };
            let (mut tx, d) = stake.penalty_tx(&oxo, fee, &refund_spk);
            let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, session).and_then(
                |(osig, _, _)| {
                    if !stake.witness_from_pre(&oxo, &mut tx, &sig, &osig) {
                        return Err("invalid forfeiture witness pre-signature".into());
                    }
                    n.rpc.package(&tx)
                },
            );
            session += 10;
            // a vote counts from the block that anchors it, and this node may read it later than the pool
            // did: if the pool does not find the seat late, look again before giving up on the tier
            let tries = disagreed.entry(m.clone()).or_default();
            if let (Err(e), true) = (&res, *tries < 8) {
                *tries += 1;
                n.log(&format!("tier {tier}: the pool does not find {} late ({e}); reading its record again", crate::pre(&m, 8)));
                break;
            }
            n.check(
                &format!(
                    "tier {tier}: arbitrator {} missed its commit deadline (block {}); its seat forfeiture refunded the {fee}-sat fee to the payer, co-signed by the pool",
                    crate::pre(&m, 8),
                    since.get(&m).copied().unwrap_or(h) + cb
                ),
                res.is_ok(),
                &match &res {
                    Ok(t) => t.to_string()[..16].to_string(),
                    Err(e) => e.clone(),
                },
            );
            // a replacement drawn from the offers left, by the block draw_blocks() after the one that
            // confirmed the forfeiture: fixed by the chain, not picked by this party
            let Ok(ftx) = &res else {
                return None;
            };
            n.rpc.mine(1).ok();
            n.rpc.confirm(&[*ftx]);
            let Some(hf) = n.rpc.tx_height(&ftx.to_string()) else {
                n.check(&format!("tier {tier}: the seat forfeiture confirmed"), false, "not in a block");
                return None;
            };
            let h = hf + crate::draw_blocks();
            while n.rpc.height() < h {
                n.rpc.mine(1).ok();
                std::thread::sleep(Duration::from_secs(2));
            }
            let bh = draw_hash(n, h);
            let left: Vec<String> = ids
                .iter()
                .filter(|o| !seats.contains(o) && !forfeited.contains(o))
                .cloned()
                .collect();
            let Some(new) = crate::arb::draw(&bh, &c, tier, &left, 1).pop() else {
                n.check(
                    &format!("tier {tier}: an offer left to replace the forfeited seat"),
                    false,
                    "none; the escalation lapses",
                );
                return None;
            };
            let pos = seats.iter().position(|x| *x == m).unwrap();
            seats[pos] = new.clone();
            forfeited.push(m.clone());
            let key = n.case_keys[&c];
            let rid = n.send_case(
                &c,
                std::slice::from_ref(&new),
                Msg::Reseated {
                    case_id: c.clone(),
                    tier,
                    height: h,
                    block_hash: bh,
                    replaced: m.clone(),
                    seat: new.clone(),
                    sealed_key: hex::encode(wire::seal(
                        &n.keys,
                        &wire::xonly(&new).unwrap(),
                        c.as_bytes(),
                        &key,
                    )),
                    from: vec![],
                },
                false,
            );
            // its stake before it is paid; replaced in turn, unpaid, if it puts up none in time
            let Some(told) = told_at(n, &rid, h, h + cb) else {
                n.log(&format!("tier {tier}: the replacement draw was not anchored by its deadline; the tier lapses"));
                NO_CARRY.with(|x| x.set(true));
                return None;
            };
            let mut seat_h: HashMap<String, u32> = HashMap::from([(new.clone(), told)]);
            let opid = case::pool_id_full(&a.oracle_key, &a.attest_key, &a.preferred_key);
            stake_or_replace(n, &c, tier, &mut seats, &mut seat_h, &ids, &mut forfeited, &mut stakes, &offers, &oxo, fee, seizure.as_ref(), &refund_spk, value, &opid, cb)?;
            let new = seats[pos].clone();
            let spk = offers.iter().find(|o| o.0 == new).unwrap().1.clone();
            match n.rpc.pay_many(&[(spk, fee)]) {
                Ok(txid) => {
                    n.rpc.mine(1).ok();
                    n.rpc.confirm(&[txid]);
                    let fh = n.rpc.tx_height(&txid.to_string()).unwrap_or_else(|| n.rpc.height());
                    since.insert(new.clone(), fh);
                    n.send_case(
                        &c,
                        std::slice::from_ref(&new),
                        Msg::FeePaid {
                            case_id: c.clone(),
                            tier,
                            txid: txid.to_string(),
                        },
                        false,
                    );
                    n.check(
                        &format!("tier {tier}: replacement {} drawn from the {} offers left by block {h}, staked, pre-signed and paid", crate::pre(&new, 8), left.len()),
                        stakes.contains_key(&new),
                        &txid.to_string()[..16],
                    );
                }
                Err(e) => {
                    n.check(&format!("tier {tier}: replacement fee paid"), false, &e);
                    return None;
                }
            }
        }
    }
    // the revealed verdicts, due by the reveal deadline once every seat has committed (§10.4), and
    // the tier commitment
    let (cc, ss) = (c.clone(), seats.clone());
    let mut seen = std::collections::HashSet::new();
    let until = n.tip() + a.template.reveal_blocks;
    let reg_hist = n.history.clone();
    let reveals: Vec<(String, Ballot)> = n.collect_until(
        until,
        secs(86_400),
        |env, _| match &env.msg {
            Msg::VerdictReveal {
                case_id,
                tier: t,
                verdict,
                salt,
            } if *case_id == cc
                && *t == tier
                && ss.contains(&env.sender)
                && {
                    let want = hex::encode(verdict.commitment(&h32(salt).unwrap_or_default(), &env.sender));
                    let rev_ok = if let Some(cands) = btc_esc_commits.get(&env.sender) {
                        cands.iter().any(|c_env| {
                            matches!(&c_env.msg, Msg::VerdictCommit { commitment, .. } if *commitment == want)
                                && crate::twofa::verify_verdict_reveal_twofa(&reg_hist, c_env, env).is_ok()
                        })
                    } else {
                        commit_of.get(&env.sender).is_some_and(|c| *c == want)
                    };
                    rev_ok && seen.insert(env.sender.clone())
                } =>
            {
                Some((env.sender.clone(), verdict.clone()))
            }
            _ => None,
        },
        |v| v.len() >= size,
    );
    // (test) a hostile escalator: posts at once a commitment that leaves one seat's reveal out
    let mut omitted = String::new();
    if flag("--omit-reveal") && reveals.len() == size && size > 1 {
        let cut: Vec<(String, Ballot)> = reveals[..size - 1].to_vec();
        let cm = crate::arb::tier_commitment(&c, tier, &seats, &cut);
        if let Ok(txid) = n.rpc.op_return(&crate::ledger::tier_record(&c, tier, &cm)) {
            n.rpc.confirm(&[txid]);
            n.send_case(
                &c,
                &[],
                Msg::TierCommitted {
                    case_id: c.clone(),
                    tier,
                    txid: txid.to_string(),
                    revealed: cut.iter().map(|x| x.0.clone()).collect(),
                    committed: vec![],
                },
                false,
            );
            omitted = txid.to_string();
            n.log(&format!("(test) tier {tier}: posted a commitment that leaves the reveal of {} out", crate::pre(&reveals[size - 1].0, 8)));
        }
    }
    let cc = c.clone();
    let wait = if reveals.len() < size { 20 } else { 180 };
    let mut committed = n.wait(secs(wait), |env, _| match &env.msg {
        Msg::TierCommitted {
            case_id,
            tier: t,
            txid,
            ..
        } if *case_id == cc && *t == tier && *txid != omitted => Some(txid.clone()),
        _ => None,
    });
    let commitment = crate::arb::tier_commitment(&c, tier, &seats, &reveals);
    // the seats whose commitments arrived here by their deadline: the commitment this node posts
    // lists them, so whether a commitment was on time is read from the chain (§10.4)
    let on_time: Vec<String> = {
        let mut v: Vec<String> = seats.iter().filter(|x| committed_by.contains(*x)).cloned().collect();
        v.sort();
        v
    };
    let commitment_listed = crate::arb::tier_commitment_with(&c, tier, &seats, &reveals, &on_time);
    if committed.is_none() && reveals.len() < size {
        // a seat never revealed: the first seat does not post the commitment, so the escalator does,
        // with the reveals it has; the missing one is charged as an incoherent vote (§10.4)
        n.check(
            &format!("tier {tier}: {} of {size} seats revealed by the reveal deadline; the missing reveal is charged as an incoherent vote", reveals.len()),
            true,
            "",
        );
        if let Ok(txid) = n.rpc.op_return(&crate::ledger::tier_record(&c, tier, &commitment_listed)) {
            // announced once it is confirmed: the next block can come from a template made before it
            n.rpc.confirm(&[txid]);
            n.send_case(
                &c,
                &[],
                Msg::TierCommitted {
                    case_id: c.clone(),
                    tier,
                    txid: txid.to_string(),
                    revealed: reveals.iter().map(|x| x.0.clone()).collect(),
                    committed: on_time.clone(),
                },
                false,
            );
            committed = Some(txid.to_string());
        }
    }
    // a commitment announced by another seat may still be waiting for its block
    if let Some(t) = committed.as_ref().and_then(|t| bitcoin::Txid::from_str(t).ok()) {
        n.rpc.confirm(&[t]);
    }
    let on_chain = committed
        .as_ref()
        .map(|t| {
            n.rpc.has_op_return(t, &crate::ledger::tier_record(&c, tier, &commitment))
                || n.rpc.has_op_return(t, &crate::ledger::tier_record(&c, tier, &commitment_listed))
                // or a record for this case and tier whose contents this seat's own view does not
                // reproduce: over slow links seats can disagree on who committed by the deadline,
                // and the replay, not any one seat, judges which commitment stands (most reveals)
                || {
                    n.rpc.sync();
                    n.rpc.ledger(|l| l.tiers.iter().any(|x| x.txid.to_string() == *t && x.case == c && x.tier == tier))
                }
        })
        .unwrap_or(false);
    n.check(&format!("tier {tier}: {} of {size} verdicts revealed; roster and answers committed on chain (OP_RETURN)", reveals.len()), on_chain, &committed.unwrap_or_default());
    let votes: Vec<Ballot> = reveals.iter().map(|x| x.1.clone()).collect();
    if review {
        let v = arb::supermajority(size, &votes);
        n.check(
            &format!(
                "review {}: {} of {size} findings revealed; {}",
                review_stage_label(tier),
                votes.len(),
                match &v {
                    Some(v) => format!("two thirds found {}", verdict_classes(v)),
                    None => "no two-thirds finding".into(),
                }
            ),
            true,
            &format!("{:.1} s from convening", t0.elapsed().as_secs_f64()),
        );
        return v;
    }
    let verdict = crate::arb::supermajority(size, &votes);
    match &verdict {
        Some(v) => {
            let k = crate::arb::verdict_key(v);
            let dissent = votes
                .iter()
                .filter(|x| crate::arb::verdict_key(x) != k)
                .count();
            let pen = if dissent > 0 {
                format!("; {dissent} dissenter(s) owe {:.1}× the fee each, settled against the final ruling", crate::arb::penalty_factor(size, dissent))
            } else {
                String::from(", unanimous")
            };
            n.check(
                &format!(
                    "tier {tier}: two-thirds verdict ({} of {size}){pen}",
                    size - dissent
                ),
                true,
                &format!("{:.1} s from escalation", t0.elapsed().as_secs_f64()),
            );
        }
        // a hung panel is a legitimate result (§10.5): it decides nothing, the last verdict stands
        None => n.check(
            &format!("tier {tier}: no two-thirds verdict, so the tier decides nothing and the last verdict stands"),
            true,
            &format!("{:.1} s from escalation", t0.elapsed().as_secs_f64()),
        ),
    }
    verdict
}

/// Follows a tier someone else escalated: its panel, the revealed verdicts, the two-thirds verdict.
/// Returns None if no one escalates that tier within `start`, Some(None) if the tier hangs.
/// Follows tier `tier` if another party opens it before the chain reaches `until` (the end of the
/// window to appeal).
fn watch_tier(n: &mut Node, a: &Alerted, tier: u32, until: u32) -> Option<Option<Ballot>> {
    let c = a.case_hex.clone();
    let cc = c.clone();
    let opened = n.collect_until(
        until,
        secs(86_400),
        |env, _| match &env.msg {
            Msg::Escalate {
                case_id, tier: t, ..
            } if *case_id == cc && *t == tier => Some(()),
            _ => None,
        },
        |v| !v.is_empty(),
    );
    if opened.is_empty() {
        return None;
    }
    // an appeal anchored after the window opens nothing: the verdict below is final, and no panel will
    // ever answer. An earlier one may still be on its way here, so the archive is asked before giving up
    for left in (0..3).rev() {
        if arb::appeals_late(&n.history, &n.rpc, a, tier) == arb::Late::No {
            break;
        }
        if left == 0 {
            n.log(&format!("tier {tier}: asked for after the window of the tier below closed; the verdict below is final"));
            return None;
        }
        let tip = n.rpc.height();
        n.fetch_case(&c, tip, true);
        n.collect(Duration::from_secs(5), |_, _| None::<()>, |_| false);
    }
    n.log(&format!(
        "tier {tier} opened by another party; following it"
    ));
    let cc = c.clone();
    let seats = n.wait(secs(600), |env, _| match &env.msg {
        Msg::Seated {
            case_id,
            tier: t,
            seats,
            ..
        } if *case_id == cc && *t == tier => Some(seats.clone()),
        _ => None,
    })?;
    let (cc, mut ss) = (c.clone(), seats.clone());
    let mut seen = std::collections::HashSet::new();
    // a tier committed with a reveal missing (the reveal deadline passed) ends the wait
    let got: Vec<Option<Ballot>> = n.collect(
        secs(num("--verdict-wait", 600u64)),
        |env, _| match &env.msg {
            Msg::TierCommitted {
                case_id, tier: t, ..
            } if *case_id == cc && *t == tier => Some(None),
            // a seat forfeit for missing its commit deadline, and its replacement (§10.4)
            Msg::Reseated {
                case_id,
                tier: t,
                replaced,
                seat,
                ..
            } if *case_id == cc && *t == tier => {
                if let Some(p) = ss.iter().position(|x| x == replaced) {
                    ss[p] = seat.clone();
                }
                None
            }
            Msg::VerdictReveal {
                case_id,
                tier: t,
                verdict,
                ..
            } if *case_id == cc
                && *t == tier
                && ss.contains(&env.sender)
                && seen.insert(env.sender.clone()) =>
            {
                Some(Some(verdict.clone()))
            }
            _ => None,
        },
        |v| v.iter().flatten().count() >= seats.len() || v.iter().any(|x| x.is_none()),
    );
    let votes: Vec<Ballot> = got.into_iter().flatten().collect();
    // the tier is decided by its commitment on chain and the reveals it counts, as every pool member
    // replays it, not by what this node's links happened to carry: a reveal missed live (a link down,
    // a device asleep: the tablet in the 2026-11-22 public run read a tier with seven reveals as hung)
    // is read from the archive, and the replay waits for the commitment before deciding
    let cap = Instant::now() + secs(num("--verdict-wait", 600u64));
    let mut round = 0u32;
    loop {
        let decided = arb::pinned_roster(&n.history, a, &n.rpc)
            .and_then(|r| arb::Replay::build(&n.history, a, &r, &n.rpc))
            .and_then(|rp| rp.tiers.get(&tier).filter(|t| t.committed).map(|t| t.verdict()));
        if let Some(v) = decided {
            return Some(v);
        }
        if Instant::now() >= cap {
            break;
        }
        n.sync_cases();
        // `sync_cases` asks only about commitments this node does not hold. With the commitment here and a
        // vote it counts missing, only the whole log helps: read after 10 s, 20 s, 40 s and so on
        if round.is_power_of_two() {
            let tip = n.rpc.height();
            n.fetch_case(&c, tip, true);
        }
        round += 1;
        n.collect(Duration::from_secs(10), |_, _| None::<()>, |_| false);
    }
    n.log(&format!("tier {tier}: no commitment on chain by the end of the wait; deciding from the reveals received"));
    Some(crate::arb::supermajority(seats.len(), &votes))
}

/// A seat forfeiture this member's own records call for: the chain has reached the seat's commit
/// deadline (its fee's confirmation height plus the template's commit blocks), it has not committed
/// a vote in time, and the transaction is its
/// pre-signed seat forfeiture refunding the fee to the payer (§10.4).
#[allow(clippy::type_complexity)]
fn seat_forfeit_due(
    n: &Node,
    a: &Alerted,
    r: &Rostered,
    t: &Transaction,
    input: u32,
    vcommits: &HashMap<(String, u32), HashMap<String, String>>,
    fee_at: &HashMap<(String, u32, String), u32>,
    tip: u32,
) -> Option<([u8; 32], String)> {
    if input != 0 {
        return None;
    }
    let rp = arb::Replay::build(&n.history, a, r, &n.rpc)?;
    let id = t.compute_txid();
    for (k, tier) in &rp.tiers {
        for seat in tier.seats.iter() {
            let Some((tx, d, _, _)) = rp.seat_forfeit(*k, seat) else {
                continue;
            };
            if tx.compute_txid() != id {
                continue;
            }
            let paid = fee_at.get(&(a.case_hex.clone(), *k, seat.clone()))?;
            let voted = vcommits
                .get(&(a.case_hex.clone(), *k))
                .map(|m| m.contains_key(seat))
                .unwrap_or(false);
            // (a vote counts once the chain anchors it, §7: a checkpoint's list still on its way to
            // this member gets a few blocks before the seat is taken as silent)
            if voted || tip < paid + a.template.commit_blocks + crate::checkpoint_blocks() + 2 {
                return None;
            }
            return Some((
                d,
                format!(
                    "the seat forfeiture of {} on tier {k} (no vote by the deadline)",
                    crate::pre(&seat, 8)
                ),
            ));
        }
    }
    None
}

/// What a final case calls for, as this node's own replay of the log computes it: the forfeitures
/// its ruling settles (input 0 each) and every input of its seizure output's distribution, as
/// (txid, input, digest, description). Computed once per case and kept.
fn arb_due(n: &Node, a: &Alerted, r: &Rostered) -> Vec<(bitcoin::Txid, usize, [u8; 32], String)> {
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else {
        return vec![];
    };
    // (a chain that cannot be asked calls for nothing yet: the list is made again at the next block)
    let Ok(pens) = arb::takeable(&rp, &n.rpc) else { return vec![] };
    let mut out: Vec<(bitcoin::Txid, usize, [u8; 32], String)> = pens
        .iter()
        .map(|p| {
            (
                p.tx.compute_txid(),
                0,
                p.digest,
                format!(
                    "the forfeiture of {} sats ({:.1}× the fee) from the bond of {}",
                    p.amount,
                    p.step as f64 / 10.0,
                    crate::pre(&p.arbitrator, 8)
                ),
            )
        })
        .collect();
    if let Some((dist, prev)) = rp.distribution(&pens) {
        for i in 0..dist.input.len() {
            if let Some(d) = rp.distribution_digest(&dist, &prev, i) {
                out.push((
                    dist.compute_txid(),
                    i,
                    d,
                    format!("input {i} of the seizure output's distribution"),
                ));
            }
        }
    }
    out.extend(rp.alternate_forfeit_due());
    out
}

fn verdict_classes(v: &Ballot) -> String {
    v.acts
        .iter()
        .map(|x| match x.class {
            Class::Intervention => "I",
            Class::Documentation => "D",
            Class::None => "-",
            Class::Present => "P",
        })
        .collect::<Vec<_>>()
        .join(",")
}

/// An arbitrator's bond keys, for taking a seat.
struct SeatKeys {
    bond: OutPoint,
    bond_value: u64,
    bs: Scalar,
    bc: Scalar,
    bf: u32,
    payout: bitcoin::ScriptBuf,
    okey: String,
    /// the pool's id (both keys): the ledger counts only cases naming it
    opid: String,
}

/// On taking a seat: commit the seat's case unit (twice the case value, or its largest penalty if more)
/// under the bond's script and pre-sign its
/// forfeitures — one per penalty step into the case's seizure output (§10.4, §12) and the seat
/// forfeiture refunding the fee if this seat misses its commit deadline.
#[allow(clippy::too_many_arguments)]
fn take_seat(
    n: &mut Node,
    k: &SeatKeys,
    a: Option<&Alerted>,
    r: Option<&Rostered>,
    case_id: &str,
    tier: u32,
    refund: &bitcoin::ScriptBuf,
    height: u32,
) -> Option<u64> {
    let (Some(a), Some(r)) = (a, r) else {
        return None;
    };
    let oxo = wire::xonly(&k.okey).unwrap();
    let me_bond = arb::Bond::single(
        k.bond,
        k.bond_value,
        xo(&k.bs),
        xo(&k.bc),
        k.bf,
        k.payout.clone(),
    );
    let Some((st, _)) = arb::case_seizure(a, Some(r)) else {
        n.log("case names no archivists; no seizure output to forfeit to");
        return None;
    };
    let fee = arb::seat_fee(a.template.arb_fee, tier);
    // the seat's stake: its own output, so forfeitures pre-signed for seats held at once never spend
    // the same coin
    // its momentum when seated (§10.4) sets the largest step it could owe, and so its stake
    let d = arb::momentum(&arb::ledger(&n.history, &n.rpc, &k.opid), &n.me(), height);
    let max = arb::max_step(d);
    let case_value: u64 = a.template.pots.iter().sum();
    let value = arb::unit_value(case_value, max, fee);
    n.log(&format!(
        "momentum {d:.2} on taking the seat: penalties up to {:.1}× the fee, case unit {value} sats",
        max as f64 / 10.0
    ));
    let sop = match n.rpc.fund(&me_bond.tree(&oxo).script_pubkey(), value) {
        Ok(op) => op,
        Err(e) => {
            n.log(&format!("case unit not posted: {e}"));
            return None;
        }
    };
    n.rpc.mine(1).ok();
    let stake = me_bond.stake(sop, value);
    let sigs: Vec<String> = stake
        .forfeit_digests(&oxo, fee, &st.script_pubkey(), refund, max)
        .iter()
        .map(|d| hex::encode(sign_bip340(&k.bs, d)))
        .collect();
    if !flag("--no-forfeits") {
        n.send_case(
            case_id,
            &[],
            Msg::Forfeits {
                case_id: case_id.to_string(),
                tier,
                stake: sop.to_string(),
                value,
                sigs,
                holders: vec![],
                preferred: String::new(),
            },
            false,
        );
    }
    Some(value)
}

/// After a case is final: waits for its review draw (mining to the draw block on regtest) and, if the
/// draw passed the case over, releases this arbitrator's units back under its bond's script with the
/// pool's co-signature (§10.2, §10.3). None while the draw block is not yet mined; Some(true) when the
/// units are free, Some(false) when the case was drawn and the units stay held through the review.
#[allow(clippy::too_many_arguments)]
fn release_units(
    n: &mut Node,
    view: &pool::PoolView,
    a: &Alerted,
    r: &Rostered,
    cold: Scalar,
    session: &mut u32,
    announced: &mut std::collections::HashSet<String>,
    release_seen: &mut HashMap<String, Instant>,
) -> Option<bool> {
    let rp = arb::Replay::build(&n.history, a, r, &n.rpc)?;
    let Some(dr) = rp.review_draw(a, &n.rpc) else {
        // regtest: nobody else mines, so the arbitrator mines toward the draw block itself; on a
        // real chain it just checks again later
        if n.rpc.is_regtest() {
            n.rpc.mine(1).ok();
        }
        return None;
    };
    let c = rp.case.clone();
    let me = n.me();
    let first = announced.insert(c.clone());
    if first {
        n.check(
            &format!(
                "case {}: review draw at block {} ({}% for a {} final panel): {}",
                crate::pre(&c, 8),
                dr.height,
                dr.rate_bp / 100,
                if dr.split { "split" } else { "unanimous" },
                if dr.drawn {
                    "drawn for review; units held"
                } else {
                    "passed over"
                }
            ),
            true,
            "",
        );
    }
    let oxo = wire::xonly(&view.key_hex()).unwrap();
    let state = rp.review_state(a, &n.rpc);
    // releases wait for the case's own penalties to be distributed (up to --release-wait s), so the
    // pool is not asked for a dozen releases while it co-signs the case's forfeitures
    let held = rp.review_holds(a, &n.rpc);
    if !held {
        let since = *release_seen.entry(c.clone()).or_insert_with(Instant::now);
        if since.elapsed() < secs(num("--release-wait", 600u64)) {
            let pens = rp.penalties();
            if rp.waits() && !pens.is_empty() {
                return None;
            }
            if let Some((d, _)) = rp.distribution(&pens) {
                if n.rpc.confirmations(&d.compute_txid()) == 0 {
                    return None;
                }
            }
        }
    }
    if held {
        // --greedy-release: ask for the release anyway; every pool member's replay must refuse
        if first && flag("--greedy-release") {
            if let Some((_, _, b, tx, d)) = rp
                .units()
                .into_iter()
                .filter(|u| u.1 == me)
                .map(|(k, w, b)| {
                    let (tx, d) = b.release_tx(&oxo);
                    (k, w, b, tx, d)
                })
                .next()
            {
                let me_n = u16::from_str_radix(crate::pre(&me, 4), 16).unwrap_or(0) as u32;
                let res = pool::cosign_tries(
                    n,
                    view,
                    &c,
                    &serialize_hex(&tx),
                    0,
                    &d,
                    100_000 + me_n * 256 + 200,
                    1,
                );
                n.check(
                    &format!(
                        "the pool refuses to release a {}-sat unit of a case drawn for review",
                        b.value
                    ),
                    res.is_err(),
                    &res.err().unwrap_or_default(),
                );
            }
        }
        return None;
    }
    match &state {
        arb::ReviewState::Confirmed(_) => {
            let held = rp.overturned_voters().iter().any(|x| x.1 == me);
            n.check(
                &format!(
                    "case {}: the staged review confirmed a different verdict; {}",
                    crate::pre(&c, 8),
                    if held {
                        "this arbitrator voted for the overturned one: its unit is held for seizure"
                    } else {
                        "units of those who did not vote for the overturned one released"
                    }
                ),
                true,
                "",
            );
            if held {
                return Some(false);
            }
        }
        arb::ReviewState::Cleared(st) => n.check(
            &format!(
                "case {}: the staged review cleared the verdict at stage {st}; units released",
                crate::pre(&c, 8)
            ),
            true,
            "",
        ),
        arb::ReviewState::Pending(_) => n.log(&format!(
            "case {}: its random review waits for enough eligible reviewers; units released meanwhile",
            crate::pre(&c, 8)
        )),
        _ => {}
    }
    let mut ok = true;
    for (k, w, b, mut tx, d) in rp.releasable(a, &n.rpc) {
        if w != me {
            continue;
        }
        let csig = sign_bip340(&cold, &d);
        // signing sessions are numbered per case, and every seat of the case releases at once:
        // each arbitrator takes its own range, from its key, so requests never share a session
        let me_n = u16::from_str_radix(crate::pre(&me, 4), 16).unwrap_or(0) as u32;
        let first = 100_000 + me_n * 256 + (*session % 256);
        let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, first).and_then(
            |(osig, _, signers)| {
                b.release_witness(&oxo, &mut tx, &csig, &osig);
                n.rpc.package(&tx).map(|t| (t, signers))
            },
        );
        *session += 10;
        ok &= res.is_ok();
        n.check(
            &format!(
                "tier {k} unit of {} sats released under the bond's script by the pool's co-signature",
                b.value
            ),
            res.is_ok(),
            &match &res {
                Ok((t, s)) => format!("{} (pool members {s:?})", &t.to_string()[..16]),
                Err(e) => e.clone(),
            },
        );
    }
    Some(ok)
}

/// The staged review of a case, as its convener runs it (§10.3): once the pool has attested the case
/// and its review draw is mined, convene the stage that is due, if any. True once nothing more is due:
/// the draw passed the case over, or the review cleared or confirmed.
fn convene_review(
    n: &mut Node,
    view: &PoolView,
    a: &Alerted,
    r: &Rostered,
    first_seen: &mut HashMap<String, Instant>,
    relays: &mut HashMap<(String, u32), Relay>,
) -> bool {
    let c = a.case_hex.clone();
    let attested: std::collections::HashSet<&String> = n
        .history
        .iter()
        .filter(|e| matches!(&e.msg, Msg::AttestShare { case_id, .. } if *case_id == c))
        .map(|e| &e.sender)
        .collect();
    if attested.len() < view.t {
        return false;
    }
    // diagnostics (Astra's review): where the review stands, once a minute per case, so a stop is
    // never silent
    let diag = first_seen.get(&format!("diag:{c}")).is_none_or(|t| t.elapsed() > secs(60));
    let Some(rp) = arb::Replay::build_core(&n.history, a, r, &n.rpc) else {
        if diag {
            first_seen.insert(format!("diag:{c}"), Instant::now());
            n.log(&format!("case {}: review check: replay not built", crate::pre(&c, 8)));
        }
        return false;
    };
    if rp.final_ruling().is_none() {
        // no final ruling on record (yet, or for now): looked at again later, never settled on it -
        // settling here once stopped a review midway for good when a pass momentarily saw none
        if first_seen.get(&format!("noruling:{c}")).is_none_or(|t| t.elapsed() > secs(60)) {
            first_seen.insert(format!("noruling:{c}"), Instant::now());
            n.log(&format!(
                "case {}: no final ruling in this pass ({} tiers on record); looking again later",
                crate::pre(&c, 8),
                rp.tiers.len()
            ));
        }
        return false;
    }
    let Some(dr) = rp.review_draw(a, &n.rpc) else {
        return false;
    };
    if diag && (dr.drawn || rp.flagger.is_some()) {
        first_seen.insert(format!("diag:{c}"), Instant::now());
        let mut ks: Vec<_> = rp.reviews.keys().copied().collect();
        ks.sort();
        n.log(&format!(
            "case {}: review state {:?}; draw height {}; review pool {}; flagger {}; stages [{}]",
            crate::pre(&c, 8),
            rp.review_state(a, &n.rpc),
            dr.height,
            rp.review_pool,
            rp.flagger.as_deref().map(|f| crate::pre(f, 8)).unwrap_or("none"),
            ks.iter()
                .map(|k| {
                    let t = &rp.reviews[k];
                    // seats whose commitment or reveal is missing from this node's record, and
                    // reveals the record holds that replay did not count
                    let has = |commit: bool, w: &String| {
                        n.history.iter().any(|e| &e.sender == w && match &e.msg {
                            Msg::VerdictCommit { case_id, tier, .. } => commit && *case_id == c && tier == k,
                            Msg::VerdictReveal { case_id, tier, .. } => !commit && *case_id == c && tier == k,
                            _ => false,
                        })
                    };
                    let short = |v: Vec<&String>| v.iter().map(|w| crate::pre(w, 8)).collect::<Vec<_>>().join(",");
                    let heights = |commit: bool| -> String {
                        n.history.iter().filter(|e| t.seats.contains(&e.sender) && match &e.msg {
                            Msg::VerdictCommit { case_id, tier, .. } => commit && *case_id == c && tier == k,
                            Msg::VerdictReveal { case_id, tier, .. } => !commit && *case_id == c && tier == k,
                            _ => false,
                        }).map(|e| format!("{}@{}", crate::pre(&e.sender, 4), e.height)).collect::<Vec<_>>().join(",")
                    };
                    format!(
                        "{}: {} seats, start {:?}, commits [{}], reveals at [{}], fee_paid {}, committed {}, {} reveals (no commit on record: [{}]; no reveal on record: [{}]; on record but not counted: [{}])",
                        review_stage_label(*k),
                        t.seats.len(),
                        t.stage_start,
                        heights(true),
                        heights(false),
                        t.fee_paid,
                        t.committed,
                        t.reveals.len(),
                        short(t.seats.iter().filter(|w| !has(true, w)).collect()),
                        short(t.seats.iter().filter(|w| !has(false, w)).collect()),
                        short(t.seats.iter().filter(|w| has(false, w) && !t.reveals.iter().any(|x| &x.0 == *w)).collect()),
                    )
                })
                .collect::<Vec<_>>()
                .join("; ")
        ));
    }
    call_hosts(n, &rp, first_seen);
    match rp.review_state(a, &n.rpc) {
        // passed over: nothing to convene unless a bonded arbitrator flags it later
        arb::ReviewState::NotDrawn => {
            if first_seen
                .insert(format!("draw:{c}"), Instant::now())
                .is_none()
            {
                n.log(&format!(
                    "case {}: review draw at block {} passed it over ({}%)",
                    crate::pre(&c, 8),
                    dr.height,
                    dr.rate_bp / 100
                ));
            }
            false
        }
        arb::ReviewState::Pending(st) => {
            // the round's panel to work on: a supplementary panel it needs, or its latest panel
            // (its own or a supplementary one still running), or its own panel to seat
            let due_supp = rp.supplement_due(a, &n.rpc).filter(|(sk, _)| arb::review_round(*sk) == st).map(|x| x.0);
            let last = (0..).take_while(|j| rp.reviews.contains_key(&rp.review_tier(st, *j))).last();
            let k = due_supp.or(last.map(|j| rp.review_tier(st, j))).unwrap_or(rp.review_tier(st, 0));
            // a panel this relayer is already moving: one more step, never a wait
            if relays.contains_key(&(c.clone(), k)) {
                first_seen.insert(format!("conv:{c}:{k}"), Instant::now());
                let tries = first_seen.keys().filter(|x| x.starts_with(&format!("retry:{c}:{k}:"))).count();
                let out = review_stage(n, a, r, view, k, relays);
                after_stage_run(n, first_seen, &c, k, tries, out);
                return false;
            }
            let lbl = review_stage_label(k);
            // seated validly already (by anyone): its panel has not committed yet. Once its reveal
            // window has closed with no commitment on record (a convener that stopped midway), any
            // archivist records it from replay's ballots, at most every two minutes
            if let Some(t) = rp.reviews.get(&k) {
                // seated, but its clock never started (the relayer stopped before acceptance,
                // replacements or the final roster): after --relayer-takeover blocks (120) any
                // archivist resumes it from the record, the same roster
                // the panel's last relayer activity on record (seating, a reseating, the roster
                // declared): a relayer still moving it is never taken over
                let seated_h = n
                    .history
                    .iter()
                    .filter(|e| r.archivists.contains(&e.sender))
                    .filter(|e| matches!(&e.msg, Msg::Seated { case_id, tier, .. } | Msg::Reseated { case_id, tier, .. } | Msg::ReviewSeats { case_id, tier, .. } if *case_id == c && *tier == k))
                    .map(|e| e.height)
                    .max()
                    .unwrap_or(0)
                    .max(t.seat_height.values().copied().min().unwrap_or(0));
                let mine_running = first_seen.get(&format!("conv:{c}:{k}")).is_some_and(|x| x.elapsed() < secs(600));
                let tried = first_seen.get(&format!("take:{c}:{k}")).is_some_and(|x| x.elapsed() < secs(120));
                if t.stage_start.is_none() && !t.committed && !mine_running && !tried && n.tip() >= seated_h + num("--relayer-takeover", 120u32) {
                    first_seen.insert(format!("take:{c}:{k}"), Instant::now());
                    n.check(&format!("case {}: review {lbl} seated at block {seated_h} but its clock never started; resuming it as relayer", crate::pre(&c, 8)), true, "");
                    let out = review_stage(n, a, r, view, k, relays);
                    after_stage_run(n, first_seen, &c, k, 0, out);
                    return false;
                }
                let close = t.stage_start.map(|h| h + a.template.commit_blocks + a.template.reveal_blocks);
                let stalled = !t.committed && close.is_some_and(|cl| n.tip() >= cl + crate::draw_depth() + 2);
                let recent = first_seen.get(&format!("rec:{c}:{k}")).is_some_and(|x| x.elapsed() < secs(120));
                if stalled && !recent {
                    first_seen.insert(format!("rec:{c}:{k}"), Instant::now());
                    n.log(&format!("case {}: review {lbl} seated and its reveal window closed with no commitment on record; recording it from replay", crate::pre(&c, 8)));
                    let seats = t.seats.clone();
                    let _ = record_stage(n, a, r, k, &seats, vec![], close.unwrap_or(0), Instant::now());
                }
                return false;
            }
            // convened by me but no valid seating recorded by replay: after a bounded wait, log why
            // and retry (idempotent: the same draw block and the same seats); never cleared by timeout
            // real failed attempts are counted apart from any tally: three come quickly, then one every
            // ten minutes, so a funded stage stays pending and resumes as reviewers come back
            let tries = first_seen.keys().filter(|x| x.starts_with(&format!("retry:{c}:{k}:"))).count();
            let last_try = first_seen
                .iter()
                .filter(|(x, _)| x.starts_with(&format!("retry:{c}:{k}:")))
                .map(|(_, t)| t.elapsed())
                .min();
            // after three quick tries, one attempt every --convene-backoff-blocks blocks (6, about an
            // hour on mainnet): an outage only delays the stage until the network is back
            let last_h = first_seen.keys().filter_map(|x| x.strip_prefix(&format!("retryh:{c}:{k}:")).and_then(|h| h.parse::<u32>().ok())).max();
            let backed_off = tries >= 3
                && last_try.is_some()
                && last_h.is_some_and(|h| n.tip() < h + num("--convene-backoff-blocks", 6u32));
            // waiting on the chain (its draw block, enough eligible reviewers): look again a minute on
            if first_seen.get(&format!("wait:{c}:{k}")).is_some_and(|t| t.elapsed() < secs(60)) {
                return false;
            }
            if let Some(at) = first_seen.get(&format!("conv:{c}:{k}")).copied() {
                if at.elapsed() < secs(num("--convene-retry", 90u64)) || backed_off {
                    return false;
                }
                n.log(&format!(
                    "case {}: review {lbl} convened {} s ago but replay records no valid seating (state Pending({st}), review pool {}, draw height {:?}, flagger {}); retrying (attempt {})",
                    crate::pre(&c, 8),
                    at.elapsed().as_secs(),
                    rp.review_pool,
                    rp.stage_draw_height(a, &n.rpc, &n.history, st),
                    rp.flagger.as_deref().map(|f| crate::pre(f, 8)).unwrap_or("none"),
                    tries + 1
                ));
                first_seen.insert(format!("retry:{c}:{k}:{tries}"), Instant::now());
                first_seen.insert(format!("retryh:{c}:{k}:{}", n.tip()), Instant::now());
                first_seen.remove(&format!("conv:{c}:{k}"));
            }
            // the first archivist convenes; each later one only once the stage has been due for a
            // grace period per place ahead of it, so a first archivist that never convenes holds
            // nothing back (any registered arbitrator may also open it)
            let place = r.archivists.iter().position(|x| *x == n.me()).unwrap_or(0) as u32;
            if place > 0 {
                let due = *first_seen.entry(format!("due:{c}:{k}")).or_insert_with(Instant::now);
                if due.elapsed() < secs(place as u64 * num("--convene-grace", 120u64)) {
                    return false;
                }
                n.log(&format!(
                    "case {}: review {lbl} due and not convened; convening it as archivist {}",
                    crate::pre(&c, 8),
                    place + 1
                ));
            }
            if st == 0 {
                // the review takes up a closed case: its penalties taken and distributed first, unless
                // nobody collects them within --review-wait of the case's attestation
                let since = *first_seen.entry(c.clone()).or_insert_with(Instant::now);
                if since.elapsed() < secs(num("--review-wait", 600u64)) {
                    if let Some(full) = arb::Replay::build(&n.history, a, r, &n.rpc) {
                        let pens = full.penalties();
                        if full.waits() && !pens.is_empty() {
                            return false;
                        }
                        if let Some((d, _)) = full.distribution(&pens) {
                            if n.rpc.confirmations(&d.compute_txid()) == 0 {
                                return false;
                            }
                        }
                    }
                } else {
                    n.log(&format!(
                        "case {}: its penalties not distributed after {} s; reviewing anyway",
                        crate::pre(&c, 8),
                        since.elapsed().as_secs()
                    ));
                }
                n.check(
                    &match &rp.flagger {
                        Some(f) => format!(
                            "case {}: passed over by the draw, flagged by {}; its whole budget is on chain; convening the staged review",
                            crate::pre(&c, 8),
                            crate::pre(&f, 8)
                        ),
                        None => format!(
                            "case {}: drawn for review at block {} ({}% for a {} final panel); convening the staged review",
                            crate::pre(&c, 8),
                            dr.height,
                            dr.rate_bp / 100,
                            if dr.split { "split" } else { "unanimous" }
                        ),
                    },
                    true,
                    "",
                );
            }
            if backed_off {
                return false;
            }
            first_seen.insert(format!("conv:{c}:{k}"), Instant::now());
            let out = review_stage(n, a, r, view, k, relays);
            after_stage_run(n, first_seen, &c, k, tries, out);
            false
        }
        arb::ReviewState::Cleared(st) => {
            let early = rp.review_outcome.as_ref().is_some_and(|o| o.prelim_clear);
            if first_seen.insert(format!("cleared:{c}:{}", rp.past.len()), Instant::now()).is_none() {
                n.check(
                    &format!(
                        "case {}: {}",
                        crate::pre(&c, 8),
                        // the recorded reason, from replay: a unanimous preliminary clearance, or a stage
                        // that did not pass its gate
                        if early {
                            "the 3-seat preliminary review cleared the verdict unanimously".to_string()
                        } else {
                            format!("the staged review cleared the verdict at stage {st}")
                        }
                    ),
                    true,
                    "",
                );
            }
            // a flagged review's budget pays its reviewers now; looked at again until that is on chain, and
            // after a unanimous preliminary clearance for good, since another flag can open a new review
            rp.budget.is_none() || settle_deposits(n, view, a, r, first_seen) && !early
        }
        arb::ReviewState::Confirmed(v) => {
            if first_seen.insert(format!("overturned:{c}"), Instant::now()).is_none() {
                n.check(
                    &format!(
                        "case {}: three review panels in turn found {} by two thirds: the verdict is overturned",
                        crate::pre(&c, 8),
                        verdict_classes(&v)
                    ),
                    true,
                    "",
                );
            }
            collect_review_seizure(n, view, a, r, first_seen)
        }
    }
}

/// One stage of the staged review, as its convener runs it (§10.3): the panel drawn by block hash from
/// the whole pool (everyone registered who sat on neither the case nor an earlier stage); each drawn
/// reviewer accepts, and gets the case key, or posts a replacement fee, and the seat goes to one drawn
/// blind from those who offer for it once the leaver has paid; a reviewer silent past the window is
/// counted as declining and its seat drawn again. Then the findings, by commit-reveal, at two thirds
/// (80% at every stage is needed only to take an entry bond or expel).
fn review_stage_label(tier: u32) -> String {
    let base = match arb::review_round(tier) {
        0 => "preliminary panel".to_string(),
        r => format!("round {r}"),
    };
    let base = match arb::review_supplement(tier) {
        0 => base,
        j => format!("{base}, supplementary panel {j}"),
    };
    match arb::review_attempt(tier) {
        0 => base,
        n => format!("{base} of review {}", n + 1),
    }
}

/// The flagger's durable record of review payments: tag -> {roster, amounts, txid}. Kept next to the
/// link keys (test chains), written whole through a temporary file and a rename.
fn payments_path(name: &str, me: &str) -> String {
    let dir = crate::config::var("BITAID_LINK_DIR")
        .unwrap_or_else(|_| format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into())));
    format!("{dir}/{name}_{}.json", crate::pre(me, 8))
}

fn payments_book(name: &str, me: &str) -> serde_json::Map<String, serde_json::Value> {
    std::fs::read_to_string(payments_path(name, me))
        .ok()
        .and_then(|t| serde_json::from_str(&t).ok())
        .unwrap_or_default()
}

fn save_payments_book(name: &str, me: &str, book: &serde_json::Map<String, serde_json::Value>) -> bool {
    let path = payments_path(name, me);
    if let Some(d) = std::path::Path::new(&path).parent() {
        let _ = std::fs::create_dir_all(d);
    }
    let tmp = format!("{path}.tmp");
    std::fs::write(&tmp, serde_json::to_vec(book).unwrap_or_default()).is_ok() && std::fs::rename(&tmp, &path).is_ok()
}

/// Pays `to` at most once under `tag` (Astra's review). The signed transaction and its txid are
/// written to a durable intent, bound to `bind` (a roster, a bill), before it is broadcast; a later
/// call asks the wallet about that one transaction (no wallet-wide scan): known and not conflicted,
/// it is the payment (sent again if needed, same bytes); unknown, it was never broadcast and is sent
/// now; conflicted, a new one replaces it. A wallet that does not answer pays nothing. Returns the
/// txid and whether it had been paid before.
fn pay_once(n: &mut Node, book_name: &str, tag: &str, bind: serde_json::Value, to: &[(bitcoin::ScriptBuf, u64)], record: Option<&[u8]>) -> Result<(String, bool), String> {
    let me = n.me();
    let mut book = payments_book(book_name, &me);
    if let Some(p) = book.get(tag).cloned() {
        if p["bind"] != bind {
            return Err("this payment is bound to another roster or bill".into());
        }
        let (txid, hex) = (p["txid"].as_str().unwrap_or("").to_string(), p["hex"].as_str().unwrap_or("").to_string());
        match n.rpc.payment_state(&txid)? {
            Some(true) => {
                let _ = n.rpc.broadcast_hex(&hex);
                return Ok((txid, true));
            }
            None => {
                n.rpc.broadcast_hex(&hex)?;
                return Ok((txid, false));
            }
            Some(false) => {}
        }
    }
    let (hex, txid) = n.rpc.prepare_payment(to, record)?;
    book.insert(tag.to_string(), serde_json::json!({ "bind": bind, "txid": txid.to_string(), "hex": hex }));
    if !save_payments_book(book_name, &me, &book) {
        return Err("could not record the payment intent".into());
    }
    n.rpc.broadcast_hex(&hex)?;
    Ok((txid.to_string(), false))
}

/// Flags a closed case (§10.3): the whole review budget, sized on the network now, paid once into the
/// case's seizure script with its record. Ok(None) while the review draw is not known or the wallet
/// did not answer; Err when the case can't be flagged. Returns the transaction, its sats and seats.
fn fund_flag(n: &mut Node, a: &Alerted, r: &Rostered) -> Result<Option<(String, u64, usize)>, String> {
    let c = a.case_hex.clone();
    let me = n.me();
    let Some(rp) = arb::Replay::build_core(&n.history, a, r, &n.rpc) else { return Ok(None) };
    if rp.review_draw(a, &n.rpc).is_none() {
        return Ok(None);
    }
    // one already on its way keeps its own size and block: only a payment the chain can no longer
    // take is quoted again
    let tag = |nth: usize| if nth == 0 { format!("bitaid-flag:{c}") } else { format!("bitaid-flag:{c}:{nth}") };
    let (sats, quoted, nth) = match rp.quote_flag(a, &n.history, &n.rpc, &me) {
        Ok(q) => q,
        Err(e) if payments_book("review_budgets", &me).contains_key(&tag(rp.past.len())) => return Err(format!("{e}; the budget already sent comes back whole if it was not first")),
        Err(e) => return Err(e),
    };
    let spk = rp.seizure_spk().ok_or("no seizure script")?;
    let case: [u8; 32] = wire::h32(&c).ok_or("malformed case")?;
    let record = crate::ledger::flag_record(&case, &n.keys.x_only_public_key().0, quoted);
    match pay_once(n, "review_budgets", &tag(nth), serde_json::json!(c), &[(spk, sats)], Some(&record)) {
        Ok((txid, _)) => {
            n.rpc.mine(1).ok();
            Ok(Some((txid, sats, (sats / (arb::FLAGGED_SEAT_FEES * rp.base_fee.max(1))) as usize)))
        }
        Err(e) => {
            n.log(&format!("case {}: flag budget not sent: {e}; tried again", crate::pre(&c, 8)));
            Ok(None)
        }
    }
}

/// What the relayer does after a step of a review panel (its retry policy; replay decides the rest).
fn after_stage_run(n: &mut Node, first_seen: &mut HashMap<String, Instant>, c: &str, k: u32, tries: usize, out: StageRun) {
    let lbl = review_stage_label(k);
    match out {
        // the chain is not ready for it: not an attempt
        StageRun::Waiting(why) => {
            n.log(&format!("case {}: review {lbl} waiting: {why}", crate::pre(c, 8)));
            first_seen.remove(&format!("conv:{c}:{k}"));
            first_seen.insert(format!("wait:{c}:{k}"), Instant::now());
        }
        // a real failed attempt: counted, and retried under the backoff
        StageRun::SeatingFailed(why) => {
            n.log(&format!(
                "case {}: review {lbl} attempt {} failed to seat: {why}; the stage stays pending",
                crate::pre(c, 8),
                tries + 1
            ));
            first_seen.remove(&format!("conv:{c}:{k}"));
            first_seen.insert(format!("retry:{c}:{k}:{tries}"), Instant::now());
            first_seen.insert(format!("retryh:{c}:{k}:{}", n.tip()), Instant::now());
        }
        // recorded (with or without a two-thirds finding): replay decides from here
        StageRun::Recorded => {
            first_seen.insert(format!("rec:{c}:{k}"), Instant::now());
        }
        // moving on: stepped again on a later pass
        StageRun::InProgress => {}
    }
}

/// How one attempt at a review stage ended, for the convener's retry policy (never the decision,
/// which replay makes from the record).
enum StageRun {
    /// the chain is not ready for it yet (its draw block, enough eligible reviewers)
    Waiting(String),
    /// seating, a replacement or the payment failed: a real attempt
    SeatingFailed(String),
    /// the panel sat and its stage was recorded, with or without a two-thirds finding
    Recorded,
    /// seated and moving on (acceptance, payment, its clock, reveals): stepped again later
    InProgress,
}

/// One relayer's work on one review panel, kept between steps (the archivist never blocks on it).
pub(crate) struct Relay {
    seats: Vec<String>,
    eligible: Vec<String>,
    /// who may never take a seat of this panel: the case's parties and panels, earlier reviewers and
    /// the flagger
    excluded: Vec<String>,
    gone: Vec<String>,
    state: HashMap<String, RelaySeat>,
    offers: HashMap<String, Vec<String>>,
    /// replacements to draw once their draw block is buried: (seat replaced, block, Some(fee) for a
    /// leaver's paid replacement from its offers, None for a silent seat drawn from the pool)
    pending: Vec<(String, u32, Option<u64>)>,
    /// how far this relayer has read the case record for the panel's answers, payments and reveals
    cursor: usize,
    phase: RelayPhase,
    since: Instant,
    t0: Instant,
    size: usize,
    received: Vec<(String, Ballot)>,
    close: u32,
    /// said once: a silent seat found nobody left to replace it
    short: bool,
}

#[derive(Clone)]
pub(crate) enum RelaySeat {
    Drawn(Instant),
    Leaving(u64),
    AwaitPay(String, u64),
    Keyed,
}

#[derive(Clone, PartialEq)]
pub(crate) enum RelayPhase {
    Accepting,
    Clock,
    Collect,
    Record,
}

/// One step of a review panel (§10.3), never waiting: seat it, then on each later step read what the
/// record holds since the last one (answers, offers, payments, reveals) and move it on. Every
/// deadline is a block or a bounded time measured between steps, so an archivist streaming, storing
/// or relaying other cases is never held by a panel waiting on its reviewers (FaithStandard).
fn review_stage(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    view: &PoolView,
    k: u32,
    relays: &mut HashMap<(String, u32), Relay>,
) -> StageRun {
    let c = a.case_hex.clone();
    if let Some(mut rl) = relays.remove(&(c.clone(), k)) {
        let out = relay_step(n, a, r, k, &mut rl);
        if matches!(out, StageRun::InProgress) {
            relays.insert((c, k), rl);
        }
        return out;
    }
    let st = arb::review_round(k);
    let lbl = review_stage_label(k);
    // the stage's size under the review's schedule, scaled to the independent arbitrators registered
    // at its draw block (FaithStandard): a small network gets smaller stages, or none past the
    // preliminary
    let size = arb::Replay::build_core(&n.history, a, r, &n.rpc)
        .map(|rp| {
            if arb::review_supplement(k) > 0 {
                // a supplementary panel: as many seats as the round's votes went missing
                rp.supplement_due(a, &n.rpc).filter(|x| x.0 == k).map(|x| x.1).or_else(|| rp.reviews.get(&k).map(|t| t.seats.len())).unwrap_or(0)
            } else {
                rp.review_size(k)
            }
        })
        .unwrap_or_else(|| arb::panel_size(k));
    if size == 0 {
        return StageRun::Waiting("the network is too small for this stage (its schedule has no seats)".into());
    }
    if view.key_hex() != a.oracle_key { return StageRun::Waiting("wrong review pool".into()); }
    let t0 = Instant::now();
    // the draw block is fixed by the chain (Replay::stage_draw_height), not by this convener; the
    // list is the whole eligible pool
    // a stage already seated (by a relayer that stopped midway) is resumed at its own draw block:
    // the same eligible list, so the same roster (Astra's review: relayer failover)
    // a stage another relayer already seated: resumed with the roster the record holds (its draw and
    // any replacements), never drawn again
    let resumed: Option<Vec<String>> = arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| rp.reviews.get(&k).map(|t| t.seats.clone()));
    let resuming = resumed.is_some();
    let Some(draw_h) = arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| {
        rp.reviews
            .get(&k)
            .and_then(|t| t.seat_height.values().copied().min())
            .or_else(|| {
                if arb::review_supplement(k) > 0 {
                    rp.supplement_due(a, &n.rpc).filter(|x| x.0 == k).and_then(|x| rp.supplement_draw_height(a, &n.rpc, &n.history, k, x.1))
                } else {
                    rp.stage_draw_height(a, &n.rpc, &n.history, st)
                }
            })
    }) else {
        let short = arb::Replay::build_core(&n.history, a, r, &n.rpc).is_some_and(|rp| rp.review_short);
        return StageRun::Waiting(if short {
            "too few eligible reviewers at its draw block; drawn again once enough are eligible".into()
        } else {
            "its draw block is not fixed yet (the previous stage's clock has not run)".into()
        });
    };
    // the draw block buried first (no blocking: on regtest a block is mined, elsewhere the step comes back)
    if n.rpc.height() < draw_h + crate::draw_depth() {
        if n.rpc.is_regtest() {
            n.rpc.mine(1).ok();
        }
        return StageRun::Waiting(format!("its draw block {draw_h} is not buried yet"));
    }
    n.send_case(
        &c,
        &[],
        Msg::Escalate {
            case_id: c.clone(),
            tier: k,
            reason: format!("staged review, {lbl}"),
            post: String::new(),
        },
        false,
    );
    let Some(replay) = arb::Replay::build_core(&n.history, a, r, &n.rpc) else {
        return StageRun::Waiting("the case record does not replay yet".into());
    };
    let mut excluded = replay.review_excluded();
    // the case's own parties never sit on its review; the rest is the one rule replay applies
    excluded.insert(a.caller.clone());
    excluded.extend(r.seats.iter().cloned());
    let reg = arb::registry_at(&n.history, draw_h - 2);
    // suspended for inactivity (§10.3): no review draws
    let off = arb::inactive(&n.history, draw_h);
    for w in &off {
        if reg.contains_key(w) {
            n.log(&format!(
                "{} suspended for inactivity: left more than 80% of its review draws unanswered",
                crate::pre(w, 8)
            ));
        }
    }
    let mut eligible: Vec<String> = replay.eligible_reviewers(&n.history, &n.rpc, draw_h, &excluded).into_keys().collect();
    eligible.sort();
    // a reviewed case whose log is still being fetched may have reserved the same bonds: no new draw
    // until it is read (it delays a while and never stops: `reviews_unread`)
    let unread = n.reviews_unread(&a.oracle_key);
    if !resuming && !unread.is_empty() {
        return StageRun::Waiting(format!("the record of {} other reviewed case(s) is still being read", unread.len()));
    }
    if !resuming && eligible.len() < size {
        return StageRun::Waiting(format!("{} eligible arbitrators in the pool, {size} needed", eligible.len()));
    }
    let h = draw_h;
    let bh = n.rpc.block_hash(h).unwrap_or_default();
    let seats = resumed.clone().unwrap_or_else(|| arb::draw(&bh, &c, k, &eligible, size));
    if !resuming {
        n.send_case(
            &c,
            &seats,
            Msg::Seated {
                case_id: c.clone(),
                tier: k,
                height: h,
                block_hash: bh,
                offers: eligible.clone(),
                seats: seats.clone(),
                sealed_keys: vec![],
                refund_spk: String::new(),
            },
            false,
        );
    }
    // test fixture (regtest only): a relayer that freshly seats the preliminary panel stops right
    // after, so another archivist must resume acceptance, replacements and payment from the record
    // (only the first relayer to do so: a marker file next to the link keys records it)
    let mark = format!("{}/crash-relayer-{}", crate::config::var("BITAID_LINK_DIR").unwrap_or(".".into()), crate::pre(&c, 8));
    if flag("--stop-after-seating") && n.rpc.is_regtest() && st == 0 && !resuming && std::fs::OpenOptions::new().write(true).create_new(true).open(&mark).is_ok() {
        n.check(&format!("review {lbl}: seated; stopping here (test: relayer failover)"), true, "");
        std::process::exit(0);
    }
    n.check(
        &format!(
            "review {lbl}: {size} of the {} eligible arbitrators in the pool drawn from block {h}; each must accept or pay its replacement",
            eligible.len()
        ),
        true,
        "",
    );
    // the record is read from the start: a relayer resuming a panel replays what is on record
    let payouts = arb::registry(&n.history);
    let rl = Relay {
        state: seats
            .iter()
            .map(|x| {
                let owed = replay.reviews.get(&k).and_then(|t| t.paid_in.get(x)).filter(|o| {
                    leaver_paid(&n.history, &c, k, o, |txid| payouts.get(x).map_or(0, |b| n.rpc.paid_to(txid, &b.payout)))
                });
                (x.clone(), match owed.cloned() {
                    // its leaver's payment is on record and hands it the key again below
                    Some((leaver, fee)) => RelaySeat::AwaitPay(leaver, fee),
                    None => RelaySeat::Drawn(Instant::now()),
                })
            })
            .collect(),
        seats,
        eligible,
        excluded: excluded.into_iter().collect(),
        gone: arb::Replay::build_core(&n.history, a, r, &n.rpc)
            .and_then(|rp| rp.reviews.get(&k).map(|t| t.forfeited.clone()))
            .unwrap_or_default(),
        offers: HashMap::new(),
        pending: vec![],
        cursor: 0,
        phase: RelayPhase::Accepting,
        since: Instant::now(),
        t0,
        size,
        received: vec![],
        close: 0,
        short: false,
    };
    relays.insert((c, k), rl);
    StageRun::InProgress
}

/// Whether the leaver whose seat a replacement took has paid it the agreed fee (`Tier::paid_in`, the
/// change replay accepted, never a discarded one). Such a seat took the place with its offer and never
/// accepts again, so a relayer resuming the panel must not take it for a silent one. Until the payment
/// is there it is an ordinary seat, silent past the window like any other.
fn leaver_paid(hist: &[crate::wire::Envelope], case: &str, k: u32, (leaver, fee): &(String, u64), paid: impl Fn(&str) -> u64) -> bool {
    hist.iter().any(|e| {
        e.sender == *leaver
            && matches!(&e.msg, Msg::FeePaid { case_id, tier, txid } if *case_id == case && *tier == k && paid(txid) >= *fee)
    })
}

/// One non-blocking step of a seated panel (see `review_stage`).
fn relay_step(n: &mut Node, a: &Alerted, r: &Rostered, k: u32, rl: &mut Relay) -> StageRun {
    let c = a.case_hex.clone();
    let st = arb::review_round(k);
    let lbl = review_stage_label(k);
    // what the record holds for this panel since the last step
    let fresh: Vec<crate::wire::Envelope> = n.history[rl.cursor.min(n.history.len())..]
        .iter()
        .filter(|e| {
            matches!(&e.msg, Msg::ReviewAnswer { case_id, tier, .. } | Msg::FeePaid { case_id, tier, .. } | Msg::VerdictReveal { case_id, tier, .. } if *case_id == c && *tier == k)
        })
        .cloned()
        .collect();
    rl.cursor = n.history.len();
    let key = n.case_keys[&c];
    let seal = |n: &Node, who: &str| hex::encode(wire::seal(&n.keys, &wire::xonly(who).unwrap(), c.as_bytes(), &key));
    let reg = arb::registry(&n.history);
    let oxo = wire::xonly(&a.oracle_key).unwrap();
    let window = secs(num("--review-window", 30u64));
    if rl.phase == RelayPhase::Accepting {
        for env in &fresh {
            let w = env.sender.clone();
            match &env.msg {
                // an offer to take a leaver's seat at the fee it posted
                Msg::ReviewAnswer { accept: true, fee, seat, .. } if !seat.is_empty() => {
                    if matches!(rl.state.get(seat), Some(RelaySeat::Leaving(f)) if *fee <= *f)
                        && !rl.excluded.contains(&w)
                        && !rl.seats.contains(&w)
                        && !rl.gone.contains(&w)
                    {
                        let l = rl.offers.entry(seat.clone()).or_default();
                        if !l.contains(&w) {
                            l.push(w.clone());
                        }
                    }
                }
                Msg::ReviewAnswer { accept, fee, .. } => match rl.state.get(&w).cloned() {
                    Some(RelaySeat::Drawn(_)) | Some(RelaySeat::Leaving(_)) if *accept => {
                        let sk = seal(n, &w);
                        n.send_case(&c, std::slice::from_ref(&w), Msg::ReviewKey { case_id: c.clone(), tier: k, seat: w.clone(), sealed_key: sk }, false);
                        rl.state.insert(w.clone(), RelaySeat::Keyed);
                    }
                    Some(RelaySeat::Drawn(_)) => {
                        n.check(&format!("review {lbl}: {} would rather not serve and posted a replacement fee from {fee} sats", crate::pre(&w, 8)), true, "");
                        rl.state.insert(w.clone(), RelaySeat::Leaving(*fee));
                    }
                    Some(RelaySeat::Leaving(f)) if *fee > f => {
                        rl.state.insert(w.clone(), RelaySeat::Leaving(*fee));
                    }
                    _ => {}
                },
                Msg::FeePaid { txid, .. } => {
                    // a leaver paid its replacement: the replacement gets the case
                    let paid = rl.state.iter().find_map(|(x, v)| match v {
                        RelaySeat::AwaitPay(l, fee) if *l == w => Some((x.clone(), *fee)),
                        _ => None,
                    });
                    if let Some((new, fee)) = paid {
                        if reg.get(&new).is_some_and(|o| n.rpc.paid_to(txid, &o.payout) >= fee) {
                            let sk = seal(n, &new);
                            n.send_case(&c, std::slice::from_ref(&new), Msg::ReviewKey { case_id: c.clone(), tier: k, seat: new.clone(), sealed_key: sk }, false);
                            n.check(&format!("review {lbl}: the leaver paid its replacement {} the {fee} sats on chain; the case disclosed to the replacement", crate::pre(&new, 8)), true, &txid[..16.min(txid.len())]);
                            rl.state.insert(new, RelaySeat::Keyed);
                        }
                    }
                }
                _ => {}
            }
        }
        // silent past the window, or a leaver with offers: a replacement drawn from a block taken
        // now and used once buried (never waited on here)
        let tip = n.rpc.height();
        let silent: Vec<String> = rl
            .state
            .iter()
            .filter(|(x, v)| matches!(v, RelaySeat::Drawn(t) if t.elapsed() > window) && !rl.pending.iter().any(|p| &p.0 == *x))
            .map(|(x, _)| x.clone())
            .collect();
        for m in silent {
            rl.pending.push((m, tip, None));
        }
        let leavers: Vec<(String, u64)> = rl
            .state
            .iter()
            .filter_map(|(x, v)| match v {
                RelaySeat::Leaving(f) if !rl.pending.iter().any(|p| &p.0 == x) => Some((x.clone(), *f)),
                _ => None,
            })
            .collect();
        for (m, fee) in leavers {
            if rl.offers.get(&m).is_some_and(|l| l.iter().any(|w| !rl.seats.contains(w) && !rl.gone.contains(w))) {
                rl.pending.push((m, tip, Some(fee)));
            }
        }
        if n.rpc.is_regtest() && !rl.pending.is_empty() {
            n.rpc.mine(1).ok();
        }
        let ready: Vec<(String, u32, Option<u64>)> = rl.pending.iter().filter(|p| n.rpc.height() >= p.1 + crate::draw_depth()).cloned().collect();
        rl.pending.retain(|p| n.rpc.height() < p.1 + crate::draw_depth());
        let unread = !ready.is_empty() && !n.reviews_unread(&a.oracle_key).is_empty();
        for (m, h, fee) in ready {
            if unread {
                rl.pending.push((m, h, fee));
                continue;
            }
            if !rl.state.contains_key(&m) {
                continue;
            }
            let bh = n.rpc.block_hash(h).unwrap_or_default();
            let replay = arb::Replay::build_core(&n.history, a, r, &n.rpc);
            let Some(replay) = replay else {
                rl.pending.push((m, h, fee));
                continue;
            };
            let reg = arb::registry(&n.history);
            let may = |w: &String| replay.has_room(h, reg.get(w));
            let from: Vec<String> = match fee {
                None => {
                    let gone = |o: &String| rl.seats.contains(o) || rl.gone.contains(o) || !may(o);
                    arb::review_replacements(&rl.eligible, gone, &n.history, &n.rpc, &oxo, h, &rl.excluded)
                }
                Some(_) => rl.offers.get(&m).cloned().unwrap_or_default().into_iter()
                    .filter(|w| !rl.seats.contains(w) && !rl.gone.contains(w) && may(w))
                    .filter(|w| arb::review_may_replace(std::slice::from_ref(w), &rl.eligible, &n.history, &n.rpc, &oxo, h, &rl.excluded))
                    .collect(),
            };
            let Some(new) = arb::draw(&bh, &c, k, &from, 1).pop() else {
                // nobody left yet: the seat stays open, drawn again from a later block once someone
                // registers or comes back; the other seats keep what they have
                if fee.is_none() && !rl.short {
                    rl.short = true;
                    n.log(&format!("review {lbl}: nobody left to draw in place of a silent reviewer; the panel waits for one"));
                }
                continue;
            };
            let pos = rl.seats.iter().position(|x| *x == m).unwrap();
            rl.seats[pos] = new.clone();
            rl.gone.push(m.clone());
            rl.state.remove(&m);
            for l in rl.offers.values_mut() {
                l.retain(|x| *x != new);
            }
            match fee {
                None => {
                    rl.state.insert(new.clone(), RelaySeat::Drawn(Instant::now()));
                    n.send_case(
                        &c,
                        std::slice::from_ref(&new),
                        Msg::Reseated { case_id: c.clone(), tier: k, height: h, block_hash: bh, replaced: m.clone(), seat: new.clone(), sealed_key: String::new(), from: vec![] },
                        false,
                    );
                    n.check(&format!("review {lbl}: {} silent past the window — one declined assignment toward the inactivity rule, no momentum; {} drawn in its place", crate::pre(&m, 8), crate::pre(&new, 8)), true, "");
                }
                Some(fee) => {
                    rl.state.insert(new.clone(), RelaySeat::AwaitPay(m.clone(), fee));
                    n.send_case(
                        &c,
                        &[],
                        Msg::Reseated { case_id: c.clone(), tier: k, height: h, block_hash: bh, replaced: m.clone(), seat: new.clone(), sealed_key: String::new(), from: from.clone() },
                        false,
                    );
                    n.check(&format!("review {lbl}: {} replaced at {fee} sats by {}, drawn blind from the {} arbitrator(s) who offered at that fee — not chosen by the leaver", crate::pre(&m, 8), crate::pre(&new, 8), from.len()), true, "");
                }
            }
        }
        if rl.state.values().any(|x| !matches!(x, RelaySeat::Keyed)) {
            if rl.since.elapsed() > secs(600) {
                n.check(&format!("review {lbl}: every seat accepted or replaced"), false, "timed out");
                return StageRun::SeatingFailed("not every seat accepted or was replaced in time".into());
            }
            return StageRun::InProgress;
        }
        // every seat in: the relayer declares the final roster (which starts the clock once
        // anchored) and tells the seats to vote. Nobody waits for a payment: a flagged review's whole
        // budget was on chain before its first draw, and pays the served seats when it settles
        n.send_case(&c, &[], Msg::ReviewSeats { case_id: c.clone(), tier: k, seats: rl.seats.clone() }, false);
        for w in rl.seats.clone() {
            n.send_case(&c, std::slice::from_ref(&w), Msg::FeePaid { case_id: c.clone(), tier: k, txid: String::new() }, false);
        }
        rl.phase = RelayPhase::Clock;
        rl.since = Instant::now();
        return StageRun::InProgress;
    }
    if rl.phase == RelayPhase::Clock {
        // the round's one clock, from the record (final roster declared and paid)
        match arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| rp.reviews.get(&k).and_then(|t| t.stage_start)) {
            Some(h) => {
                rl.close = h + a.template.commit_blocks + a.template.reveal_blocks;
                n.log(&format!("review {lbl} clock: starts at block {h}; commitments before {}, reveals before {}", h + a.template.commit_blocks, rl.close));
                rl.phase = RelayPhase::Collect;
                rl.since = Instant::now();
            }
            None => {
                if rl.since.elapsed() > secs(180) {
                    return StageRun::SeatingFailed("the stage clock never started (no final roster on record)".into());
                }
                return StageRun::InProgress;
            }
        }
    }
    if rl.phase == RelayPhase::Collect {
        for env in &fresh {
            if let Msg::VerdictReveal { verdict, .. } = &env.msg {
                if rl.seats.contains(&env.sender) && !rl.received.iter().any(|x| x.0 == env.sender) {
                    rl.received.push((env.sender.clone(), verdict.clone()));
                }
            }
        }
        // until the reveal window closes, or every seat has revealed
        if rl.received.len() < rl.seats.len() && n.rpc.height() < rl.close {
            return StageRun::InProgress;
        }
        rl.phase = RelayPhase::Record;
        rl.since = Instant::now();
    }
    // record once the record holds what was received (anchoring lags), or two blocks after the window
    let held = arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| rp.reviews.get(&k).map(|t| t.reveals.len()));
    if held.is_none_or(|v| v < rl.received.len()) && n.rpc.height() < rl.close + 2 && rl.since.elapsed() < secs(120) {
        return StageRun::InProgress;
    }
    let _ = (st, rl.size);
    let seats = rl.seats.clone();
    let received = std::mem::take(&mut rl.received);
    record_stage(n, a, r, k, &seats, received, rl.close, rl.t0)
}

/// Records a review stage from exactly the ballots replay validates (Astra's review): every
/// convener builds the same commitment, and nothing is recorded while replay is unavailable.
#[allow(clippy::too_many_arguments)]
fn record_stage(
    n: &mut Node,
    a: &Alerted,
    r: &Rostered,
    k: u32,
    seats: &[String],
    received: Vec<(String, Ballot)>,
    close: u32,
    t0: Instant,
) -> StageRun {
    let c = a.case_hex.clone();
    let st = arb::review_round(k);
    let size = seats.len();
    let received_n = received.len();
    // wait for the record to hold what was received (anchoring lags delivery), then take replay's
    // ballots as they are, in its order
    // one look (the relayer's steps waited for the record already; never a wait here)
    let _ = close;
    let counted: Option<Vec<(String, Ballot)>> =
        arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| rp.reviews.get(&k).map(|t| t.reveals.clone()));
    let Some(reveals) = counted else {
        return StageRun::SeatingFailed("the case record would not replay; nothing recorded".into());
    };
    let excluded: Vec<&String> = received.iter().map(|x| &x.0).filter(|w| !reveals.iter().any(|x| &x.0 == *w)).collect();
    if !excluded.is_empty() {
        n.log(&format!(
            "review stage {st}: {} received reveal(s) not counted by replay (no valid commitment inside the stage window, or the reveal outside its window): {}",
            excluded.len(),
            excluded.iter().map(|w| crate::pre(w, 8)).collect::<Vec<_>>().join(", ")
        ));
    }
    let received = received_n;
    // another relayer's commitment already on record is used as is (never waited for)
    let mut committed = n.history.iter().find_map(|e| match &e.msg {
        Msg::TierCommitted { case_id, tier: t, txid, .. } if *case_id == c && *t == k && r.archivists.contains(&e.sender) => Some(txid.clone()),
        _ => None,
    });
    let commitment = arb::tier_commitment(&c, k, &seats, &reveals);
    if committed.is_none() {
        if let Ok(txid) = n.rpc.op_return(&crate::ledger::tier_record(&c, k, &commitment)) {
            // announced once it is confirmed: the next block can come from a template made before it
            n.rpc.confirm(&[txid]);
            n.send_case(
                &c,
                &[],
                Msg::TierCommitted {
                    case_id: c.clone(),
                    tier: k,
                    txid: txid.to_string(),
                    revealed: reveals.iter().map(|x| x.0.clone()).collect(),
                    committed: vec![],
                },
                false,
            );
            committed = Some(txid.to_string());
        }
    }
    // a commitment announced by another seat may still be waiting for its block
    if let Some(t) = committed.as_ref().and_then(|t| bitcoin::Txid::from_str(t).ok()) {
        n.rpc.confirm(&[t]);
    }
    let on_chain = committed
        .as_ref()
        .map(|t| n.rpc.has_op_return(t, &crate::ledger::tier_record(&c, k, &commitment)))
        .unwrap_or(false);
    let votes: Vec<Ballot> = reveals.iter().map(|x| x.1.clone()).collect();
    for w in seats.iter().filter(|w| !reveals.iter().any(|x| &x.0 == *w)) {
        n.check(
            &format!("review stage {st}: {} accepted and never revealed its finding — charged as a missed reveal in its momentum", crate::pre(&w, 8)),
            true,
            "",
        );
    }
    let v = arb::supermajority(size, &votes);
    // every revealed finding, against the original, for diagnosis (Astra's review): the summary
    // below is a panel summary, never the clearance decision, which replay makes
    let original = arb::Replay::build_core(&n.history, a, r, &n.rpc).and_then(|rp| rp.final_ruling().map(|x| x.1));
    n.log(&format!(
        "review stage {st} detail: original {}; reveals [{}]; committed {}; size {size}",
        original.as_ref().map(verdict_classes).unwrap_or_else(|| "unknown".into()),
        reveals
            .iter()
            .map(|(w, b)| format!(
                "{}: fault {} pay {}{}",
                crate::pre(w, 8),
                hex::encode(arb::fault_key(b)),
                hex::encode(arb::pay_key(b)),
                if original.as_ref().is_some_and(|o| arb::fault_key(o) == arb::fault_key(b) && arb::pay_key(o) == arb::pay_key(b)) { " (upholds)" } else { " (differs)" }
            ))
            .collect::<Vec<_>>()
            .join("; "),
        committed.as_deref().unwrap_or("no"),
    ));
    n.check(
        &format!(
            "review stage {st} recorded on chain: of {size} seats, {received} revealed, {} valid, {} not counted (commitment or reveal outside the stage window), {} never revealed; panel summary (replay decides): {}",
            votes.len(),
            received.saturating_sub(votes.len()),
            size.saturating_sub(received.max(votes.len())),
            match &v {
                Some(v) => format!("two thirds found {}", verdict_classes(v)),
                None => "no two-thirds finding".into(),
            }
        ),
        on_chain,
        &format!("{:.1} s from convening", t0.elapsed().as_secs_f64()),
    );
    if on_chain {
        StageRun::Recorded
    } else {
        StageRun::SeatingFailed("the stage's commitment did not reach the chain".into())
    }
}

fn no_collectible_amount(mut amounts: impl Iterator<Item = u64>) -> bool {
    amounts.all(|amount| amount == 0)
}

/// A request is scoped to one unsigned transaction. Rebuild signatures from
/// the record on every pass, including after relayer takeover or restart.
type ArchivistSigs = HashMap<bitcoin::XOnlyPublicKey, Vec<u8>>;

fn request_due(last: Option<&Instant>, now: Instant) -> bool {
    last.is_none_or(|t| now.saturating_duration_since(*t) >= secs(120))
}

fn inputs_ready(sigs: &[ArchivistSigs], need: usize) -> bool {
    need > 0 && !sigs.is_empty() && sigs.iter().all(|input| input.len() >= need)
}

fn seizure_signatures(
    n: &mut Node,
    case: &str,
    tx: &Transaction,
    digests: &[[u8; 32]],
    keys: &[bitcoin::XOnlyPublicKey],
    first_seen: &mut HashMap<String, Instant>,
) -> Option<Vec<ArchivistSigs>> {
    if keys.is_empty() || digests.is_empty() || digests.len() != tx.input.len() {
        return None;
    }
    let need = keys.len().div_ceil(2);
    let id = tx.compute_txid().to_string();
    let me = n.keys.x_only_public_key().0;
    let mut sigs = vec![ArchivistSigs::new(); digests.len()];
    if keys.contains(&me) {
        let secp = Secp256k1::new();
        for (input, d) in sigs.iter_mut().zip(digests) {
            let msg = bitcoin::secp256k1::Message::from_digest(*d);
            input.insert(me, secp.sign_schnorr(&msg, &n.keys).serialize().to_vec());
        }
    }
    for e in &n.history {
        let Msg::SeizureSig { case_id, txid, sigs: reply } = &e.msg else { continue };
        if case_id != case || txid != &id { continue; }
        let Some(k) = wire::xonly(&e.sender) else { continue };
        if !keys.contains(&k) { continue; }
        for ((input, d), g) in sigs.iter_mut().zip(digests).zip(reply) {
            if !input.contains_key(&k) && arb::schnorr_ok(&k, d, g) {
                if let Ok(bytes) = hex::decode(g) {
                    input.insert(k, bytes);
                }
            }
        }
    }
    let key = format!("seizreq:{case}:{id}");
    if inputs_ready(&sigs, need) {
        first_seen.remove(&key);
        return Some(sigs);
    }
    let now = Instant::now();
    if request_due(first_seen.get(&key), now) {
        first_seen.insert(key, now);
        let others: Vec<String> = keys.iter().filter(|k| **k != me)
            .map(|k| hex::encode(k.serialize())).collect();
        n.send_case(case, &others, Msg::SeizureRequest {
            case_id: case.to_string(), tx: serialize_hex(tx),
        }, false);
        n.log(&format!("seizure {id}: requested signatures, need {need} per input"));
    }
    None
}

/// A holding move signed through one door of a B.1 two-door holding output.
struct SignedMove {
    tx: Transaction,
    door: bitaid_core::stall::Door,
    signers: Vec<u16>,
}

/// Signs the move of a seized entry bond out of its holding output (B.1 two doors): the preferred
/// key first when the holding has the preferred door; the ordinary key with half (rounded up) of the
/// archivist committee only after that round failed (logged), for exactly the same unsigned
/// transaction. Returns the signed transaction, never broadcasts it.
#[allow(clippy::too_many_arguments)]
fn sign_holding_move(
    n: &mut Node,
    view: &pool::PoolView,
    c: &str,
    w: &str,
    b: &arb::Bond,
    oxo: &bitcoin::XOnlyPublicKey,
    pref: Option<&bitcoin::XOnlyPublicKey>,
    holders: &[bitcoin::XOnlyPublicKey],
    mut mv: Transaction,
    d2: &[u8; 32],
    session: u32,
    first_seen: &mut HashMap<String, Instant>,
) -> Result<SignedMove, String> {
    let unsigned = mv.compute_txid();
    // the preferred round is tried once per unsigned move; after its logged failure later passes go
    // straight to the fallback (honest ordering), rather than re-running a pool round every pass
    let pref_failed = format!("preffail:{c}:{unsigned}");
    if let Some(p) = pref.filter(|_| !first_seen.contains_key(&pref_failed)) {
        let pd = arb::holding_preferred_digest(oxo, p, holders, &b.cold, &mv, b.value)
            .ok_or("cannot build the preferred-door digest")?;
        // sessions: seizure +0..4, ordinary move +5..9, preferred move +10..11
        match pool::cosign_preferred(n, view, c, &serialize_hex(&mv), 0, &pd, session + 10, 2) {
            Ok((psig, _, signers)) => {
                arb::holding_preferred_witness(oxo, p, holders, &b.cold, &mut mv, &psig)
                    .ok_or("preferred move witness incomplete")?;
                if mv.compute_txid() != unsigned {
                    return Err("the preferred move is not the unsigned transaction".into());
                }
                n.check(
                    &format!(
                        "the move of {}'s seized entry bond signed through the preferred door by {} pool members (no archivist needed)",
                        crate::pre(w, 8),
                        signers.len()
                    ),
                    true,
                    "",
                );
                return Ok(SignedMove { tx: mv, door: bitaid_core::stall::Door::Preferred, signers });
            }
            Err(e) => {
                n.log(&format!(
                    "preferred door failed for the move of {}'s seized entry bond ({e}); falling back to the ordinary key and its archivist committee for the same transaction",
                    crate::pre(w, 8)
                ));
                first_seen.insert(pref_failed, Instant::now());
            }
        }
    }
    // The fallback requires half the committee, rounded up, alongside the pool.
    let mut signatures = seizure_signatures(n, c, &mv, std::slice::from_ref(d2), holders, first_seen)
        .ok_or("waiting for committee signatures")?;
    let arch = signatures.pop().ok_or("missing holding input")?;
    let (osig, _, signers) = pool::cosign(n, view, c, &serialize_hex(&mv), 0, d2, session + 5)?;
    arb::holding_witness(oxo, pref, holders, &b.cold, &mut mv, &osig, &arch).ok_or("move witness incomplete")?;
    if mv.compute_txid() != unsigned {
        return Err("the fallback move is not the unsigned transaction".into());
    }
    Ok(SignedMove { tx: mv, door: bitaid_core::stall::Door::Fallback, signers })
}

/// The pool's co-signature and half the case's archivists' signatures on a transaction spending the
/// case's seizure script, whatever has come in so far; None until it is complete. Returns how many
/// archivists had to sign, of how many.
#[allow(clippy::too_many_arguments)]
fn sign_distribution(
    n: &mut Node,
    view: &PoolView,
    rp: &arb::Replay,
    dist: &mut Transaction,
    prev: &[bitcoin::TxOut],
    first_seen: &mut HashMap<String, Instant>,
) -> Option<(usize, usize)> {
    let c = rp.case.clone();
    let mut keys: Vec<bitcoin::XOnlyPublicKey> = rp.holders.iter().filter_map(|x| wire::xonly(x)).collect();
    keys.sort();
    keys.dedup();
    let digests = (0..dist.input.len()).map(|i| rp.distribution_digest(dist, prev, i)).collect::<Option<Vec<_>>>()?;
    let sigs = seizure_signatures(n, &c, dist, &digests, &keys, first_seen)?;
    // the pool's part, one round per input, polled: the archivist goes on with its other cases
    let mut rounds = std::mem::take(&mut n.rounds);
    let osigs = rounds.poll_all(n, view, &c, &serialize_hex(dist), &digests);
    n.rounds = rounds;
    for (i, osig) in osigs?.iter().enumerate() {
        if rp.distribution_witness(dist, i, osig, &sigs[i]).is_none() {
            n.check("distribution witness", false, "too few archivist signatures");
            return None;
        }
    }
    Some((keys.len().div_ceil(2), keys.len()))
}

/// Settles the case's flags that no distribution settles (§10.3), one step per pass: unused flags go
/// back whole, and a cleared review's budget pays its reviewers and the arbitrators it cleared. True
/// once nothing is left to do.
fn settle_deposits(n: &mut Node, view: &PoolView, a: &Alerted, r: &Rostered, first_seen: &mut HashMap<String, Instant>) -> bool {
    let c = a.case_hex.clone();
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else { return false };
    for (mut tx, prev, what) in rp.deposit_settlements() {
        let id = tx.compute_txid();
        if n.rpc.confirmations(&id) > 0 {
            if first_seen.insert(format!("flagpaid:{id}"), Instant::now()).is_none() {
                n.check(&format!("case {}: {what}", crate::pre(&c, 8)), true, &id.to_string());
            }
            continue;
        }
        if n.rpc.knows(&id) {
            n.rpc.mine(1).ok();
            return false;
        }
        if sign_distribution(n, view, &rp, &mut tx, &prev, first_seen).is_some() {
            match n.rpc.package(&tx) {
                Ok(_) => n.rpc.mine(1).ok(),
                Err(e) => { n.log(&format!("case {}: {what}: not relayed: {e}; tried again", crate::pre(&c, 8))); None }
            };
        }
        return false;
    }
    true
}

/// The seizure a confirmed review calls for (§10.8, §12), one step per pass of the relayer's loop
/// (FaithStandard: an archivist never blocks on it): each pass does the next thing not yet on chain -
/// a unit's forfeiture, an entry bond's seizure, its move out of the holding output, then the
/// distribution - and returns. True once the distribution is on chain.
fn collect_review_seizure(
    n: &mut Node,
    view: &PoolView,
    a: &Alerted,
    r: &Rostered,
    first_seen: &mut HashMap<String, Instant>,
) -> bool {
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else {
        return false;
    };
    if rp.pending_claims(a,r) { return false; }
    let c = a.case_hex.clone();
    let oxo = wire::xonly(&view.key_hex()).unwrap();
    let pens = rp.review_penalties();
    let voters = rp.overturned_voters();
    let on_chain = |n: &Node, t: &bitcoin::Txid| n.rpc.confirmations(t) > 0;
    if !first_seen.contains_key(&format!("seiz:{c}")) {
        first_seen.insert(format!("seiz:{c}"), Instant::now());
        n.check(
            &format!(
                "case {}: {} arbitrator(s) voted for the overturned verdict; {} unit(s) still held, {} already released",
                crate::pre(&c, 8),
                voters.len(),
                pens.len(),
                rp.released.iter().filter(|x| voters.contains(x)).count()
            ),
            !voters.is_empty(),
            "",
        );
    }
    // a session range per pass, never reused
    let pass = first_seen.keys().filter(|x| x.starts_with(&format!("seizpass:{c}:"))).count() as u32;
    first_seen.insert(format!("seizpass:{c}:{pass}"), Instant::now());
    let mut session = 300_000u32 + pass * 1_000;
    // 1. the units still held: forfeited one at a time, one co-signing round per pass (too few pool
    //    members answering is simply tried again on a later pass)
    for p in &pens {
        if on_chain(n, &p.tx.compute_txid()) {
            continue;
        }
        if n.rpc.knows(&p.tx.compute_txid()) { return false; }
        let mut tx = p.tx.clone();
        let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &p.digest, session).and_then(|(osig, _, signers)| {
            if !p.bond.witness_from_pre(&oxo, &mut tx, &p.pre, &osig) {
                return Err("invalid forfeiture witness pre-signature".into());
            }
            n.rpc.package(&tx).map(|t| (t, signers))
        });
        n.check(
            &format!(
                "tier {} arbitrator {}: its whole unit ({} sats) forfeited into the case's seizure output by its pre-signed forfeiture and the pool's co-signature",
                p.tier,
                crate::pre(&p.arbitrator, 8),
                p.amount
            ),
            res.is_ok(),
            &match &res {
                Ok((t, s)) => format!("{} (pool members {s:?})", &t.to_string()[..16]),
                Err(e) => format!("{e}; tried again on a later pass"),
            },
        );
        n.rpc.mine(1).ok();
        return false;
    }
    for (w, op) in &rp.entry_gone {
        if first_seen.insert(format!("entrygone:{c}:{w}"), Instant::now()).is_none() {
            n.log(&format!(
                "arbitrator {}: its entry bond {op} was already spent another way; nothing left to collect from it",
                crate::pre(w, 8)
            ));
        }
    }
    // 2. the entry bonds of the same arbitrators: seized into the holding output, then moved into
    //    this case's seizure output (§10.8, B.1), one step per pass
    for (w, b, pre, mut tx, d, mv, d2, paid, holders) in rp.entry_seizures(a, r) {
        // the archivist's bill step collects these
        if rp.bills_hold(&w) {
            if !on_chain(n, &mv.compute_txid()) { return false; }
            continue;
        }
        let id = mv.compute_txid();
        let bo = rp.bond_oracle(&b.op);
        let pref = rp.entry_preferred(a, &w, &b.op, &bo);
        if on_chain(n, &id) {
            // Check the mined witness even after a restart or if another relayer won.
            // Legacy holdings have only the committee door and cold recovery.
            let checked = format!("movechecked:{c}:{id}");
            if !first_seen.contains_key(&checked) {
                let Some((tree, _)) = arb::holding_tree_with(&bo, pref.as_ref(), &holders, &b.cold)
                    else { return false };
                let Some(mined) = n.rpc.raw_tx_and_block(&id.to_string())
                    .and_then(|(raw, _, h)| (h > 0).then_some(raw))
                    .and_then(|raw| bitcoin::consensus::deserialize::<Transaction>(&raw).ok())
                    .filter(|tx| tx.compute_txid() == id)
                    else { return false };
                let Some(input) = mined.input.first() else { return false };
                let door = if pref.is_some() {
                    arb::holding_door_of(&tree, &input.witness)
                } else {
                    let wit = &input.witness;
                    let len = wit.len() - usize::from(wit.last().is_some_and(|x| x.first() == Some(&0x50)));
                    (len >= 2 && wit.nth(len - 2) == Some(tree.scripts[0].as_bytes()))
                        .then_some(bitaid_core::stall::Door::Fallback)
                };
                let Some(door) = door else {
                    n.log(&format!("cannot verify holding door for {id}"));
                    return false;
                };
                n.check(&format!(
                    "the move of {}'s seized entry bond {} confirmed on chain in {} through the {:?} door",
                    crate::pre(&w, 8), b.op, id, door
                ), true, "door read from the confirmed witness");
                first_seen.insert(checked, Instant::now());
            }
            continue;
        }
        // A known unconfirmed move needs neither another signature nor a blocking wait.
        if n.rpc.knows(&id) { return false; }
        session += 20;
        if !on_chain(n, &tx.compute_txid()) {
            if n.rpc.knows(&tx.compute_txid()) { return false; }
            let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, session).and_then(|(osig, _, _)| {
                if !b.witness_from_pre(&bo, &mut tx, &pre, &osig) {
                    return Err("invalid entry seizure witness pre-signature".into());
                }
                n.rpc.package(&tx)
            });
            n.check(
                &if paid < b.value {
                    format!(
                        "arbitrator {}: its unit already released, a first offense: its entry bond seized by the forfeiture it pre-signed when it joined, {} sats of it moved into the case's seizure output and {} returned under its bond's script, both co-signed by the pool",
                        crate::pre(&w, 8),
                        paid,
                        b.value - paid
                    )
                } else {
                    format!(
                        "arbitrator {}: a second confirmed overturn: its whole entry bond ({} sats) seized by the forfeiture it pre-signed when it joined, and moved into the case's seizure output, both co-signed by the pool",
                        crate::pre(&w, 8),
                        b.value
                    )
                },
                res.is_ok(),
                &match &res {
                    Ok(t) => t.to_string()[..16].to_string(),
                    Err(e) => format!("{e}; tried again on a later pass"),
                },
            );
            n.rpc.mine(1).ok();
            return false;
        }
        let res = sign_holding_move(n, view, &c, &w, &b, &bo, pref.as_ref(), &holders,
            mv.clone(), &d2, session, first_seen).and_then(|signed| {
            n.rpc
                .package(&signed.tx)
                .map(|t| (t, signed.door, signed.signers.clone()))
                .map_err(|e| format!("the {:?}-door move was signed but not relayed: {e}", signed.door))
        });
        match res {
            Ok((t, door, members)) => {
                n.log(&format!("holding move {t} submitted via {door:?} by pool members {members:?}"));
                n.rpc.mine(1).ok();
            }
            Err(e) => n.log(&format!("the move of {}'s seized entry bond: {e}; tried again on a later pass", crate::pre(&w, 8))),
        }
        return false;
    }
    // 3. the distribution of what the review seized (§12): half the case's archivists sign it
    //    (FaithStandard), so a few offline, or refusing, cannot stall it
    let pens = rp.review_inputs(a, r);
    if rp.budget.is_none() && no_collectible_amount(pens.iter().map(|p| p.amount)) {
        n.log("review seizure: no collectible balance");
        return true;
    }
    let Some((mut dist, prev)) = rp.review_distribution(a, r, &pens) else {
        if !rp.hosts.settled {
            if first_seen.insert(format!("hostwait:{c}"), Instant::now()).is_none() {
                n.log(&format!("case {}: its distribution waits for the drawn hosts' proofs", crate::pre(&c, 8)));
            }
            return false;
        }
        n.log("review seizure: positive balance but distribution unavailable, retrying");
        return false;
    };
    let dtxid = dist.compute_txid();
    if on_chain(n, &dtxid) {
        n.check("review seizure distributed (§12)", true, &dtxid.to_string());
        return true;
    }
    if n.rpc.knows(&dtxid) { return false; }
    let Some((need, held)) = sign_distribution(n, view, &rp, &mut dist, &prev, first_seen) else {
        return false;
    };
    let res = n.rpc.package(&dist);
    n.rpc.mine(1).ok();
    let detail: Vec<String> = dist
        .output
        .iter()
        .filter(|o| o.value.to_sat() > 0)
        .map(|o| {
            let who = if r.payout_spks.contains(&o.script_pubkey) {
                "to a responder"
            } else if rp.budget.as_ref().is_some_and(|b| rp.flagger_spks.get(&b.flagger) == Some(&o.script_pubkey)) {
                "to the flagger"
            } else if rp.reviews.values().any(|t| {
                t.seats
                    .iter()
                    .any(|w| t.offers.get(w).is_some_and(|b| b.payout == o.script_pubkey))
            }) {
                "to a reviewer"
            } else if voters.iter().any(|(k, w)| rp.tiers.get(k).and_then(|t| t.offers.get(w)).is_some_and(|b| b.payout == o.script_pubkey)) {
                "back to an arbitrator, above its share of what is owed"
            } else if rp
                .tiers
                .values()
                .any(|t| t.offers.values().any(|b| b.payout == o.script_pubkey))
            {
                "to a vindicated dissenter"
            } else if r.archivists.iter().any(|x| {
                wire::xonly(x)
                    .map(|k| bitcoin::ScriptBuf::new_p2tr(&Secp256k1::verification_only(), k, None))
                    == Some(o.script_pubkey.clone())
            }) {
                "to the archivist (retention of the case's evidence)"
            } else if rp.hosts.held.iter().any(|x| wire::xonly(x).is_some_and(|k| bitcoin::ScriptBuf::new_p2tr(&Secp256k1::verification_only(), k, None) == o.script_pubkey)) {
                "to an independent host"
            } else if rp.seizure_spk().as_ref() == Some(&o.script_pubkey) {
                "kept in the seizure output (nobody proved a copy, and nobody was harmed)"
            } else {
                "to the caller"
            };
            format!("{} sats {who}", o.value.to_sat())
        })
        .collect();
    match res {
        Ok(t) if on_chain(n, &t) => {
            n.check(&format!(
                "review seizure distributed (§12) by the pool and {} of the case's {} archivist(s): {}",
                need, held, detail.join(", ")
            ), true, &t.to_string());
            true
        }
        Ok(t) => {
            n.log(&format!("review seizure distribution {t} awaiting confirmation"));
            false
        }
        Err(e) => {
            n.log(&format!("review seizure distribution failed: {e}; retrying"));
            false
        }
    }
}

/// A drawn reviewer's answer (§10.3): --review-silent says nothing, --review-leave posts a replacement
/// fee starting at the base fee (raised as it waits), otherwise it accepts.
fn answer_review(
    n: &mut Node,
    c: &str,
    tier: u32,
    fee0: u64,
    leaving: &mut HashMap<(String, u32), (Instant, u64)>,
) {
    let lbl = review_stage_label(tier);
    if flag("--review-silent") {
        n.log(&format!(
            "(test) drawn for review {lbl} of {}; stays silent",
            crate::pre(&c, 8)
        ));
        return;
    }
    let leave = flag("--review-leave");
    n.send_case(
        c,
        &[],
        Msg::ReviewAnswer {
            case_id: c.to_string(),
            tier,
            accept: !leave,
            fee: if leave { fee0 } else { 0 },
            seat: String::new(),
        },
        false,
    );
    if leave {
        leaving.insert((c.to_string(), tier), (Instant::now(), fee0));
        n.log(&format!(
            "drawn for review {lbl} of {}; would rather not serve: posting a replacement fee from {fee0} sats",
            crate::pre(&c, 8)
        ));
    } else {
        n.log(&format!(
            "drawn for review {lbl} of {}; accepted",
            crate::pre(&c, 8)
        ));
    }
}

/// An arbitrator's payout script as its seat offers record it (the prototype's registry of the pool).
fn registry_payout(hist: &[wire::Envelope], who: &str) -> Option<bitcoin::ScriptBuf> {
    hist.iter().find_map(|e| match &e.msg {
        Msg::SeatOffer { payout_spk, .. } if e.sender == who => {
            bitcoin::ScriptBuf::from_hex(payout_spk).ok()
        }
        _ => None,
    })
}

/// An outsider with coins and a link, and no part in any case, tries what the chain's records might
/// seem to allow (a test). It waits for a real incident, then:
///
/// 1. posts for that case itself, before its parties do, with a full escrow;
/// 2. records an "incident" for a case it invented, on a transaction the pool never signed, and posts
///    for it;
/// 3. records tier commitments for the real case that no panel made;
/// 4. anchors a root that lists nothing, and announces a checkpoint of messages nobody sent;
/// 5. offers a seat on a bond that does not exist, and announces the escalation as if it were a party.
///
/// None of it may move anything: the case is heard on its parties' posting, the invented case holds no
/// place in the queue, and the outsider's escrow pays nobody.
fn hostile(mut n: Node) -> i32 {
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    let Some(view) = pool::discover(&mut n, &arg("--pool").unwrap_or("bitaid".into()), secs(num("--setup-wait", 600u64))) else {
        n.log("no oracle pool found");
        return 1;
    };
    let oxo = wire::xonly(&view.key_hex()).unwrap();
    let me = n.keys.x_only_public_key().0;
    let start = n.rpc.height();
    let end = Instant::now() + secs(crate::slow(num("--wait", 600u64)));
    let case = loop {
        n.rpc.sync();
        if let Some(c) = n.rpc.ledger(|l| l.incidents.iter().find(|i| i.height >= start && i.signed_by.contains(&oxo)).map(|i| i.case.clone())) {
            break c;
        }
        if Instant::now() > end {
            n.log("no incident appeared");
            return 1;
        }
        let _ = n.wait(secs(1), |_, _| None::<()>);
    };
    n.log(&format!("incident of case {} on chain; acting", crate::pre(&case, 8)));
    let fee = crate::sats(num("--fee", 20_000u64));
    let lock = n.rpc.height() + arb::post_lock() + 6;
    let back = n.rpc.new_spk().unwrap_or_default();
    let e0 = arb::escrow(&me, lock, bitcoin::OutPoint::null(), fee * 3, back);
    let post = |n: &Node, c: &[u8; 32]| {
        n.rpc.fund_with_record(&e0.tree(&oxo).script_pubkey(), e0.value, &crate::ledger::post_record(c, 1, fee as u32, &me, lock))
    };
    // 1
    let mine = post(&n, &wire::h32(&case).unwrap_or_default());
    // 2
    let fake: [u8; 32] = rand::random();
    let forged = n.rpc.record(&crate::ledger::incident_record(&fake));
    n.rpc.mine(1).ok();
    let fake_post = post(&n, &fake);
    // 3
    let t1 = n.rpc.record(&crate::ledger::tier_record(&case, 1, &rand::random()));
    let t2 = n.rpc.record(&crate::ledger::tier_record(&case, 2, &rand::random()));
    // 4
    let _ = n.rpc.record(&crate::ledger::anchor_record(&rand::random()));
    n.send(kind::ANCHOR, vec![], Msg::Checkpoint { leaves: vec![hex::encode(rand::random::<[u8; 32]>()), hex::encode(rand::random::<[u8; 32]>())] }, None);
    // 5
    n.send_case(
        &case,
        &[],
        Msg::SeatOffer {
            case_id: case.clone(),
            tier: 1,
            bond: format!("{}:0", hex::encode(rand::random::<[u8; 32]>())),
            bond_scoped: hex::encode(me.serialize()),
            bond_cold: hex::encode(me.serialize()),
            bond_fallback: lock,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value: crate::sats(10_000_000),
            payout_spk: hex::encode(n.rpc.new_spk().unwrap_or_default().as_bytes()),
            twofa_sig: None,
        },
        false,
    );
    n.send_case(
        &case,
        &[],
        Msg::Escalate { case_id: case.clone(), tier: 1, reason: "an outsider's".into(), post: mine.as_ref().map(|o| o.txid.to_string()).unwrap_or_default() },
        false,
    );
    n.rpc.mine(1).ok();
    n.check(
        "an outsider's records were all accepted by the chain: a posting for a real case, an incident record and a posting for an invented one, two tier records no panel made",
        mine.is_ok() && forged.is_ok() && fake_post.is_ok() && t1.is_ok() && t2.is_ok(),
        "",
    );
    // the real case is heard all the same: a tier-1 commitment that is not the outsider's
    let forged_tiers: Vec<String> = [&t1, &t2].iter().filter_map(|t| t.as_ref().ok().map(|x| x.to_string())).collect();
    let mut heard = false;
    while Instant::now() < end && !heard {
        let _ = n.wait(secs(2), |_, _| None::<()>);
        n.rpc.sync();
        heard = n.rpc.ledger(|l| l.tiers.iter().any(|t| t.case == case && t.tier == 1 && !forged_tiers.contains(&t.txid.to_string())));
    }
    // and a few blocks more, for the panel's payment
    let until = n.rpc.height() + 6;
    n.collect_until(until, secs(crate::slow(240)), |_, _| None::<()>, |_| false);
    n.rpc.sync();
    let tip = n.rpc.height();
    let fake_hex = hex::encode(fake);
    let (real_incident, fake_incident, fake_queued, case_queued) = n.rpc.ledger(|l| {
        let m = arb::market_at(l, &oxo, tip);
        (
            l.incident(&case, &oxo).is_some(),
            l.incident(&fake_hex, &oxo).is_some(),
            m.is_active(&fake_hex) || m.is_standby(&fake_hex),
            m.is_active(&case) || m.is_standby(&case),
        )
    });
    n.check(
        "the invented case: its incident record, on a transaction the pool never signed, is not read, and its posting holds no place in the queue",
        real_incident && !fake_incident && !fake_queued,
        "",
    );
    n.check("the real case was heard by a panel of its parties' drawing, the outsider's posting, offer and announcement notwithstanding", heard, "");
    n.check(
        "once heard, the case holds no place in the queue: the outsider's posting keeps no slot",
        heard && !case_queued,
        "",
    );
    let unspent = mine.as_ref().ok().is_some_and(|o| n.rpc.utxo(o).is_some());
    n.check("the outsider's escrow paid nobody: it sits unspent until its lock", unspent, "");
    n.summary()
}

/// A node that saw none of the cases reads every arbitrator's record (§10.4): which tiers it sat on,
/// what each decided, its momentum, who is suspended. The chain lists the tiers (ledger `TIER`); what
/// each one held comes either from this node's links (`--links`) or, without them, only from the
/// archivists' logs, checked and replayed against the chain. Both ways must print the same record.
fn audit(mut n: Node) -> i32 {
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    // the pool whose record is read: named outright (--pool-id: its co-signing key then its
    // attestation key, as its members log them), so a finished case is audited after its pool members
    // have gone; else found live from their announcements (public signet run, 2026-11-24: the
    // devices' members had stopped, and the audit waited hours for them)
    let pool_id = match arg("--pool-id") {
        Some(p) => p,
        None => match pool::discover(
            &mut n,
            &arg("--pool").unwrap_or("bitaid".into()),
            secs(num("--setup-wait", 600u64)),
        ) {
            Some(view) => view.pool_id(),
            None => {
                n.log("no oracle pool found");
                return 1;
            }
        },
    };
    let links = flag("--links");
    if links {
        n.subscribe_history("ledger", vec![Filter::kinds(&[kind::ALERT, kind::CASE])]);
    } else {
        n.follow_tiers = true;
    }
    let end = Instant::now() + secs(num("--wait", 180u64));
    let mut quiet = 0;
    while Instant::now() < end && quiet < 5 {
        let _ = n.wait(secs(1), |_, _| None::<()>);
        n.rpc.sync();
        quiet = if n.unread_cases().is_empty() { quiet + 1 } else { 0 };
    }
    let tip = n.rpc.height();
    let from: u32 = crate::config::var("BITAID_INDEX_FROM").ok().and_then(|v| v.parse().ok()).unwrap_or(0);
    let on_chain = n.rpc.ledger(|l| l.tiers.iter().filter(|t| t.height >= from).count());
    let unread = n.unread_cases();
    let logs = arb::ledger(&n.history, &n.rpc, &pool_id);
    let mut who: Vec<&String> = logs.iter().flat_map(|l| l.seats.iter()).collect();
    who.sort();
    who.dedup();
    for l in &logs {
        println!("record tier {} {} at {}: {} seats, {} committed, {} revealed", crate::pre(&l.case, 8), l.tier, l.height, l.seats.len(), l.committers.len(), l.reveals.len());
    }
    for w in &who {
        println!("record momentum {} {:.6}", crate::pre(w, 8), arb::momentum(&logs, w, tip + 1));
    }
    let mut off: Vec<String> = arb::inactive(&n.history, tip).into_iter().collect();
    off.sort();
    println!("record suspended {}", off.iter().map(|x| crate::pre(x, 8).to_string()).collect::<Vec<_>>().join(","));
    n.check(
        &format!(
            "every tier commitment on the chain since block {from} is read ({on_chain} records, {} no panel made, {} tiers replayed, {} arbitrators){}",
            n.records_no_panel(),
            logs.len(),
            who.len(),
            if links { " from this node's links".to_string() } else { format!(" from the archivists' logs alone: {} cases, {} messages", n.from_archive.0, n.from_archive.1) }
        ),
        unread.is_empty() && !logs.is_empty(),
        &format!("{} case(s) unread", unread.len()),
    );
    n.summary()
}

/// An arbitrator: posts a bond, offers seats blind, and when seated reviews the evidence and votes.
fn arbitrator(mut n: Node) -> i32 {
    n.follow_tiers = true;
    let secp = Secp256k1::new();
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    let Some(view) = pool::discover(
        &mut n,
        &arg("--pool").unwrap_or("bitaid".into()),
        secs(num("--setup-wait", 3600u64)),
    ) else {
        n.log("no oracle pool found");
        return 1;
    };
    let okey = view.key_hex();
    let opid = view.pool_id();
    let (bs, bc) = (random_scalar(), random_scalar());
    let bf = n.rpc.height() + fallback_blocks();
    let bt = outputs::bond(&secp, &xo(&bs), &xo(&bc), &wire::xonly(&okey).unwrap(), bf);
    keep_keys("bond", &name_of(&n), &bs, &bc, &okey, bf);
    let bond_value = amt("--bond", 10_000_000);
    // the entry bond is registered on the chain, where every node counts the pool's capacity
    // from (§10.2, §10.6)
    let reg_rec = crate::ledger::register_record(&xo(&bs), &xo(&bc), bf, 0);
    let bond = match n.rpc.fund_with_record(&bt.script_pubkey(), bond_value, &reg_rec) {
        Ok(op) if op.vout == 0 => op,
        Ok(_) => {
            n.log("bond not posted: not the first output");
            return 1;
        }
        Err(e) => {
            n.log(&format!("bond not posted: {e}"));
            return 1;
        }
    };
    n.rpc.mine(1).ok();
    let payout = {
        let tried = Instant::now();
        loop {
            match n.rpc.new_spk() {
                Ok(spk) => break spk,
                Err(e) if tried.elapsed() < Duration::from_secs(30) => {
                    n.log(&format!("payout address rpc error ({e}); retrying"));
                    n.pull(Duration::from_secs(2));
                }
                Err(e) => {
                    n.check("responder payout address", false, &e.to_string());
                    return n.summary();
                }
            }
        }
    };
    let corrupt = flag("--corrupt");
    n.subscribe("cases", vec![Filter::kinds(&[kind::ALERT, kind::CASE])]);
    // joining the pool: the bond registered where every replay can find it, so review panels can be
    // drawn from everyone (§10.3)
    let reg = arb::registry_case();
    n.send_case(
        &reg,
        &[],
        Msg::SeatOffer {
            case_id: reg.clone(),
            tier: 0,
            bond: bond.to_string(),
            bond_scoped: hex::encode(xo(&bs).serialize()),
            bond_cold: hex::encode(xo(&bc).serialize()),
            bond_fallback: bf,
            bond_scoped_keys: vec![],
            bond_scoped_threshold: None,
            bond_value,
            payout_spk: payout.to_hex_string(),
            twofa_sig: None,
        },
        false,
    );
    // ... and its seizure, pre-signed now: the whole entry bond into the holding output, for a fraud
    // a staged review confirms against this arbitrator, whenever it is found (§10.8, B.1)
    let entry = arb::Bond::single(
        bond,
        bond_value,
        xo(&bs),
        xo(&bc),
        bf,
        payout.clone(),
    );
    // the archivist committee that, with the pool, may move the bond out of the holding output once
    // seized: drawn from the archivists announced now, by the hash of the current block (§10.8, B.1)
    let archs: Vec<String> = n
        .all_services("archivist", 1, secs(60))
        .into_iter()
        .map(|x| x.0)
        .collect();
    let bh = n.rpc.block_hash(n.rpc.height()).unwrap_or_default();
    let holders = arb::holding_committee(&archs, &bh);
    let hx: Vec<bitcoin::XOnlyPublicKey> = holders.iter().filter_map(|h| wire::xonly(h)).collect();
    // the pool's preferred key (B.1 two doors), when the pool has one: the holding output gets the
    // preferred door too, and the Forfeits record names it so every verifier rebuilds the same script
    let epref = view.preferred_hex().unwrap_or_default();
    let Some((_, ed)) = entry.entry_seizure(&wire::xonly(&okey).unwrap(), wire::xonly(&epref).as_ref(), &hx) else {
        n.log("no archivist to hold entry-bond seizures: not registered");
        return 1;
    };
    n.send_case(
        &reg,
        &[],
        Msg::Forfeits {
            case_id: reg.clone(),
            tier: 0,
            stake: bond.to_string(),
            value: bond_value,
            sigs: vec![hex::encode(sign_bip340(&bs, &ed))],
            holders,
            preferred: epref.clone(),
        },
        false,
    );
    n.log(&format!(
        "arbitrator bond {} posted{}",
        &bond.to_string()[..12],
        if corrupt {
            " (corrupt: sides against the footage)"
        } else {
            ""
        }
    ));
    let me = n.me();
    let local_twofa_kp = arg("--twofa-key-file").as_deref().and_then(load_secret_keypair_file);
    let flag_twofa_key = parse_flag_twofa_key();
    let mut alerts: HashMap<String, Alerted> = HashMap::new();
    let mut rosters: HashMap<String, Rostered> = HashMap::new();
    let mut evidence: HashMap<String, Vec<EvidenceItem>> = HashMap::new();
    let mut escalator: HashMap<(String, u32), String> = HashMap::new();
    let mut appellants: HashMap<(String, u32), std::collections::HashSet<String>> = HashMap::new();
    let mut seated: HashMap<(String, u32), Vec<String>> = HashMap::new();
    let mut commits: HashMap<(String, u32), std::collections::BTreeSet<String>> = HashMap::new();
    let mut btc_arb_commits: HashMap<(String, u32, String), Vec<crate::wire::Envelope>> = HashMap::new();
    let mut reveals: HashMap<(String, u32), Vec<(String, Ballot)>> = HashMap::new();
    let mut mine: HashMap<(String, u32), (Ballot, [u8; 32])> = HashMap::new();
    let mut contested: std::collections::HashSet<(String, u32)> = Default::default();
    let mut revealed: std::collections::HashSet<(String, u32)> = Default::default();
    let mut refunds: HashMap<(String, u32), bitcoin::ScriptBuf> = HashMap::new();
    // case units committed per seat, out of --capital (§10.2); released once the case is closed and
    // its review draw has passed it over, or held through the review if drawn
    let capital = amt("--capital", 1_000_000_000);
    let mut units: HashMap<(String, u32), u64> = HashMap::new();
    let mut final_by: HashMap<String, std::collections::HashSet<String>> = HashMap::new();
    // final cases whose review draw this arbitrator waits for, to release its units (§10.2, §10.3)
    let mut pending: HashMap<String, Instant> = HashMap::new();
    let mut release_session = 0u32;
    let mut announced: std::collections::HashSet<String> = Default::default();
    let mut release_seen: HashMap<String, Instant> = HashMap::new();
    // review seats this arbitrator is leaving: when the fee was last raised, and the fee (§10.3)
    let mut leaving: HashMap<(String, u32), (Instant, u64)> = HashMap::new();
    // block heights: when a review seat that committed reveals, and when a dissenter challenges
    let mut reveal_due: HashMap<(String, u32), u32> = HashMap::new();
    let mut flag_at: HashMap<String, Instant> = HashMap::new();
    // the cases this arbitrator flagged, restored from its own Flag messages on record, so a restart
    // keeps it off its own reviews (Astra's review)
    let mut flagged: std::collections::HashSet<String> = {
        let me0 = n.me();
        n.history
            .iter()
            .filter(|e| e.sender == me0 && matches!(e.msg, Msg::Flag { .. }))
            .filter_map(|e| e.msg.case_id().map(str::to_string))
            .collect()
    };
    let mut review_offered: std::collections::HashSet<(String, u32, String)> = Default::default();
    let pool_ids: std::collections::HashSet<String> = view.ids.values().cloned().collect();
    // --challenge: tiers this arbitrator dissented on, and when it challenges if no party appeals
    let mut challenge_at: HashMap<(String, u32), u32> = HashMap::new();
    // tiers a party opened that this dissenter also appealed, so that it can carry them if the opener
    // never draws (the winner below may open the appeal only to stall it): the escalation's id, and
    // the block by which the opener's draw must be seen
    let mut carry_at: HashMap<(String, u32), (String, u32)> = HashMap::new();
    let idle = num("--exit-after", 3600u64);
    let mut last = Instant::now();
    let mut esc_height: HashMap<(String, u32), u32> = HashMap::new();
    let mut fee_retry: Vec<(Instant, wire::Envelope, u32)> = Vec::new();
    let mut bills_looked = Instant::now();
    loop {
        if last.elapsed() > secs(idle) {
            return 0;
        }
        // no-show bills this arbitrator owes (§10.3): paid to the replacement before the due block,
        // once each (the wallet labels the payment), rather than lose the entry bond; every half
        // minute, only on cases whose verdict review seated it
        if bills_looked.elapsed() > secs(30) {
            bills_looked = Instant::now();
            let me1 = n.me();
            let mut cases: Vec<String> = n
                .history
                .iter()
                .filter_map(|e| match &e.msg {
                    Msg::Seated { case_id, tier, seats, .. } if arb::is_review(*tier) && seats.contains(&me1) => Some(case_id.clone()),
                    Msg::Reseated { case_id, tier, seat, .. } if arb::is_review(*tier) && *seat == me1 => Some(case_id.clone()),
                    _ => None,
                })
                .collect();
            cases.sort();
            cases.dedup();
            for cid in cases {
                let (Some(a), Some(r)) = (alerts.get(&cid), rosters.get(&cid)) else { continue };
                let Some(rp) = arb::Replay::build_core(&n.history, a, r, &n.rpc) else { continue };
                // into the case, not to the replacement: the case forwards it if it is in time, and
                // sends it back whole if it is not, so a bill is never paid twice
                let (tip, spk) = (n.rpc.height(), rp.seizure_spk());
                // (test) --late-bills: pays only once the deadline has passed
                let late = flag("--late-bills");
                for b in rp.noshow_bills.iter().filter(|b| b.debtor == me1 && !b.paid && (tip < b.due) != late) {
                    let (Some(spk), Some(record)) = (spk.clone(), b.record(&cid)) else { continue };
                    let tag = b.tag(&cid);
                    let txid = match pay_once(&mut n, "noshow_payments", &tag, serde_json::json!([b.payee, b.amount]), &[(spk, b.amount)], Some(&record)) {
                        Ok((t, fresh_send)) => {
                            if !fresh_send {
                                n.rpc.mine(1).ok();
                            }
                            t
                        }
                        Err(e) => {
                            n.log(&format!("no-show bill of {} sats to {}: not paid now ({e})", b.amount, crate::pre(&b.payee, 8)));
                            continue;
                        }
                    };
                    n.send_case(&cid, &[], Msg::FeePaid { case_id: cid.clone(), tier: b.tier, txid: txid.clone() }, false);
                    n.check(
                        &format!(
                            "no-show bill paid: {} sats ({}x the seat fee) into the case for {}, my replacement on {}",
                            b.amount,
                            arb::NO_SHOW_MULTIPLE,
                            crate::pre(&b.payee, 8),
                            review_stage_label(b.tier)
                        ),
                        true,
                        &crate::pre(&txid, 16),
                    );
                }
            }
        }
        let tip = if challenge_at.is_empty() && reveal_due.is_empty() { 0 } else { n.tip() };
        let due: Vec<(String, u32)> = challenge_at
            .iter()
            .filter(|(_, h)| tip >= **h)
            .map(|(k, _)| k.clone())
            .collect();
        // a tier a party opened and this dissenter appealed too: drawn by then, nothing to do; not
        // drawn, this dissenter carries it from the opener's draw block
        let tip_c = if carry_at.is_empty() { 0 } else { n.tip() };
        let carry: Vec<(String, u32)> = carry_at
            .iter()
            .filter(|(_, (_, h))| tip_c >= *h)
            .map(|(k, _)| k.clone())
            .collect();
        for (c, tier) in carry {
            let (id, _) = carry_at.remove(&(c.clone(), tier)).unwrap();
            let drawn = n.history.iter().any(|e| matches!(&e.msg, Msg::Seated { case_id, tier: t, .. } if *case_id == c && *t == tier));
            if drawn {
                n.log(&format!("tier {tier}: drawn by the party that opened it; following it as a seat or not at all"));
                continue;
            }
            let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned()) else {
                continue;
            };
            SENT_ESC.with(|x| *x.borrow_mut() = Some(id));
            CARRIED.with(|x| x.set(false));
            let v = escalate_tier(&mut n, &a, &view, tier, "dissenter carrying the appeal");
            let carried = CARRIED.with(|x| x.get());
            n.check(
                &format!("tier {tier}: the party that opened it never drew it; carried by this dissenter"),
                carried,
                &v.as_ref().map(verdict_classes).unwrap_or("no verdict".into()),
            );
            if !carried {
                continue;
            }
            // as for a dissenter's re-roll: once the pool has attested the final outcome, collect the
            // seizure output as the party that paid for the deciding tier
            let cc = c.clone();
            let t = view.t;
            let mut who = std::collections::HashSet::new();
            let grace = 2 * crate::checkpoint_blocks() + 2;
            let until = n.tip() + a.template.dispute_blocks + 4 * grace + 12;
            let got = n.collect_until(
                until,
                secs(86_400),
                |env, _| match &env.msg {
                    Msg::AttestShare { case_id, .. } if *case_id == cc && who.insert(env.sender.clone()) => Some(()),
                    _ => None,
                },
                |v| v.len() >= t,
            );
            n.check("the pool attested the final outcome", got.len() >= t, &format!("{} members", got.len()));
            collect_seizure(&mut n, &a, &r, &view);
            n.summary();
        }
        for (c, tier) in due {
            challenge_at.remove(&(c.clone(), tier));
            if escalator.contains_key(&(c.clone(), tier + 1)) {
                // a party opened the next tier: appeal it too, so that it is carried if that party
                // never draws it. One anchored message; the opener's draw, if it comes, is followed
                let id = n.send_case(
                    &c,
                    &[],
                    Msg::Escalate { case_id: c.clone(), tier: tier + 1, reason: "dissenter carrying the appeal".into(), post: String::new() },
                    false,
                );
                let opened = n
                    .history
                    .iter()
                    .filter(|e| matches!(&e.msg, Msg::Escalate { case_id, tier: t, .. } if *case_id == c && *t == tier + 1))
                    .map(|e| e.height)
                    .filter(|h| *h > 0)
                    .min()
                    .unwrap_or(tip);
                let grace = 2 * crate::checkpoint_blocks() + 2;
                let until = opened + crate::draw_blocks() + crate::draw_depth() + 2 * grace + 2;
                n.log(&format!(
                    "tier {} opened by a party; appealing it too, to carry it if it is not drawn by block {until}",
                    tier + 1
                ));
                carry_at.insert((c.clone(), tier + 1), (id, until));
                continue;
            }
            let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned()) else {
                continue;
            };
            n.check(
                &format!(
                    "dissented on tier {tier} and no party appealed: buying the re-roll to tier {} on a party's terms",
                    tier + 1
                ),
                true,
                "",
            );
            let v = escalate_tier(&mut n, &a, &view, tier + 1, "dissenter's re-roll");
            let mine_v = mine.get(&(c.clone(), tier)).map(|x| arb::verdict_key(&x.0));
            let upheld = v
                .as_ref()
                .map(|v| Some(arb::verdict_key(v)) == mine_v)
                .unwrap_or(false);
            n.check(
                &format!(
                    "tier {}: the larger panel {} the dissent",
                    tier + 1,
                    if upheld {
                        "agreed with"
                    } else {
                        "did not agree with"
                    }
                ),
                true,
                &v.as_ref()
                    .map(verdict_classes)
                    .unwrap_or("no verdict".into()),
            );
            // once the pool has attested the final outcome, collect the seizure output as the party
            // that paid for the deciding tier
            let cc = c.clone();
            let t = view.t;
            let mut who = std::collections::HashSet::new();
            // the pool attests once the window has closed and every anchor up to its close is
            // accounted for, which may take four times the checkpoint grace (public signet run,
            // 2026-11-19: the outcome was attested after this party had stopped waiting, and its
            // loser-pays request, sent too early, was refused)
            let grace = 2 * crate::checkpoint_blocks() + 2;
            let until = n.tip() + a.template.dispute_blocks + 4 * grace + 12;
            let got = n.collect_until(
                until,
                secs(86_400),
                |env, _| match &env.msg {
                    Msg::AttestShare { case_id, .. }
                        if *case_id == cc && who.insert(env.sender.clone()) =>
                    {
                        Some(())
                    }
                    _ => None,
                },
                |v| v.len() >= t,
            );
            n.check(
                "the pool attested the final outcome",
                got.len() >= t,
                &format!("{} members", got.len()),
            );
            collect_seizure(&mut n, &a, &r, &view);
            n.summary();
        }
        let due_flags: Vec<String> = flag_at
            .iter()
            .filter(|(_, t)| Instant::now() >= **t)
            .map(|(c, _)| c.clone())
            .collect();
        for c in due_flags {
            let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned()) else { continue };
            match fund_flag(&mut n, &a, &r) {
                Ok(Some((txid, sats, seats))) => {
                    flag_at.remove(&c);
                    flagged.insert(c.clone());
                    n.send_case(&c, &[], Msg::Flag { case_id: c.clone() }, false);
                    n.check(
                        &format!("flagged closed case {}: its whole review budget committed, {sats} sats for up to {seats} reviewers", crate::pre(&c, 8)),
                        true,
                        &txid,
                    );
                }
                Ok(None) => {
                    flag_at.insert(c.clone(), Instant::now() + secs(5));
                }
                // --flag-again: ask again while another flag's review runs, which may end with a unanimous
                // preliminary clearance and leave room for this one
                Err(e) if flag("--flag-again") && (e.contains("came first") || e.contains("closes at block")) => {
                    n.log(&format!("case {} not flagged yet: {e}", crate::pre(&c, 8)));
                    flag_at.insert(c.clone(), Instant::now() + secs(10));
                }
                Err(e) => {
                    flag_at.remove(&c);
                    n.log(&format!("case {} not flagged: {e}", crate::pre(&c, 8)));
                }
            }
        }
        let late: Vec<(String, u32)> = reveal_due
            .iter()
            .filter(|(k, h)| tip >= **h && !revealed.contains(*k))
            .map(|(k, _)| k.clone())
            .collect();
        for key in late {
            reveal_due.remove(&key);
            let Some((v, salt)) = mine.get(&key).cloned() else {
                continue;
            };
            revealed.insert(key.clone());
            if flag("--no-reveal") {
                continue;
            }
            n.log(&format!(
                "review {} of {}: commit deadline passed; revealing",
                review_stage_label(key.1),
                &key.0[..8]
            ));
            n.send_case(
                &key.0,
                &[],
                Msg::VerdictReveal {
                    case_id: key.0.clone(),
                    tier: key.1,
                    verdict: v,
                    salt: hex::encode(salt),
                },
                false,
            );
        }
        // a replacement fee rises with the fee market's time trigger until someone takes the seat
        // (×1.0625 every 18 blocks; every few seconds at prototype scale)
        let due: Vec<(String, u32)> = leaving
            .iter()
            .filter(|(_, v)| v.0.elapsed() > secs(num("--fee-step", 3u64)))
            .map(|(k, _)| k.clone())
            .collect();
        for k in due {
            let v = leaving.get_mut(&k).unwrap();
            v.0 = Instant::now();
            v.1 = v.1 * 17 / 16;
            let fee = v.1;
            n.send_case(
                &k.0,
                &[],
                Msg::ReviewAnswer {
                    case_id: k.0.clone(),
                    tier: k.1,
                    accept: false,
                    fee,
                    seat: String::new(),
                },
                false,
            );
        }
        let ready: Vec<String> = pending
            .iter()
            .filter(|(_, t)| t.elapsed() > secs(3))
            .map(|(c, _)| c.clone())
            .collect();
        for c in ready {
            let (Some(a), Some(r)) = (alerts.get(&c).cloned(), rosters.get(&c).cloned()) else {
                pending.remove(&c);
                continue;
            };
            pending.insert(c.clone(), Instant::now());
            match release_units(
                &mut n,
                &view,
                &a,
                &r,
                bc,
                &mut release_session,
                &mut announced,
                &mut release_seen,
            ) {
                None => {}
                Some(true) => {
                    pending.remove(&c);
                    let mine: Vec<(String, u32)> =
                        units.keys().filter(|k| k.0 == c).cloned().collect();
                    let v: u64 = mine.iter().filter_map(|k| units.remove(k)).sum();
                    n.log(&format!(
                        "case {}: {} unit(s), {v} sats, back to free capital",
                        crate::pre(&c, 8),
                        mine.len()
                    ));
                }
                Some(false) => {
                    pending.remove(&c);
                }
            }
        }
        // a fee payment not yet readable is looked at again (every 30 s, for up to two hours)
        let (env, tries) = match fee_retry.iter().position(|x| x.0 <= Instant::now()) {
            Some(i) => {
                let x = fee_retry.remove(i);
                (x.1, x.2)
            }
            None => match n.wait(secs(2), |env, _| Some(env.clone())) {
                Some(e) => (e, 0),
                None => continue,
            },
        };
        let env_again = matches!(env.msg, Msg::FeePaid { .. }).then(|| env.clone());
        if let Msg::Escalate { case_id, .. } | Msg::Seated { case_id, .. } | Msg::Reseated { case_id, .. } | Msg::FeePaid { case_id, .. } = &env.msg {
            let c = case_id.clone();
            adopt_unsigned(&n, &alerts, &mut rosters, &c);
        }
        last = Instant::now();
        let s = env.sender.clone();
        match env.msg {
            Msg::Alert { .. } => {
                if let Ok(a) = Alerted::check(&s, &env.msg, chain_seen(&n.rpc), &opid) {
                    n.keep_under(&a.case_hex, &a.oracle_key, &a.caller);
                    alerts.insert(a.case_hex.clone(), a);
                }
            }
            Msg::Roster { ref case_id, .. } => {
                if alerts.get(case_id).map(|a| a.caller == s).unwrap_or(false) {
                    if let Some(r) = alerts.get(case_id).and_then(|a| arb::pinned_roster(&n.history, a, &n.rpc)) {
                        rosters.insert(case_id.clone(), r);
                    }
                }
            }
            Msg::Evidence {
                case_id,
                blobs,
                archivists,
                ..
            } => evidence
                .entry(case_id)
                .or_default()
                .push((s, blobs, archivists)),
            Msg::Escalate { case_id, tier, .. } => {
                let Some(a) = alerts.get(&case_id) else {
                    continue;
                };
                if s == me {
                    continue;
                }
                // tier 1 is opened by whoever's posting the chain shows first (§10.6): an
                // escalation from anyone else is not followed
                if tier == 1 {
                    n.rpc.sync();
                    let oracle = wire::xonly(&a.oracle_key);
                    let first = n.rpc.ledger(|l| {
                        let mut v: Vec<_> = l
                            .postings
                            .iter()
                            .filter(|p| p.case == case_id && oracle.is_some_and(|o| arb::posting_counts(l, p, &o)))
                            .filter(|p| {
                                rosters.get(&case_id).is_none_or(|r| {
                                    let k = hex::encode(p.poster.serialize());
                                    a.caller == k || r.seats.contains(&k)
                                })
                            })
                            .collect();
                        v.sort_by_key(|p| (p.at.height, p.at.pos));
                        v.first().map(|p| hex::encode(p.poster.serialize()))
                    });
                    if first.is_some_and(|f| f != s) {
                        // another party that posted too may carry tier 1, publishing its draw if the
                        // opener does not (Specification issue #39)
                        let posted = oracle.is_some_and(|o| {
                            let parties: Vec<&str> = rosters
                                .get(&case_id)
                                .map(|r| std::iter::once(a.caller.as_str()).chain(r.seats.iter().map(|x| x.as_str())).collect())
                                .unwrap_or_default();
                            arb::tier1_posters(&n.rpc, &o, &case_id, &parties, None).contains(&s)
                        });
                        if posted {
                            appellants.entry((case_id.clone(), 1)).or_default().insert(s.clone());
                        }
                        continue;
                    }
                    appellants.entry((case_id.clone(), 1)).or_default().insert(s.clone());
                }
                // a tier above the first has one escalator: the escalation anchored first (two
                // parties may appeal the same verdict; lagged run without a transaction index,
                // 2026-11-19: the second overwrote the first here and the first's seating, the one
                // the pool follows, was then ignored, so the seat never ruled)
                if tier >= 2 && !arb::is_review(tier) {
                    // every appellant may carry the tier: the draw that counts may come from any
                    appellants.entry((case_id.clone(), tier)).or_default().insert(s.clone());
                    if let Some(h0) = esc_height.get(&(case_id.clone(), tier)) {
                        if *h0 <= env.height {
                            continue;
                        }
                    }
                    esc_height.insert((case_id.clone(), tier), env.height);
                }
                escalator.insert((case_id.clone(), tier), s);
                if arb::is_review(tier) {
                    // review panels are drawn from the whole pool, not offered for (§10.3)
                    continue;
                }
                // an appeal anchored after the window of the tier below closed opens nothing
                if arb::appeal_late(&n.history, &n.rpc, a, tier, env.height) {
                    n.log(&format!("case {}: escalation to tier {tier} came after the window closed; not offering", crate::pre(&case_id, 8)));
                    continue;
                }
                // --tiers 1,2: the tiers this arbitrator serves (an operator's choice of workload)
                if let Some(ts) = arg("--tiers") {
                    if !ts.split(',').any(|x| x.trim().parse() == Ok(tier)) {
                        continue;
                    }
                }
                let value: u64 = a.template.pots.iter().sum();
                // a seat needs a case unit of twice the case value from free capital (§10.2)
                let held: u64 = units.values().sum();
                if held + 2 * value > capital {
                    n.log(&format!(
                        "not eligible: a unit of {} sats exceeds free capital ({} of {capital} sats committed)",
                        2 * value,
                        held
                    ));
                    continue;
                }
                // blind: the offer is made knowing the fee, tier and value, not the parties or evidence
                let offer_msg = Msg::SeatOffer {
                    case_id: case_id.clone(),
                    tier,
                    bond: bond.to_string(),
                    bond_scoped: hex::encode(xo(&bs).serialize()),
                    bond_cold: hex::encode(xo(&bc).serialize()),
                    bond_fallback: bf,
                    bond_scoped_keys: vec![],
                    bond_scoped_threshold: None,
                    bond_value,
                    payout_spk: payout.to_hex_string(),
                    twofa_sig: None,
                };
                let twofa_key = enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref());
                let digest = crate::twofa::action_digest(&offer_msg).unwrap_or_default();
                let signer_req = Some(crate::twofa_signer::SignerRequest {
                    v: 1,
                    kind: "seat".into(),
                    case_id: case_id.clone(),
                    digest: hex::encode(digest),
                    payload: crate::twofa_signer::SignerPayload::Seat {
                        msg: offer_msg.clone(),
                        tier,
                        stake_sats: bond_value,
                    },
                });
                let prompt = crate::twofa::display_prompt_for_seat(
                    twofa_key.as_ref().map(|k| k.scheme()),
                    &case_id,
                    tier,
                    bond_value,
                    &digest,
                );
                let Some(signed_offer) = request_or_sign_twofa(
                    &mut n,
                    offer_msg,
                    twofa_key.as_ref(),
                    local_twofa_kp.as_ref(),
                    prompt,
                    signer_req,
                    secs(crate::reply(120)),
                ) else {
                    n.log(&format!("seat offer on tier {tier} of {} cancelled (2FA not signed)", crate::pre(&case_id, 8)));
                    continue;
                };
                n.send_case(&case_id, &[], signed_offer, false);
                n.log(&format!(
                    "offered a seat on tier {tier} of {}",
                    crate::pre(&case_id, 8)
                ));
            }
            Msg::Seated {
                case_id,
                tier,
                seats,
                sealed_keys,
                refund_spk,
                height,
                ..
            } => {
                // an appeal's draw counts from any appellant, the first one anchored (it reaches this
                // node only once anchored), and its publisher carries the tier from then on
                let key = (case_id.clone(), tier);
                if tier >= 1 && !arb::is_review(tier) && appellants.get(&key).is_some_and(|x| x.contains(&s)) {
                    if seated.contains_key(&key) {
                        continue;
                    }
                    escalator.insert(key, s.clone());
                } else if escalator.get(&key) != Some(&s) {
                    continue;
                }
                let refund = bitcoin::ScriptBuf::from_hex(&refund_spk).unwrap_or_default();
                refunds.insert((case_id.clone(), tier), refund.clone());
                if arb::is_review(tier) {
                    // drawn for a review stage (§10.3): accept, or post a replacement fee
                    if seats.contains(&me) {
                        let fee0 = alerts
                            .get(&case_id)
                            .map(|a| a.template.arb_fee)
                            .unwrap_or(0);
                        answer_review(&mut n, &case_id, tier, fee0, &mut leaving);
                    }
                    seated.insert((case_id, tier), seats);
                    continue;
                }
                if let Some(pos) = seats.iter().position(|x| *x == me) {
                    let given = sealed_keys
                        .get(pos)
                        .and_then(|k| hex::decode(k).ok())
                        .and_then(|k| {
                            wire::unseal(&n.keys, &wire::xonly(&s).unwrap(), case_id.as_bytes(), &k)
                        });
                    // in a case nobody signed the footage has keys of its own, so a claimant that gives
                    // no key, or a bad one, holds up nothing
                    let unsigned = rosters.get(&case_id).is_some_and(arb::is_unsigned);
                    let given = given.filter(|k| k.len() == 32).or_else(|| unsigned.then(|| rand::random::<[u8; 32]>().to_vec()));
                    if let Some(k) = given {
                        n.add_case_key(&case_id, k);
                        n.log(&format!(
                            "seated on tier {tier} of {} (seat {pos}); case disclosed",
                            crate::pre(&case_id, 8)
                        ));
                        let seat = SeatKeys {
                            bond,
                            bond_value,
                            bs,
                            bc,
                            bf,
                            payout: payout.clone(),
                            okey: okey.clone(),
                            opid: opid.clone(),
                        };
                        let u = if arb::is_review(tier) {
                            None
                        } else {
                            take_seat(
                                &mut n,
                                &seat,
                                alerts.get(&case_id),
                                rosters.get(&case_id),
                                &case_id,
                                tier,
                                &refund,
                                height,
                            )
                        };
                        if let Some(u) = u {
                            units.insert((case_id.clone(), tier), u);
                        }
                    }
                }
                seated.insert((case_id, tier), seats);
            }
            // §10.4: a seat that missed its commit deadline, replaced; the replacement takes the seat
            Msg::Reseated {
                case_id,
                tier,
                replaced,
                seat,
                sealed_key,
                height,
                from,
                ..
            } => {
                let key = (case_id.clone(), tier);
                if escalator.get(&key) != Some(&s) {
                    continue;
                }
                if let Some(list) = seated.get_mut(&key) {
                    if let Some(p) = list.iter().position(|x| *x == replaced) {
                        list[p] = seat.clone();
                    }
                }
                if arb::is_review(tier) {
                    // this arbitrator left its review seat: pay the replacement drawn blind (§10.3)
                    if replaced == me && !from.is_empty() {
                        if let Some((_, fee)) = leaving.remove(&key) {
                            let spk = registry_payout(&n.history, &seat);
                            let res = spk
                                .ok_or("replacement's payout unknown".to_string())
                                .and_then(|spk| n.rpc.pay_many(&[(spk, fee)]));
                            if let Ok(txid) = &res {
                                n.rpc.mine(1).ok();
                                n.send_case(
                                    &case_id,
                                    &[],
                                    Msg::FeePaid {
                                        case_id: case_id.clone(),
                                        tier,
                                        txid: txid.to_string(),
                                    },
                                    false,
                                );
                            }
                            n.check(
                                &format!(
                                    "review {}: replaced by {}, drawn blind from {} offer(s); paid it {fee} sats",
                                    review_stage_label(tier),
                                    crate::pre(&seat, 8),
                                    from.len()
                                ),
                                res.is_ok(),
                                &res.map(|t| t.to_string()[..16].to_string()).unwrap_or_else(|e| e),
                            );
                        }
                    }
                    // drawn in place of a silent reviewer: answer as any drawn reviewer
                    if seat == me && from.is_empty() {
                        let fee0 = alerts
                            .get(&case_id)
                            .map(|a| a.template.arb_fee)
                            .unwrap_or(0);
                        answer_review(&mut n, &case_id, tier, fee0, &mut leaving);
                    }
                    continue;
                }
                if seat == me {
                    if let Some(k) = hex::decode(&sealed_key).ok().and_then(|k| {
                        wire::unseal(&n.keys, &wire::xonly(&s).unwrap(), case_id.as_bytes(), &k)
                    }) {
                        n.add_case_key(&case_id, k);
                        n.log(&format!(
                            "drawn on tier {tier} of {} to replace {}, whose seat was forfeit; case disclosed",
                            crate::pre(&case_id, 8),
                            crate::pre(&replaced, 8)
                        ));
                        let refund = refunds.get(&key).cloned().unwrap_or_default();
                        let sk = SeatKeys {
                            bond,
                            bond_value,
                            bs,
                            bc,
                            bf,
                            payout: payout.clone(),
                            okey: okey.clone(),
                            opid: opid.clone(),
                        };
                        if arb::is_review(tier) {
                        } else if let Some(u) = take_seat(
                            &mut n,
                            &sk,
                            alerts.get(&case_id),
                            rosters.get(&case_id),
                            &case_id,
                            tier,
                            &refund,
                            height,
                        ) {
                            units.insert((case_id.clone(), tier), u);
                        }
                    }
                }
            }
            Msg::FeePaid {
                case_id,
                tier,
                txid,
            } => {
                let key = (case_id.clone(), tier);
                let Some(seats) = seated.get(&key) else {
                    continue;
                };
                if !seats.contains(&me) || mine.contains_key(&key) {
                    continue;
                }
                if arb::is_review(tier)
                    && (escalator.get(&key) != Some(&s) || !n.case_keys.contains_key(&case_id))
                {
                    continue;
                }
                let (Some(a), Some(r)) = (
                    alerts.get(&case_id).cloned(),
                    rosters.get(&case_id).cloned(),
                ) else {
                    continue;
                };
                let fee = crate::arb::seat_fee(a.template.arb_fee, tier);
                let got = n.rpc.paid_to(&txid, &payout);
                if got < fee {
                    // the payment may not be readable yet (announced as it is broadcast; public
                    // signet run, 2026-11-18: every tier-2 seat read 0 sats and never ruled, though
                    // it was paid): looked at again before giving up on it
                    if tries < 240 {
                        if let Some(e) = env_again {
                            fee_retry.push((Instant::now() + Duration::from_secs(30), e, tries + 1));
                        }
                        if tries == 0 {
                            n.log(&format!("fee not received yet ({got} of {fee} sats); looking again"));
                        }
                    } else {
                        n.log(&format!("fee not received ({got} of {fee} sats); not ruling"));
                    }
                    continue;
                }
                // a review seat votes on its stage's clock only (Astra's review): the notice is not a
                // confirmation, so wait for the record to fix the start; never commit once the
                // commit window has closed
                let mut review_start: Option<u32> = None;
                if arb::is_review(tier) {
                    let start = arb::Replay::build_core(&n.history, &a, &r, &n.rpc)
                        .and_then(|rp| rp.reviews.get(&tier).and_then(|t| t.stage_start));
                    match start {
                        None => {
                            if tries < 240 {
                                if let Some(e) = env_again {
                                    fee_retry.push((Instant::now() + Duration::from_secs(5), e, tries + 1));
                                }
                                if tries == 0 {
                                    n.log(&format!("review {} of {}: waiting for the stage clock (confirmed payment and final roster on record)", review_stage_label(tier), crate::pre(&case_id, 8)));
                                }
                            }
                            continue;
                        }
                        Some(h) if n.tip() >= h + a.template.commit_blocks => {
                            n.log(&format!("review {} of {}: the commit window closed at block {}; not voting", review_stage_label(tier), crate::pre(&case_id, 8), h + a.template.commit_blocks));
                            continue;
                        }
                        Some(h) => review_start = Some(h),
                    }
                }
                // review: fetch every recorder's evidence, decrypt it, read what the footage shows
                let cc = case_id.clone();
                for (who, blobs, arch) in n.collect(
                    secs(3),
                    |env, _| match &env.msg {
                        Msg::Evidence {
                            case_id,
                            blobs,
                            archivists,
                            ..
                        } if *case_id == cc => {
                            Some((env.sender.clone(), blobs.clone(), archivists.clone()))
                        }
                        _ => None,
                    },
                    |_| false,
                ) {
                    evidence
                        .entry(case_id.clone())
                        .or_default()
                        .push((who, blobs, arch));
                }
                // a case nobody signed: each seat's footage has its own key, which comes from it or from any
                // other seat; what no key opens is missing, and says nothing about who uploaded it
                let mut own_keys: Option<BTreeMap<String, Vec<[u8; 32]>>> = None;
                if arb::is_unsigned(&r) {
                    let mut list: Vec<EvidenceItem> = vec![];
                    let t_k = Instant::now();
                    let caller = alerts.get(&case_id).map(|a| a.caller.clone()).unwrap_or_default();
                    let filmed: Vec<String> = r.seats.iter().cloned().chain([caller]).collect();
                    let from: Vec<String> = filmed.iter().cloned().chain(alerts.get(&case_id).map(committee_of).unwrap_or_default()).collect();
                    loop {
                        for e in &n.history {
                            if let Msg::Evidence { case_id: c, blobs, archivists, .. } = &e.msg {
                                if *c == case_id && filmed.contains(&e.sender) && !list.iter().any(|x| x.0 == e.sender && x.1 == *blobs) {
                                    list.push((e.sender.clone(), blobs.clone(), archivists.clone()));
                                }
                            }
                        }
                        let k = upload_keys(&n, &case_id, &filmed, &from);
                        let all = !list.is_empty() && list.iter().all(|x| k.get(&x.0).is_some_and(|l| l.len() > usize::from(crate::config::var("BITAID_TEST_BAD_KEYS").is_ok())));
                        own_keys = Some(k);
                        if all || t_k.elapsed() > secs(10) {
                            break;
                        }
                        n.pull(Duration::from_millis(500));
                    }
                    evidence.insert(case_id.clone(), list);
                }
                // in a case nobody signed the uploader does not choose where its footage is looked for: every
                // archive of A's committee is asked, by its own address. One that could not be asked has not
                // lost anything, as far as this node can tell
                let committee = alerts.get(&case_id).map(committee_of).unwrap_or_default();
                let (asked, known): (Vec<String>, Vec<String>) = match own_keys {
                    Some(_) => archives_at(&mut n, &committee).into_iter().map(|x| (x.0, x.2)).unzip(),
                    None => Default::default(),
                };
                if own_keys.is_some() && asked.len() < committee.len() {
                    n.log(&format!("{} of the committee's {} archives announced no address", committee.len() - asked.len(), committee.len()));
                }
                let keys_of = |who: &str| -> Vec<[u8; 32]> {
                    let ks = match &own_keys {
                        Some(m) => m.get(who).cloned().unwrap_or_default(),
                        None => vec![n.case_keys[&case_id]],
                    };
                    ks.iter().map(|k| tagged("Bitaid/evidence-key", k)).collect()
                };
                let mut shows: HashMap<String, String> = HashMap::new();
                // whose footage no archive has any more, though a majority of A's committee signed for it
                let mut lost: std::collections::HashSet<String> = Default::default();
                let mut kib = 0;
                for (who, blobs, named) in evidence.get(&case_id).cloned().unwrap_or_default() {
                    let arch: Vec<String> = match own_keys {
                        Some(_) => known.iter().chain(named.iter().filter(|u| !known.contains(u)).take(committee.len())).cloned().collect(),
                        None => named,
                    };
                    if arch.is_empty() {
                        continue;
                    }
                    let t_f = Instant::now();
                    // every archive named is asked, and all of them again, before footage counts as missing
                    let got: Option<Vec<Vec<u8>>> = blobs
                        .iter()
                        .map(|(h, _)| {
                            let mut tried = 0;
                            arch.iter().chain(&arch).chain(arch.first()).find_map(|url| {
                                let x = blossom::fetch(url, h);
                                tried += 1;
                                if let Err(e) = &x {
                                    n.log(&format!("fetch of {} from {url} failed ({e}), try {tried}", crate::pre(&h, 8)));
                                }
                                x.ok()
                            })
                        })
                        .collect();
                    if t_f.elapsed() > secs(10) {
                        n.log(&format!(
                            "evidence of {} took {:.1} s to fetch",
                            crate::pre(&who, 8),
                            t_f.elapsed().as_secs_f64()
                        ));
                    }
                    if got.is_none() && own_keys.is_some() {
                        let signed = n.history.iter().any(|e| match &e.msg {
                            Msg::Evidence { case_id: c, blobs: b, slice_roots, receipts, .. } if *c == case_id && e.sender == who && *b == blobs => {
                                blossom::receipts(&case_id, &who, b, slice_roots, receipts, &asked) >= bitaid_core::stall::THRESHOLD
                            }
                            _ => false,
                        });
                        if signed {
                            lost.insert(who.clone());
                        }
                    }
                    let Some(plain) = got.and_then(|b| keys_of(&who).iter().find_map(|ek| blossom::open_footage(ek, &case_id, &b)))
                    else {
                        n.log(&format!("footage of {} could not be opened: it counts as missing", crate::pre(&who, 8)));
                        continue;
                    };
                    kib += plain.len() / 1024;
                    let head = String::from_utf8_lossy(&plain[..plain.len().min(200)]).to_string();
                    if let Some(act) = head
                        .split("act=")
                        .nth(1)
                        .map(|x| x.chars().take(1).collect::<String>())
                    {
                        if head.contains(&format!("recorder={who}")) {
                            shows.insert(who, act);
                        }
                    }
                }
                // --error-rate p (tests): an honest arbitrator who misreads the footage now and then
                let slip = rand::random::<f64>() < num("--error-rate", 0.0f64);
                if slip {
                    n.log("(test) misreads this case");
                }
                let acts = r
                    .seats
                    .iter()
                    .enumerate()
                    .map(|(i, sid)| {
                        let shown = shows.get(sid).cloned().unwrap_or_default();
                        let mut c = class_of(&shown);
                        // the archives signed for its footage and lost it: no pay, and no finding that it never
                        // came, which would cost it its bond. Footage that is there and that no key opens
                        // shows nothing, like none at all (§3.6)
                        if lost.contains(sid) && !shows.contains_key(sid) {
                            c = Class::Present;
                        }
                        if corrupt || slip {
                            c = match c {
                                Class::Intervention => Class::Documentation,
                                Class::Documentation => Class::Intervention,
                                x => x,
                            };
                        }
                        Act {
                            seat: i as u8,
                            class: c,
                            footage: None,
                        }
                    })
                    .collect();
                let verdict = Ballot {
                    acts,
                    // (tests) BITAID_TEST_OUTCOME_LIE: the corrupt also deny that the outcome was achieved
                    outcome_achieved: !(corrupt && crate::config::var("BITAID_TEST_OUTCOME_LIE").is_ok()),
                    misuse: false,
                    // (tests) what the footage shows of a responder's conduct: BITAID_TEST_FAULT
                    // BITAID_TEST_FAULT_ON_CALLERS: and only the caller's own footage shows it
                    faults: match alerts.get(&case_id) {
                        Some(a) if crate::config::var("BITAID_TEST_FAULT_ON_CALLERS").is_ok() && !shows.contains_key(&a.caller) => vec![],
                        _ => test_faults(),
                    },
                    q4_faults: test_q4_faults(),
                    package_ballots: test_package_ballots(),
                    disputed_items: vec![],
                };
                n.log(&format!(
                    "reviewed {kib} KiB of footage from {} recorders; verdict {}",
                    shows.len(),
                    verdict_classes(&verdict)
                ));
                if flag("--no-vote") {
                    n.log("(test) took the seat and the fee, and never commits a vote");
                    mine.insert(key, (verdict, [0u8; 32]));
                    continue;
                }
                let salt: [u8; 32] = rand::random();
                let commit_hex = hex::encode(verdict.commitment(&salt, &n.me()));
                let vc_msg = Msg::VerdictCommit {
                    case_id: case_id.clone(),
                    tier,
                    commitment: commit_hex.clone(),
                    twofa_sig: None,
                };
                let twofa_key = enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref());
                let digest = crate::twofa::action_digest(&vc_msg).unwrap_or_default();
                let signer_req = Some(crate::twofa_signer::SignerRequest {
                    v: 1,
                    kind: "verdict".into(),
                    case_id: case_id.clone(),
                    digest: hex::encode(digest),
                    payload: crate::twofa_signer::SignerPayload::Verdict {
                        case_id: case_id.clone(),
                        tier,
                        voter: me.clone(),
                        salt_hex: hex::encode(salt),
                        ballot: verdict.clone(),
                    },
                });
                let prompt = crate::twofa::display_prompt_for_verdict(
                    twofa_key.as_ref().map(|k| k.scheme()),
                    &case_id,
                    tier,
                    &verdict,
                    &digest,
                );
                let Some(signed_vc) = request_or_sign_twofa(
                    &mut n,
                    vc_msg,
                    twofa_key.as_ref(),
                    local_twofa_kp.as_ref(),
                    prompt,
                    signer_req,
                    secs(crate::reply(120)),
                ) else {
                    n.log(&format!("verdict commit on tier {tier} of {} aborted (2FA not signed)", crate::pre(&case_id, 8)));
                    continue;
                };
                n.send_case(
                    &case_id,
                    &[],
                    signed_vc,
                    // in clear: verdicts are the record every arbitrator's momentum is computed from
                    false,
                );
                // a review stage has no seat forfeiture to replace a seat that never commits: once the
                // commit deadline has passed, the seats that committed reveal (§10.3)
                if arb::is_review(tier) {
                    // the stage's commit window closes at its start + commit_blocks, for every seat
                    let w = alerts
                        .get(&case_id)
                        .map(|a| a.template.commit_blocks)
                        .unwrap_or(6);
                    let h = review_start.map(|st| st + w).unwrap_or(n.tip() + w);
                    reveal_due.insert(key.clone(), h);
                }
                mine.insert(key, (verdict, salt));
            }
            Msg::VerdictCommit { ref case_id, tier, .. } => {
                let key = (case_id.clone(), tier);
                if !seated.get(&key).map(|x| x.contains(&s)).unwrap_or(false) {
                    continue;
                }
                if crate::twofa::verify_envelope(&n.history, &env, env.height).is_err() {
                    continue;
                }
                let is_btc_msg = matches!(
                    crate::twofa::active_key_at(&n.history, &s, env.height).map(|x| x.key),
                    Some(crate::twofa::TwoFaKey::BtcMessage { .. })
                );
                if is_btc_msg {
                    let cands = btc_arb_commits
                        .entry((case_id.clone(), tier, s.clone()))
                        .or_default();
                    if cands.len() < 8 {
                        cands.push(env.clone());
                    }
                }
                let set = commits.entry(key.clone()).or_default();
                set.insert(s);
                let all = set.len() >= seated[&key].len();
                if all && !revealed.contains(&key) {
                    if let Some((v, salt)) = mine.get(&key).cloned() {
                        revealed.insert(key.clone());
                        if flag("--no-reveal") {
                            n.log("(test) committed a vote and never reveals it");
                            continue;
                        }
                        n.send_case(
                            &case_id,
                            &[],
                            Msg::VerdictReveal {
                                case_id: case_id.clone(),
                                tier,
                                verdict: v,
                                salt: hex::encode(salt),
                            },
                            false,
                        );
                    }
                }
            }
            Msg::TierCommitted { case_id, tier, txid, revealed: listed, .. } => {
                let key = (case_id.clone(), tier);
                // a commitment that leaves this seat's reveal out is answered with one that counts
                // it: of the commitments confirmed within the escalation window, the one counting
                // the most valid reveals stands (§10.4)
                if revealed.contains(&key)
                    && !flag("--no-reveal")
                    && !listed.is_empty()
                    && !listed.contains(&me)
                    && contested.insert(key.clone())
                {
                    if let (Some(seats), Some((my, _))) = (seated.get(&key), mine.get(&key)) {
                        let mut list: Vec<(String, Ballot)> = reveals
                            .get(&key)
                            .map(|l| l.iter().filter(|x| listed.contains(&x.0)).cloned().collect())
                            .unwrap_or_default();
                        list.push((me.clone(), my.clone()));
                        if list.len() == listed.len() + 1 {
                            let cm = crate::arb::tier_commitment(&case_id, tier, seats, &list);
                            if let Ok(t2) = n.rpc.op_return(&crate::ledger::tier_record(&case_id, tier, &cm)) {
                                n.rpc.confirm(&[t2]);
                                n.send_case(
                                    &case_id,
                                    &[],
                                    Msg::TierCommitted {
                                        case_id: case_id.clone(),
                                        tier,
                                        txid: t2.to_string(),
                                        revealed: list.iter().map(|x| x.0.clone()).collect(),
                                        committed: vec![],
                                    },
                                    false,
                                );
                                n.log(&format!(
                                    "tier {tier}: the commitment {} leaves my reveal out; posted one that counts it — {}",
                                    crate::pre(&txid, 8),
                                    &t2.to_string()[..16]
                                ));
                            }
                        }
                    }
                }
                if !flag("--challenge") || tier >= num("--max-tier", 2u32) {
                    continue;
                }
                let (Some(list), Some((my, _)), Some(seats), Some(a)) = (
                    reveals.get(&key),
                    mine.get(&key),
                    seated.get(&key),
                    alerts.get(&case_id),
                ) else {
                    continue;
                };
                let votes: Vec<Ballot> = list.iter().map(|x| x.1.clone()).collect();
                if let Some(v) = arb::supermajority(seats.len(), &votes) {
                    if arb::verdict_key(&v) != arb::verdict_key(my) {
                        // halfway through the appeal window, which runs from the block that confirmed
                        // the tier's commitment
                        let from = n.rpc.tx_height(&txid).unwrap_or_else(|| n.rpc.height());
                        let at = from + a.template.dispute_blocks / 2;
                        n.log(&format!(
                            "dissented on tier {tier} ({} against my {}); challenging at block {at} unless a party appeals",
                            verdict_classes(&v),
                            verdict_classes(my)
                        ));
                        challenge_at.insert(key, at);
                    }
                }
            }
            Msg::VerdictReveal {
                ref case_id,
                tier,
                ref verdict,
                ref salt,
            } => {
                let key = (case_id.clone(), tier);
                let Some(seats) = seated.get(&key).cloned() else {
                    continue;
                };
                if !seats.contains(&s) {
                    continue;
                }
                if let Some(cands) = btc_arb_commits.get(&(case_id.clone(), tier, s.clone())) {
                    let want = hex::encode(verdict.commitment(&h32(salt).unwrap_or_default(), &s));
                    let rev_ok = cands.iter().any(|c_env| {
                        matches!(&c_env.msg, Msg::VerdictCommit { commitment, .. } if *commitment == want)
                            && crate::twofa::verify_verdict_reveal_twofa(&n.history, c_env, &env).is_ok()
                    });
                    if !rev_ok {
                        n.log(&format!(
                            "verdict reveal from {} rejected: btc-message 2FA check failed",
                            crate::pre(&s, 8)
                        ));
                        continue;
                    }
                }
                let list = reveals.entry(key.clone()).or_default();
                if !list.iter().any(|x| x.0 == s) {
                    list.push((s.clone(), verdict.clone()));
                }
                // the first seat posts the tier commitment once every verdict is revealed
                if list.len() == seats.len() && seats.first() == Some(&me) {
                    let cm = crate::arb::tier_commitment(case_id, tier, &seats, list);
                    match n.rpc.op_return(&crate::ledger::tier_record(case_id, tier, &cm)) {
                        Ok(txid) => {
                            n.rpc.confirm(&[txid]);
                            n.send_case(
                                case_id,
                                &[],
                                Msg::TierCommitted {
                                    case_id: case_id.clone(),
                                    tier,
                                    txid: txid.to_string(),
                                    revealed: list.iter().map(|x| x.0.clone()).collect(),
                                    committed: vec![],
                                },
                                false,
                            );
                            n.log(&format!(
                                "tier {tier} commitment on chain in {}",
                                &txid.to_string()[..16]
                            ));
                        }
                        Err(e) => n.log(&format!("tier commitment failed: {e}")),
                    }
                }
            }
            // the case key for a review seat this arbitrator accepted or took by replacement
            Msg::ReviewKey {
                case_id,
                tier,
                seat,
                sealed_key,
            } => {
                if seat != me || escalator.get(&(case_id.clone(), tier)) != Some(&s) {
                    continue;
                }
                if let Some(k) = hex::decode(&sealed_key).ok().and_then(|k| {
                    wire::unseal(&n.keys, &wire::xonly(&s).unwrap(), case_id.as_bytes(), &k)
                }) {
                    n.add_case_key(&case_id, k);
                    n.log(&format!(
                        "review {} of {}: case disclosed",
                        review_stage_label(tier),
                        crate::pre(&case_id, 8)
                    ));
                }
            }
            // a drawn reviewer posting a replacement fee: offer to take that seat if the fee is worth
            // it to this arbitrator and it is eligible (sat on neither the case nor this review)
            Msg::ReviewAnswer {
                case_id,
                tier,
                accept: false,
                fee,
                ..
            } => {
                let key = (case_id.clone(), tier, s.clone());
                // never on a review this arbitrator flagged: the flagger is excluded from judging
                if s == me
                    || flagged.contains(&case_id)
                    || fee < amt("--review-price", 0)
                    || flag("--review-leave")
                    || flag("--review-silent")
                    || review_offered.contains(&key)
                    || seated
                        .iter()
                        .any(|((c, _), v)| *c == case_id && v.contains(&me))
                {
                    continue;
                }
                review_offered.insert(key);
                n.send_case(
                    &case_id,
                    &[],
                    Msg::ReviewAnswer {
                        case_id: case_id.clone(),
                        tier,
                        accept: true,
                        fee,
                        seat: s.clone(),
                    },
                    false,
                );
                n.log(&format!(
                    "offered to take {}'s review seat on {} for {fee} sats",
                    crate::pre(&s, 8),
                    crate::pre(&case_id, 8)
                ));
            }
            // the pool attested the final outcome: the case's units wait for its review draw
            Msg::AttestShare { case_id, .. } if pool_ids.contains(&s) => {
                let who = final_by.entry(case_id.clone()).or_default();
                who.insert(s.clone());
                // --flag-after S: flag the case S seconds after it is final (a hunter's flag counts only
                // if the review draw passes the case over, §10.3)
                if who.len() == view.t {
                    if let Some(sec) = arg("--flag-after").and_then(|x| x.parse::<u64>().ok()) {
                        flag_at
                            .entry(case_id.clone())
                            .or_insert(Instant::now() + secs(sec));
                    }
                }
                if who.len() == view.t && units.keys().any(|k| k.0 == case_id) {
                    n.log(&format!(
                        "case {} final; its units wait for the review draw",
                        crate::pre(&case_id, 8)
                    ));
                    pending.insert(case_id.clone(), Instant::now());
                }
            }
            _ => {}
        }
    }
}

// =================================================================== caller

/// What the draw's coin holds above the escrow, for the fee of the transaction that funds it.
const EXIT_FUNDING_FEE: u64 = 5_000;

/// Funds A from the draw's coin alone, as `bind_output` requires.
fn fund_exit(n: &Node, coin: &OutPoint, spk: &bitcoin::ScriptBuf, total: u64) -> Result<OutPoint, String> {
    use bitcoin::key::TapTweak;
    let secp = Secp256k1::new();
    let from = n.rpc.output(coin).ok_or("the draw's coin")?;
    let mut tx = Transaction {
        version: bitcoin::transaction::Version::TWO,
        lock_time: bitcoin::absolute::LockTime::ZERO,
        input: vec![bitcoin::TxIn { previous_output: *coin, sequence: bitcoin::Sequence::ENABLE_RBF_NO_LOCKTIME, ..Default::default() }],
        output: vec![txbuild::txout(total, spk.clone())],
    };
    let h = bitcoin::sighash::SighashCache::new(&tx)
        .taproot_key_spend_signature_hash(0, &bitcoin::sighash::Prevouts::All(&[txbuild::txout(from.0, from.1)]), bitcoin::TapSighashType::Default)
        .map_err(|e| e.to_string())?;
    let kp = n.keys.tap_tweak(&secp, None).to_keypair();
    let g = secp.sign_schnorr(&bitcoin::secp256k1::Message::from_digest(bitcoin::hashes::Hash::to_byte_array(h)), &kp);
    tx.input[0].witness = Witness::from_slice(&[g.serialize().to_vec()]);
    n.rpc.send_raw(&tx)?;
    Ok(OutPoint { txid: tx.compute_txid(), vout: 0 })
}

/// Waits until those whose signatures open the exit read the same committee off the chain: as many of the pool
/// as its preferred key needs, and three of the five drawn. The escrow is not funded yet, so a caller whose
/// record of the archivists differs from theirs finds out here, and goes without the exit. Later it would hold
/// an escrow whose exit nobody can open. Fewer would not do: a member that lies would then count for one that
/// signs.
fn exit_agreed(n: &mut Node, view: &pool::PoolView, coin: &OutPoint, committee: &[String]) -> Result<(), String> {
    let ids = view.identities();
    let need = [view.t.max(view.preferred_threshold().unwrap_or(ids.len())), bitaid_core::stall::THRESHOLD];
    // (by blocks, since theirs may be some behind this node's, and no shorter than messages take)
    let (last, begun) = (n.rpc.height() + 3, Instant::now());
    let mut said: HashMap<String, bool> = HashMap::new();
    loop {
        let count = |of: &[String]| of.iter().filter_map(|w| said.get(w)).fold((0, 0), |(y, no), x| if *x { (y + 1, no) } else { (y, no + 1) });
        let (pool, five) = (count(&ids), count(committee));
        if pool.0 >= need[0] && five.0 >= need[1] {
            return Ok(());
        }
        let never = pool.1 > ids.len() - need[0] || five.1 > committee.len() - need[1];
        if never || n.rpc.height() > last && begun.elapsed() > secs(crate::slow(120)) {
            return Err(format!(
                "{} of the pool's members and {} of the five archivists read this committee off the chain, {} and {} needed",
                pool.0, five.0, need[0], need[1]
            ));
        }
        let got = n.wait(secs(2), |e, _| match &e.msg {
            Msg::DrawSeen { identity, committee: c } if *identity == coin.to_string() => Some((e.sender.clone(), c.clone())),
            _ => None,
        });
        if let Some((who, c)) = got.filter(|x| ids.contains(&x.0) || committee.contains(&x.0)) {
            said.insert(who, c == committee);
        }
    }
}

/// The committee of a new escrow's unsigned-case exit (§3.6, B.1): names the coin that will pay for the escrow,
/// waits for the request's anchor and for the block that draws, and reads the draw.
fn draw_exit(n: &mut Node, view: &pool::PoolView, total: u64, kept: &mut Option<OutPoint>) -> Result<stall_live::StallReg, String> {
    stall_live::allowed(n.rpc.chain() == "regtest")?;
    view.preferred_hex().ok_or("the pool has no preferred key")?;
    let oracle = wire::xonly(&view.key_hex()).ok_or("pool key")?;
    let me = n.me();
    // a coin only this case's key can spend, so nobody else can ask for a draw in its name
    let coin = n.rpc.fund(&stall_live::identity_spk(&me).ok_or("caller key")?, total + EXIT_FUNDING_FEE)?;
    *kept = Some(coin);
    let reg = arb::registry_case();
    n.subscribe("draw-seen", vec![Filter::kinds(&[kind::CASE]).tag('c', &[stall_live::draw_topic(&coin)])]);
    n.subscribe_history("registry", vec![Filter::kinds(&[kind::CASE]).tag('c', std::slice::from_ref(&reg)).recent(86_400)]);
    // the archivists' registrations are older than any link keeps: the archive has them
    let tip = n.rpc.height();
    n.fetch_case(&reg, tip, false);
    // enough archivists, old enough: asked before the request, since a coin gets one draw only
    let begun = Instant::now();
    let end = begun + secs(num("--exit-wait", 600u64));
    let ids = view.identities();
    let (snapshot_height, root) = loop {
        let snap = n.rpc.height().saturating_sub(crate::draw_depth());
        let have = stall_live::eligible_at(&n.history, &n.rpc, &oracle, &ids, snap).unwrap_or_default();
        // (a list with a registration still on its way is not the one the others make: the anchors of the last
        // blocks are waited for, for a while. What makes sure is the pool's answer below)
        let whole = n.knows_log(snap.saturating_sub(crate::checkpoint_blocks() + crate::draw_depth()), snap);
        if !whole {
            n.fill_gaps(snap.saturating_sub(crate::checkpoint_blocks() + crate::draw_depth()), snap);
        }
        if (whole || begun.elapsed() > secs(crate::slow(120))) && have.len() >= bitaid_core::stall::COMMITTEE_SIZE && n.rpc.confirmations(&coin.txid) > 0 {
            break (snap, hex::encode(bitaid_core::stall::eligibility_root(&have)));
        }
        if Instant::now() > end {
            return Err(format!("{} bonded archivists old enough, {} needed", have.len(), bitaid_core::stall::COMMITTEE_SIZE));
        }
        n.pull(Duration::from_secs(2));
    };
    let m = Msg::StallDraw {
        case_id: reg.clone(),
        funding_identity: coin.to_string(),
        output_index: 0,
        pool: oracle.to_string(),
        snapshot_height,
        root,
    };
    let id = n.send_case(&reg, &[], m, false);
    n.wait_anchored(&id, secs(crate::slow(1800))).ok_or("the draw request was not anchored")?;
    let end = Instant::now() + secs(crate::slow(1800));
    loop {
        match stall_live::committee_for(&n.history, &n.rpc, &oracle, &view.identities(), &me, &coin, 0) {
            Ok((_, mut committee)) => {
                exit_agreed(n, view, &coin, &committee)?;
                if flag("--own-committee") {
                    n.log("(test) putting the committee in an order the chain did not draw");
                    committee.reverse();
                }
                n.log("stall exit: a committee of 5 archivists drawn for this escrow");
                return Ok(stall_live::StallReg { identity: coin.to_string(), output_index: 0, committee });
            }
            Err(e) if (e.contains("buried") || e.contains("no draw request")) && Instant::now() < end => {
                n.pull(Duration::from_secs(1));
            }
            Err(e) => return Err(e),
        }
    }
}

/// What `spk` holds, asked again for a minute while it is nothing: a chain node scans its coins for one
/// asker at a time and refuses the others.
fn received_soon(n: &mut Node, spk: &bitcoin::ScriptBuf) -> u64 {
    for _ in 0..20 {
        let x = n.rpc.received(spk);
        if x > 0 {
            return x;
        }
        n.pull(Duration::from_secs(3));
    }
    0
}

/// A caller's side that is back after the signing deadline and says a responder wronged it (§3.6): it saves
/// its own footage before the deadline, and opens the panel only after it. By then the deposit is lost and
/// signing is no longer an alternative, so there is nothing to win by opening one for its own sake.
fn claim_as_caller(n: &mut Node, a: &Alerted, view: &PoolView) {
    let mut stalls = stall_live::Tracker::default();
    stalls.open(a);
    n.footage_due = Some(view.identities());
    let c = a.case_hex.clone();
    let end = Instant::now() + secs(num("--unsigned-wait", 3 * 7 * 86_400u64));
    let mut asked_at = 0;
    while Instant::now() < end && n.rpc.confirmed_spent(&a.funding) != Ok(true) {
        save_footage(n, a);
        if let Some(why) = stalls.look(a, &n.history, &n.rpc, &view.identities(), &|f, t| n.knows_log(f, t)) {
            n.log(&why);
        }
        if stalls.wants_log(&c) {
            let tip = n.rpc.height();
            if std::mem::replace(&mut asked_at, tip) != tip {
                n.fetch_case(&c, tip, true);
            }
            fill_gaps(n, a, tip);
        }
        if let Some(found) = stalls.unsigned(&c).cloned() {
            CLAIM.with(|x| *x.borrow_mut() = Some(found));
            let v = escalate_tier(n, a, view, 1, "the caller accuses a responder, in a case nobody signed");
            // (--withhold-draw, a test: it opened the panel for show and lets it come to nothing)
            if !flag("--withhold-draw") {
                n.check("a panel ruled on the caller's claim", v.is_some(), &v.as_ref().map(verdict_classes).unwrap_or_default());
            }
            return;
        }
        n.pull(Duration::from_secs(2));
    }
}

/// Watches what a stalled case's escrow comes to, from the chain alone.
fn watch_stall(n: &mut Node, a: &Alerted) -> i32 {
    let end = Instant::now() + secs(crate::slow(900));
    while n.rpc.confirmed_spent(&a.funding) != Ok(true) && Instant::now() < end {
        n.pull(Duration::from_secs(3));
    }
    let settled = n.rpc.confirmed_spent(&a.funding) == Ok(true);
    let back = arb::caller_restitution_spk(a).map_or(0, |s| received_soon(n, &s));
    // nothing coming back is a right answer too: an appeal's fees can take the whole deposit. The exact
    // outputs are compared by whoever knows what the case should pay
    n.check(&format!("the silent caller's escrow was settled without it; {back} sats came back"), settled, "");
    n.summary()
}

fn caller(mut n: Node) -> i32 {
    let secp = Secp256k1::new();
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    let Some(view) = pool::discover(
        &mut n,
        &arg("--pool").unwrap_or("bitaid".into()),
        secs(num("--setup-wait", 3600u64)),
    ) else {
        n.check("oracle pool found and checked on the relays", false, "");
        return n.summary();
    };
    let okey = view.key_hex();
    let opid = view.pool_id();
    n.check(
        &format!(
            "oracle pool found and checked: {} members, threshold {}, {} nonces",
            view.members.len(),
            view.t,
            view.batch.r.len()
        ),
        true,
        crate::pre(&okey, 16),
    );
    let want_arch = num("--archivists", 1usize);
    let archivists = n.all_services("archivist", want_arch, secs(60));
    let light = init_responder_light(&n);
    n.light = light.clone();
    crate::pool_health::emit_for_node(&n, &view);
    n.log(&format!(
        "pool {}…, {} archivist(s)",
        crate::pre(&okey, 12),
        archivists.len()
    ));

    // responders find the pool at the same moment; give them time to post bonds and listen
    let delay = num("--alert-delay", 15u64);
    n.log(&format!(
        "pool ready; alerting in {delay} s so responders can start listening"
    ));
    let delay_end = Instant::now() + secs(delay);
    while Instant::now() < delay_end {
        let left = delay_end
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(250));
        n.pull(left);
    }
    // Always subscribe to the registry case so opt-in 2FA enrolments/removals reach the caller
    // even when --min-arbs is 0.
    n.subscribe_history(
        "registry",
        vec![Filter::kinds(&[kind::CASE])
            .tag('c', &[arb::registry_case()])
            .recent(86_400)],
    );
    // --min-arbs N: wait (up to --setup-wait) until N arbitrators have registered their bonds, so an
    // escalation finds enough to seat; on a slow chain some post theirs an hour after the pool forms
    let min_arbs = num("--min-arbs", 0usize);
    if min_arbs > 0 {
        let end = Instant::now() + secs(num("--setup-wait", 3600u64));
        loop {
            let have = arb::registry(&n.history).len();
            if have >= min_arbs || Instant::now() > end {
                n.check(
                    &format!("{min_arbs} arbitrators registered before the alert"),
                    have >= min_arbs,
                    &format!("{have} registered"),
                );
                break;
            }
            let _ = n.wait(Duration::from_secs(5), |_, _| None::<()>);
        }
    }

    // ------------------------------------------------ registration
    let block_secs: u64 = match light.as_deref() {
        Some(cl) => cl.median_block_spacing_secs().max(1),
        None => match n.rpc.network() {
            bitcoin::Network::Regtest => 2,
            _ => 600,
        },
    };
    let dispute_blocks = num("--dispute-blocks", 3u32);
    // In interactive app mode (--ask-alert), default commit_blocks to ~24 h of blocks (from chain
    // spacing) and endpoint_blocks to ~2 h of blocks (§9, PR #52) unless explicitly overridden.
    // Regtest scripts (no --ask-alert) keep 4 / 0 blocks for fast automated runs.
    let commit_blocks = match arg("--commit-blocks").and_then(|x| x.parse::<u32>().ok()) {
        Some(v) => v,
        None if flag("--ask-alert") => {
            ((86_400u64 + block_secs - 1) / block_secs).clamp(144, 4_320) as u32
        }
        None => 4u32,
    };
    let reveal_blocks = num("--reveal-blocks", 3u32);
    let endpoint_blocks = match arg("--endpoint-blocks").and_then(|x| x.parse::<u32>().ok()) {
        Some(v) => v,
        None if flag("--ask-alert") => {
            ((7_200u64 + block_secs - 1) / block_secs).clamp(12, 360) as u32
        }
        None => 0u32,
    };
    let min_refund = 4u32
        .saturating_mul(dispute_blocks + commit_blocks + reveal_blocks)
        .saturating_add(endpoint_blocks)
        .saturating_add(144);
    let pots = [
        amt("--deposit", 100_000),
        amt("--reward", 600_000),
        amt("--bounty", 300_000),
    ];
    let total: u64 = pots.iter().sum();
    let tip_now = light
        .as_ref()
        .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
        .unwrap_or_else(|| n.rpc.height());

    // In app mode (--ask-alert), reuse the previous registration's unspent funding output across
    // Android background kills instead of funding a brand-new escrow on every restart.
    let reg_secret_name = format!("caller_reg_{}.json", name_of(&n));
    let reg_secret_dir = crate::config::var("BITAID_LINK_DIR").unwrap_or_else(|_| {
        format!("{}/.bitaid", crate::config::var("HOME").unwrap_or(".".into()))
    });
    let reg_secret_path = format!("{reg_secret_dir}/{reg_secret_name}");
    let reused: Option<(Scalar, Scalar, bitcoin::bip32::Xpriv, OutPoint, u32)> = if flag("--ask-alert") {
        let mut out = None;
        if let Some(txt) = crate::secrets::read(&reg_secret_name, &reg_secret_path).ok().flatten() {
            if let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) {
                let saved_oracle = v["oracle"].as_str().unwrap_or("");
                let saved_total = v["total"].as_u64().unwrap_or(0);
                let saved_fb = v["fallback"].as_u64().unwrap_or(0) as u32;
                if saved_oracle != okey {
                    n.log("escrow not reused: oracle changed");
                } else if saved_total != total {
                    n.log(&format!("escrow not reused: total changed ({saved_total} != {total})"));
                } else if saved_fb < tip_now.saturating_add(funding_margin()).saturating_add(144) {
                    n.log(&format!("escrow not reused: fallback too close ({saved_fb} vs tip {tip_now})"));
                } else if let (Some(wb), Some(kb), Ok(sxpriv), Ok(sfop), Some(oxo)) = (
                    v["w"].as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()),
                    v["k"].as_str().and_then(|s| hex::decode(s).ok()).and_then(|b| <[u8; 32]>::try_from(b).ok()),
                    v["xpriv"].as_str().ok_or(()).and_then(|s| bitcoin::bip32::Xpriv::from_str(s).map_err(|_| ())),
                    v["fop"].as_str().ok_or(()).and_then(|s| OutPoint::from_str(s).map_err(|_| ())),
                    wire::xonly(&okey),
                ) {
                    if let (Ok(sw), Ok(sk)) = (Scalar::from_slice(&wb), Scalar::from_slice(&kb)) {
                        let stree = outputs::funding(&secp, &xo(&sw), &xo(&sk), &oxo, saved_fb);
                        let mut live = None;
                        let mut confirmed_spent = false;
                        if let Some(cl) = light.as_deref() {
                            // Explicitly sync the saved outpoint (up to 30 s) before deciding it is
                            // missing, since after a reboot the light client may not have synced yet.
                            let deadline = Instant::now() + Duration::from_secs(30);
                            loop {
                                let now_ts = std::time::SystemTime::now()
                                    .duration_since(std::time::UNIX_EPOCH)
                                    .unwrap_or_default()
                                    .as_secs() as u32;
                                let _ = cl.sync_once_at(
                                    vec![],
                                    vec![sfop.to_string()],
                                    None,
                                    0,
                                    Duration::from_secs(10),
                                    now_ts,
                                );
                                if let Some(u) = light_chain_view(cl)(&sfop) {
                                    live = Some(u);
                                    break;
                                }
                                // If the light client already knows the outpoint was spent, stop immediately.
                                if cl.output_status(&sfop).is_some_and(|(spent, _, _, _)| spent) {
                                    confirmed_spent = true;
                                    break;
                                }
                                if Instant::now() >= deadline {
                                    break;
                                }
                                n.pull(Duration::from_secs(2));
                            }
                        } else {
                            live = chain_view(&n.rpc)(&sfop);
                            if live.is_none() {
                                confirmed_spent = true;
                            }
                        }
                        match live {
                            Some((val, spk)) if val == total && spk == stree.script_pubkey() => {
                                n.log(&format!("escrow reused ({sfop})"));
                                out = Some((sw, sk, sxpriv, sfop, saved_fb));
                            }
                            Some(_) => {
                                n.log("escrow not reused: total or script mismatch");
                            }
                            None if confirmed_spent => {
                                n.log("escrow not reused: spent");
                                n.log("Previous escrow was used by your last alert — funding a new one");
                            }
                            None => {
                                n.log("escrow not reused: not visible after 30 s");
                            }
                        }
                    }
                }
            }
        }
        out
    } else {
        None
    };

    let mut stall_reg: Option<stall_live::StallReg> = None;
    let (w, k, xpriv, fop, fallback) = if let Some((rw, rk, rxpriv, rfop, rfb)) = reused {
        n.log(&format!(
            "reusing unspent caller escrow {rfop} (fallback {rfb}, {total} sats)"
        ));
        (rw, rk, rxpriv, rfop, rfb)
    } else {
        // Auto-resumed after a phone restart: never fund a new escrow (a paid action) without the
        // person there. They re-arm from the app.
        if std::env::var("BITAID_NO_AUTO_FUND").is_ok_and(|v| v == "1") {
            let text = "Restored after restart, but the previous escrow can't be reused. Open Bitaid and start Caller to fund a new one.";
            n.log(text);
            crate::events::emit(crate::events::Event::Fatal { node: n.name.clone(), text: text.to_string() });
            return 3;
        }
        let (nw, nk) = (random_scalar(), even(random_scalar()));
        let nxpriv = bitcoin::bip32::Xpriv::new_master(
            bitcoin::Network::Regtest,
            &random_scalar().serialize(),
        )
        .unwrap();
        let nfb = tip_now + fallback_blocks();
        // --stall-exit: whoever comes is paid even if this caller then goes silent (§3.6). The
        // committee is drawn first; without one the escrow is an ordinary one, and says so
        let mut coin = None;
        if flag("--stall-exit") && !flag("--ask-alert") {
            match draw_exit(&mut n, &view, total, &mut coin) {
                Ok(s) => stall_reg = Some(s),
                Err(e) => n.log(&format!("no unsigned-case exit for this escrow: {e}")),
            }
        }
        let pref = view.preferred_hex().unwrap_or_default();
        keep_keys_exit("funding", &name_of(&n), &nk, &nw, &okey, nfb, stall_reg.as_ref().map(|s| (pref.as_str(), &s.committee[..])));
        let ntree = match &stall_reg {
            Some(s) => stall_live::a_tree(
                &hex::encode(xo(&nw).serialize()),
                &hex::encode(xo(&nk).serialize()),
                &okey,
                &view.preferred_hex().unwrap_or_default(),
                nfb,
                &s.committee,
            )
            .unwrap(),
            None => outputs::funding(&secp, &xo(&nw), &xo(&nk), &wire::xonly(&okey).unwrap(), nfb),
        };
        // (the coin kept for a draw funds the escrow even if the draw came to nothing)
        let exit_funded = coin.map(|c| fund_exit(&n, &c, &ntree.script_pubkey(), total));
        // Fund off the message thread so Tor wallet RPC latency never stalls incoming events.
        let nfop = {
            let rpc = n.rpc.clone();
            let spk = ntree.script_pubkey();
            let (tx_f, rx_f) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx_f.send(match exit_funded {
                    Some(r) => r,
                    None => rpc.fund(&spk, total),
                });
            });
            loop {
                match rx_f.try_recv() {
                    Ok(Ok(op)) => break op,
                    Ok(Err(e)) => {
                        n.check("funding output created", false, &e);
                        return n.summary();
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        n.check("funding output created", false, "funding thread ended");
                        return n.summary();
                    }
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        n.pull(Duration::from_millis(250));
                    }
                }
            }
        };
        if flag("--ask-alert") {
            let saved = serde_json::json!({
                "w": hex::encode(nw.serialize()),
                "k": hex::encode(nk.serialize()),
                "xpriv": nxpriv.to_string(),
                "fop": nfop.to_string(),
                "fallback": nfb,
                "oracle": okey,
                "total": total,
            })
            .to_string();
            let _ = std::fs::create_dir_all(&reg_secret_dir);
            let _ = crate::secrets::write(&reg_secret_name, &reg_secret_path, &saved);
        }
        (nw, nk, nxpriv, nfop, nfb)
    };
    let tree = match &stall_reg {
        Some(s) => stall_live::a_tree(
            &hex::encode(xo(&w).serialize()),
            &hex::encode(xo(&k).serialize()),
            &okey,
            &view.preferred_hex().unwrap_or_default(),
            fallback,
            &s.committee,
        )
        .unwrap(),
        None => outputs::funding(&secp, &xo(&w), &xo(&k), &wire::xonly(&okey).unwrap(), fallback),
    };
    let intervener_pct = num("--intervener-pct", 70u8).clamp(50, 90);
    let good_faith_pct = num("--good-faith-pct", 50u8).clamp(0, 100);
    let max_seats_opt = arg("--max-seats").and_then(|x| x.parse::<usize>().ok());
    let default_signers = max_seats_opt.unwrap_or(5).clamp(1, 255) as u8;
    let max_signers = num("--max-signers", default_signers);
    let service_offer = match arg("--sp1-offer") {
        Some(spec) => {
            let ms = max_seats_opt.unwrap_or(max_signers as usize);
            let capture_share_bps = match parse_capture_share_arg() {
                Ok(v) => v,
                Err(e) => {
                    n.check("valid SP1 offer", false, &e);
                    return n.summary();
                }
            };
            match parse_sp1_offer(&spec, pots, intervener_pct, good_faith_pct, capture_share_bps, ms) {
                Ok(offer) => Some(offer),
                Err(e) => {
                    n.check("valid SP1 offer", false, &e);
                    return n.summary();
                }
            }
        }
        None => None,
    };
    // --seat-class COUNT:MIN_BOND_SATS:MIN_LABOR, repeatable (§5.2): restricted seats with extra bars
    let mut seat_classes = Vec::new();
    for spec in args_all("--seat-class") {
        let f: Vec<&str> = spec.split(':').collect();
        let parsed = (f.len() == 3 || f.len() == 4)
            .then(|| Some(wire::SeatClass {
                count: f[0].parse().ok()?,
                min_bond_sats: f[1].parse().ok()?,
                min_labor: f[2].parse().ok()?,
                package: match f.get(3) { Some(x) => Some(x.parse().ok()?), None => None },
            }))
            .flatten();
        match parsed {
            Some(c) => seat_classes.push(c),
            None => {
                n.check("valid --seat-class COUNT:MIN_BOND_SATS:MIN_LABOR[:PACKAGE]", false, &spec);
                return n.summary();
            }
        }
    }
    let joining_window = num("--window", 20u32);
    let template = Template {
        pots,
        // interveners' share of the bounty (the rest to documenters), as the caller chose: 50..=90
        intervener_pct,
        good_faith_pct,
        max_signers,
        joining_window,
        dispute_blocks,
        arb_fee: amt("--arb-fee", 20_000),
        refund_delay: 12_960u32.max(min_refund),
        refund_xpub: bitcoin::bip32::Xpub::from_priv(&secp, &xpriv).to_string(),
        commit_blocks,
        reveal_blocks,
        review_delay: num("--review-delay", 2u32),
        review_pct: arg("--review-pct").and_then(|x| x.parse().ok()),
        min_labor_score: 0,
        stepdown_if_unfilled: true,
        endpoint_blocks,
        service_offer,
        seat_classes,
        stall: stall_reg.as_ref().map(|_| wire::StallTerms { sign_blocks: stall_live::sign_blocks() }),
    };
    if let Err(e) = template.check() {
        n.check("template within protocol bounds", false, &e);
        return n.summary();
    }
    // Local, advisory sample only. Never make dispatch wait for archive downloads.
    if !template.seat_classes.is_empty() {
        let home = cell_of(num("--lat", 13.6929f64), num("--lon", -89.2182f64)).to_string();
        let recent = |h: u32| h <= tip_now && tip_now - h < 4_320;
        let cases: HashMap<_, _> = n.history.iter().filter_map(|env| {
            match &env.msg {
                Msg::Alert { case_id, cell, .. } if cell == &home && recent(env.height) =>
                    Some((case_id.clone(), env.sender.clone())),
                _ => None,
            }
        }).collect();
        let mut seated = std::collections::HashSet::new();
        for env in &n.history {
            if let Msg::Roster { case_id, seats, .. } = &env.msg {
                if cases.get(case_id) == Some(&env.sender) {
                    seated.extend(seats.iter().map(|pk| (case_id.as_str(), pk.as_str())));
                }
            }
        }
        let scores = crate::seat_rank::replay_responder_standings(&n.history);
        let mut sample = HashMap::<String, u64>::new();
        let mut values = HashMap::new();
        for env in &n.history {
            if let Msg::Accept { case_id, bond, .. } = &env.msg {
                if !seated.contains(&(case_id.as_str(), env.sender.as_str())) || !recent(env.height) { continue; }
                let Ok(op) = OutPoint::from_str(bond) else { continue };
                let value = values.entry(op).or_insert_with(|| n.rpc.output(&op).map(|(v, _)| v));
                if let Some(sats) = *value {
                    let best = sample.entry(env.sender.clone()).or_default();
                    *best = (*best).max(sats);
                }
            }
        }
        for (i, bar) in template.seat_classes.iter().enumerate() {
            let count = sample.iter().filter(|(pk, value)| {
                **value >= bar.min_bond_sats
                    && scores.get(*pk).map_or(0, |(s, _)| *s) >= bar.min_labor
            }).count();
            let advice = if sample.is_empty() {
                "Insufficient local history to estimate availability."
            } else if count <= bar.count as usize {
                "Few matches. This bar may rarely fill and can delay seating by up to 5 s."
            } else { "Recent activity does not guarantee availability." };
            n.log(&format!(
                "Seat class {} in {home}: {count} of {} observed roster keys match (last 4320 blocks, observed bonds and current labor). {advice}",
                i + 1, sample.len()
            ));
        }
    }
    if flag("--mine") {
        n.rpc.mine(1).ok();
    }
    let scoped_hex = hex::encode(xo(&k).serialize());
    let d = case::registration_digest(&scoped_hex, &template, &fop.to_string());
    let reg = Msg::Registration {
        funding: fop.to_string(),
        funding_value: total,
        wallet_key: hex::encode(xo(&w).serialize()),
        scoped_key: scoped_hex,
        oracle_key: okey.clone(),
        attest_key: view.attest_hex(),
        preferred_key: view.preferred_hex().unwrap_or_default(),
        fallback_height: fallback,
        template: template.clone(),
        stall: stall_reg.clone(),
        wallet_sig: hex::encode(sign_bip340(&w, &d)),
    };
    let reg_bytes = wire::sign(&n.keys, tip_now, reg);
    n.check(
        "registration: funding output (no key path) and template committed",
        true,
        &fop.to_string(),
    );
    // The alert's own checks, and every responder's, look the funding output up on chain. Offer
    // the SOS button only once it is visible there: failing after the alert went out (as a light
    // client does while the funding is still unconfirmed) loses the alert and restarts the caller.
    {
        let waited = Instant::now();
        let limit = secs(num("--fund-wait", 3_600u64));
        let mut said = false;
        loop {
            let seen = match light.as_deref() {
                Some(cl) => light_chain_view(cl)(&fop).is_some(),
                None => chain_view(&n.rpc)(&fop).is_some(),
            };
            if seen {
                if said {
                    n.log(&format!("funding output visible after {} s", waited.elapsed().as_secs()));
                }
                break;
            }
            if !said {
                // Use Log (surfaced as progress in the Connecting card), NOT Event::Warning:
                // Event::Warning is reserved for home-node fraud/signing-off and renders a permanent
                // red fraud banner in the Android app.
                n.log("Waiting for your escrow to confirm on chain (up to one block) before SOS is ready");
                said = true;
            }
            if waited.elapsed() > limit {
                n.check("funding output on chain", false, &fop.to_string());
                return n.summary();
            }
            n.pull(Duration::from_secs(5));
        }
    }

    // ------------------------------------------------ alert
    let (mut lat, mut lon) = (num("--lat", 13.6929f64), num("--lon", -89.2182f64));
    let mut cell = cell_of(lat, lon).to_string();
    let case_hex = hex::encode(hash_case(&format!(
        "{}-{}-{}",
        n.me(),
        fop,
        rand::random::<u64>()
    )));
    n.subscribe(
        "case",
        vec![Filter::kinds(&[kind::CASE]).tag('c', std::slice::from_ref(&case_hex))],
    );
    std::thread::sleep(Duration::from_millis(300));
    // --ask-alert (the app): registered and ready; the alert goes when the caller presses it
    if flag("--ask-alert") {
        crate::events::emit(crate::events::Event::ReadyToAlert { node: n.name.clone() });
        let cmd = crate::commands::take(secs(num("--exit-after", 86_400u64)), |x| {
            matches!(x, crate::commands::Command::RaiseAlert { .. } | crate::commands::Command::OffDuty)
        });
        match cmd {
            Some(crate::commands::Command::RaiseAlert { at }) => {
                // the position when the alert is pressed, not when the app opened
                if let Some((la, lo)) = at.filter(|(la, lo)| la.is_finite() && lo.is_finite() && la.abs() <= 90.0 && lo.abs() <= 180.0) {
                    (lat, lon) = (la, lo);
                    cell = cell_of(lat, lon).to_string();
                } else {
                    n.log("alert raised without fresh fix — using last cell and streaming live GPS updates as soon as locked");
                }
            }
            _ => {
                n.log("no alert raised");
                return n.summary();
            }
        }
    }
    if let Some(cl) = light.as_deref() {
        cl.set_active_case(true);
    }
    // the exact location stays with the caller; the alert broadcasts its cell and a commitment to it
    let salt = hex::encode(rand::random::<[u8; 16]>());
    let sent_ms = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .unwrap_or_default()
        .as_millis() as u64;
    let alert = Msg::Alert {
        case_id: case_hex.clone(),
        cell: cell.clone(),
        registration: b64(&reg_bytes),
        template: template.clone(),
        pre_trigger: hex::encode([0u8; 32]),
        place: case::place_commitment(&case_hex, lat, lon, &salt),
        sent_ms,
    };
    let alert_t = Instant::now();
    let fine_cell = cell_of(lat, lon);
    let mut alert_tags: Vec<Vec<String>> = alert_hierarchy_tags(fine_cell)
        .into_iter()
        .map(|g| vec!["g".into(), g])
        .collect();
    alert_tags.push(vec!["c".into(), case_hex.clone()]);
    n.send(
        kind::ALERT,
        alert_tags,
        alert.clone(),
        None,
    );
    n.log(&format!("alert sent at {sent_ms}"));
    n.log(&format!("ALERT case {} in H3 cell {cell}", crate::pre(&case_hex, 8)));
    crate::events::emit(crate::events::Event::CallerActive {
        node: n.name.clone(),
        case: case_hex.clone(),
        responders: 0,
    });
    // The funding output was visible before the SOS button was offered; a lookup can still time out
    // on a slow link, so retry for a while instead of ending the case the alert just opened.
    let a = {
        let tried = Instant::now();
        loop {
            let r = match light.as_deref() {
                Some(cl) => Alerted::check(&n.me(), &alert, light_chain_view(cl), &opid),
                None => Alerted::check(&n.me(), &alert, chain_view(&n.rpc), &opid),
            };
            match r {
                Ok(a) => break a,
                Err(e) if tried.elapsed() < Duration::from_secs(120) => {
                    n.log(&format!("own alert check: {e}; retrying"));
                    n.pull(Duration::from_secs(5));
                }
                Err(e) => {
                    n.check("own alert checks", false, &e.to_string());
                    return n.summary();
                }
            }
        }
    };

    // ------------------------------------------------ joining window
    let max = template
        .service_offer
        .as_ref()
        .map(|o| o.max_seats.min(template.max_signers as usize))
        .unwrap_or(template.max_signers as usize);
    let c = case_hex.clone();
    let rpc_view = |op: &OutPoint| n.rpc.utxo(op);
    let _ = rpc_view;
    let mut accepts: Vec<(String, Point, String)> = Vec::new();
    let mut pending_updates: Vec<(String, String)> = Vec::new();
    let send_update_to = |n: &mut Node, to_hex: &str, kind: &str, body: &str| {
        if let Some(to) = wire::xonly(to_hex) {
            let sealed = hex::encode(wire::seal(
                &n.keys,
                &to,
                format!("{c}/update").as_bytes(),
                body.as_bytes(),
            ));
            n.send_case(
                &c,
                &[to_hex.to_string()],
                Msg::CallerUpdate {
                    case_id: c.clone(),
                    kind: kind.to_string(),
                    sealed,
                },
                false,
            );
        }
    };
    // Location-on-request (§14.1): rate-limit to at most one sealing per bond per case, and cache
    // confirmed bond UTXO checks (never cache negative misses, so a bond that confirms a moment
    // later is accepted on retry; use a short 4 s light timeout so a miss never stalls the loop).
    let mut sealed_bonds: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut loc_recipients: Vec<String> = Vec::new();
    let mut latest_caller_pos: (f64, f64) = (lat, lon);
    // Every point pushed to responders (anchor first): carried into the scene channel so arrival
    // counts against any point the responders were actually sent.
    let mut caller_trail: Vec<(f64, f64)> = vec![(lat, lon)];
    let mut last_caller_pos_push: Option<Instant> = None;
    let mut checked_bonds: std::collections::HashSet<(String, String, Vec<String>, Option<u8>, String, u32)> =
        std::collections::HashSet::new();
    let mut last_bond_miss: std::collections::HashMap<String, Instant> =
        std::collections::HashMap::new();
    let mut verify_bond = |n: &Node,
                           bond: &str,
                           bs: &str,
                           bsk: &[String],
                           bst: Option<u8>,
                           bc: &str,
                           bf: u32|
     -> bool {
        let key = (bond.to_string(), bs.to_string(), bsk.to_vec(), bst, bc.to_string(), bf);
        if checked_bonds.contains(&key) {
            return true;
        }
        if last_bond_miss
            .get(bond)
            .is_some_and(|t| t.elapsed() < Duration::from_secs(2))
        {
            return false;
        }
        let ok = (|| {
            let op = OutPoint::from_str(bond).ok()?;
            let (val_sats, spk) = match light.as_deref() {
                Some(cl) => light_chain_view_timeout(cl, Duration::from_secs(4))(&op)?,
                None => {
                    let u = n.rpc.utxo(&op)?;
                    (u.value.to_sat(), u.script_pubkey)
                }
            };
            let cur_h = light
                .as_ref()
                .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                .unwrap_or_else(|| n.rpc.height());
            let pol = wire::bond_policy_from_fields(bs, bsk, bst)?;
            let t = outputs::bond_with(
                &secp,
                &pol,
                &wire::xonly(bc)?,
                &wire::xonly(&okey)?,
                bf,
            );
            (val_sats >= case::exposure_bond(&a, crate::sats(BOND_FLOOR))
                && spk == t.script_pubkey()
                && bf >= cur_h + fallback_blocks() / 2)
                .then_some(())
        })()
        .is_some();
        if ok {
            checked_bonds.insert(key);
            last_bond_miss.remove(bond);
        } else {
            last_bond_miss.insert(bond.to_string(), Instant::now());
        }
        ok
    };
    enum CallerJoinMsg {
        LocReq {
            who: String,
            bond: String,
            bs: String,
            bsk: Vec<String>,
            bst: Option<u8>,
            bc: String,
            bf: u32,
        },
        Accept {
            env: wire::Envelope,
            who: String,
            mk: String,
            bond: String,
            bs: String,
            bsk: Vec<String>,
            bst: Option<u8>,
            bc: String,
            bf: u32,
            spk: String,
            eta_secs: u32,
            accept_hash: String,
            acc_lat: Option<f64>,
            acc_lon: Option<f64>,
            offered_packages: Vec<bitaid_core::packages::PackageCode>,
        },
        Release {
            who: String,
            reason: String,
            proof: String,
        },
    }
    let mut rank_meta: std::collections::HashMap<String, (u32, String, u64)> = std::collections::HashMap::new();
    let mut accept_bonds: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    let mut accept_packages: std::collections::HashMap<String, Vec<bitaid_core::packages::PackageCode>> = std::collections::HashMap::new();
    let mut tight_radius_accepts: std::collections::HashSet<String> = std::collections::HashSet::new();
    const TIGHT_EARLY_CLOSE_RADIUS_M: f64 = 1_500.0;
    let mut released_pks: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut released_proofs: std::collections::HashMap<String, String> = std::collections::HashMap::new();
    // Separate key for the coordination room (seated + standby responders; §5.2, PR #49).
    // Never shared with the tactical scene/case key (`case_key`, sealed only to seated units).
    let coord_key: [u8; 32] = rand::random();
    // The window is not counted from the alert: how long the alert and an acceptance take to cross
    // the links is not the caller's to know, and over Tor it is at times longer than any window worth
    // the name (public signet run, 2026-11-15: every responder accepted, after the 30 s had gone).
    // The caller waits for the first acceptance as long as links may need; from then the roster stays
    // open for the window (Specification §5: 120 s after acceptance), or three times as long as that
    // first acceptance took if that is longer, since the others are on the same kind of link. A full roster closes it at once.
    // a protocol window, not a wait on a reply: as the template states it
    let window = Duration::from_secs(template.joining_window as u64);
    let mut end = alert_t + Duration::from_secs(crate::reply(600));
    let mut first_loc_req: Option<Duration> = None;
    let mut first_accept: Option<Duration> = None;
    let mut cancelled_early: Option<String> = None;
    // Replay standings up front so the joining loop only closes early once `max` *established*
    // (labor_score > 0, clean standing) responders have accepted (§5.2); otherwise wait out the
    // window (20 s, capped 60 s stretch) and rank all accepts so fast fresh-key auto-accepters
    // cannot lock out established responders.
    let pre_standings = crate::seat_rank::replay_responder_standings(&n.history);
    let pre_rank_h = light
        .as_ref()
        .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
        .unwrap_or_else(|| n.rpc.height());
    let test_labor_pk: Option<String> = if !crate::production() {
        arg("--test-labor-pubkey-file")
            .and_then(|p| std::fs::read_to_string(p).ok())
            .map(|s| s.trim().to_string())
            .filter(|s| !s.is_empty())
    } else {
        None
    };
    let established_count = |list: &[(String, Point, String)], tight: &std::collections::HashSet<String>| -> usize {
        list.iter()
            .filter(|(who, _, _)| {
                let ls = pre_standings
                    .get(who)
                    .map(|(l, _)| *l)
                    .unwrap_or(0)
                    .max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
                let clean = pre_standings
                    .get(who)
                    .map(|(_, st)| st.is_clean_at(pre_rank_h))
                    .unwrap_or(true);
                ls > 0 && clean && tight.contains(who)
            })
            .count()
    };
    while Instant::now() < end {
        if established_count(&accepts, &tight_radius_accepts) >= max {
            if template.seat_classes.is_empty() { break; }
            let nearby: Vec<_> = accepts.iter().filter_map(|(who, _, _)| {
                let (eta, hash, sats) = rank_meta.get(who)?;
                let score = pre_standings.get(who).map(|(ls, _)| *ls).unwrap_or(0)
                    .max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
                if score == 0 || !tight_radius_accepts.contains(who)
                    || pre_standings.get(who).is_some_and(|(_, st)| !st.is_clean_at(pre_rank_h))
                { return None; }
                Some(crate::seat_rank::SeatCandidate {
                    pubkey: who.clone(), labor_score: score, clean_no_show: true,
                    claimed_eta_secs: *eta, bond_sats: *sats, accept_hash: hash.clone(),
                })
            }).collect();
            let nearby = case::dedup_bond_candidates(nearby, &accept_bonds, &Default::default());
            let elapsed = alert_t.elapsed().saturating_sub(first_accept.unwrap_or_default());
            if case::can_close_class_window(&nearby, max, &template.seat_classes, elapsed) {
                break;
            }
        }
        // Flush any live caller triage/text/audio/duress updates to confirmed responders.
        while let Some(crate::commands::Command::CallerUpdate { kind, body }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::CallerUpdate { .. })
            })
        {
            pending_updates.push((kind.clone(), body.clone()));
            for (r_hex, _, _) in &accepts {
                send_update_to(&mut n, r_hex, &kind, &body);
            }
        }
        // Drain live caller GPS fixes while joining: push precise updates immediately to every
        // responder who requested location or accepted so maps & ETA follow the newest fix.
        let mut newest_caller_fix: Option<(f64, f64, f32, u64)> = None;
        while let Some(crate::commands::Command::Position {
            lat: nlat,
            lon: nlon,
            accuracy_m,
            at,
            stationary_since_fix: _,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::Position { .. })
        }) {
            if nlat.is_finite()
                && nlon.is_finite()
                && (-90.0..=90.0).contains(&nlat)
                && (-180.0..=180.0).contains(&nlon)
                && accuracy_m.is_finite()
                && accuracy_m >= 0.0
            {
                newest_caller_fix = Some((nlat, nlon, accuracy_m, at));
            }
        }
        if let Some((nlat, nlon, acc, raw_at)) = newest_caller_fix {
            let moved_m = crate::scene::haversine_m(nlat, nlon, latest_caller_pos.0, latest_caller_pos.1);
            let due = last_caller_pos_push.map_or(true, |t| {
                t.elapsed() >= Duration::from_secs(10) || (moved_m > 10.0 && t.elapsed() >= Duration::from_secs(5))
            });
            if due {
                latest_caller_pos = (nlat, nlon);
                if caller_trail.len() >= 64 {
                    caller_trail.remove(1);
                }
                caller_trail.push((nlat, nlon));
                last_caller_pos_push = Some(Instant::now());
                let at_ts = if raw_at > 0 { raw_at } else { crate::nostr::now() };
                let body = serde_json::json!({
                    "lat": nlat,
                    "lon": nlon,
                    "accuracy_m": acc,
                    "at": at_ts,
                })
                .to_string();
                pending_updates.retain(|(k, _)| k != "pos");
                pending_updates.push(("pos".to_string(), body.clone()));
                for r_hex in &loc_recipients {
                    send_update_to(&mut n, r_hex, "pos", &body);
                }
                for (r_hex, _, _) in &accepts {
                    if !loc_recipients.contains(r_hex) {
                        send_update_to(&mut n, r_hex, "pos", &body);
                    }
                }
                n.log(&format!("caller live pos streamed ({nlat:.5}, {nlon:.5}, ±{acc:.0} m)"));
            }
        }
        // Normal-PIN cancellation (§11.5, PR #50):
        // - With 0 accepts: free cancel, nothing owed.
        // - With >=1 accept: close roster immediately, co-sign incident, and settle via decide_cancel
        //   (arrival bounty split equally among accepted seats; reward & deposit back to caller).
        if let Some(crate::commands::Command::CancelAlert { reason, .. }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::CancelAlert { .. })
            })
        {
            if accepts.is_empty() {
                let h = light
                    .as_ref()
                    .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                    .unwrap_or_else(|| n.rpc.height());
                n.send_case(
                    &c,
                    &[],
                    Msg::Cancel {
                        case_id: c.clone(),
                        at_height: h,
                        reason: reason.clone(),
                    },
                    false,
                );
                n.log(&format!("CANCEL sent before any accept ({reason}) at height {h}"));
                return n.summary();
            }
            n.log(&format!(
                "CANCEL requested with {} accept(s) ({reason}): closing roster to settle arrival bounty",
                accepts.len()
            ));
            cancelled_early = Some(reason);
            break;
        }
        let mut left = end.saturating_duration_since(Instant::now()).min(Duration::from_secs(1));
        if let Some(start) = first_accept.filter(|_| !template.seat_classes.is_empty()) {
            let remaining = (alert_t + start + case::BAR_HOLD).saturating_duration_since(Instant::now());
            if !remaining.is_zero() { left = left.min(remaining); }
        }
        let got = n.wait(left, |env, ev| match &env.msg {
            Msg::LocationRequest {
                case_id,
                bond,
                bond_scoped,
                bond_cold,
                bond_fallback,
                bond_scoped_keys,
                bond_scoped_threshold,
            } if *case_id == c => Some(CallerJoinMsg::LocReq {
                who: env.sender.clone(),
                bond: bond.clone(),
                bs: bond_scoped.clone(),
                bsk: bond_scoped_keys.clone(),
                bst: *bond_scoped_threshold,
                bc: bond_cold.clone(),
                bf: *bond_fallback,
            }),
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
                claimed_eta_secs,
                lat: acc_lat,
                lon: acc_lon,
                offered_packages,
                ..
            } if *case_id == c => Some(CallerJoinMsg::Accept {
                env: env.clone(),
                who: env.sender.clone(),
                mk: musig_key.clone(),
                bond: bond.clone(),
                bs: bond_scoped.clone(),
                bsk: bond_scoped_keys.clone(),
                bst: *bond_scoped_threshold,
                bc: bond_cold.clone(),
                bf: *bond_fallback,
                spk: payout_spk.clone(),
                eta_secs: *claimed_eta_secs,
                accept_hash: if template.seat_classes.is_empty() && template.stall.is_none() {
                    ev.id.clone()
                } else {
                    signed_accept_hash(&event_raw_bytes(&c, None, ev))
                },
                acc_lat: *acc_lat,
                acc_lon: *acc_lon,
                offered_packages: offered_packages.clone(),
            }),
            Msg::Release { case_id, reason, .. } if *case_id == c => Some(CallerJoinMsg::Release {
                who: env.sender.clone(),
                reason: reason.clone(),
                proof: ev.content.clone(),
            }),
            _ => None,
        });
        let Some(msg) = got else {
            continue;
        };
        match msg {
            CallerJoinMsg::LocReq {
                who,
                bond,
                bs,
                bsk,
                bst,
                bc,
                bf,
            } => {
                if sealed_bonds.contains(&bond) {
                    continue;
                }
                if !verify_bond(&n, &bond, &bs, &bsk, bst, &bc, bf) {
                    n.log(&format!(
                        "location request from {} refused: bond missing, below floor or not a bond",
                        crate::pre(&who, 8)
                    ));
                    continue;
                }
                sealed_bonds.insert(bond.clone());
                if first_loc_req.is_none() {
                    first_loc_req = Some(alert_t.elapsed());
                }
                if let Some(to) = wire::xonly(&who) {
                    let pt = serde_json::json!({"lat": format!("{lat:.6}"), "lon": format!("{lon:.6}"), "salt": salt}).to_string();
                    let sealed = hex::encode(wire::seal(&n.keys, &to, format!("{c}/place").as_bytes(), pt.as_bytes()));
                    n.send_case(&c, std::slice::from_ref(&who), Msg::Place { case_id: c.clone(), sealed }, false);
                    if !loc_recipients.contains(&who) {
                        loc_recipients.push(who.clone());
                    }
                    // If we already have a newer/refined fix or accuracy note, push it right behind Place.
                    for (uk, ub) in &pending_updates {
                        if uk == "pos" || uk == "note" {
                            send_update_to(&mut n, &who, uk, ub);
                        }
                    }
                    n.log(&format!(
                        "sealed location to {} on request (bond {})",
                        crate::pre(&who, 8),
                        crate::pre(&bond, 12)
                    ));
                }
            }
            CallerJoinMsg::Accept {
                env,
                who,
                mk,
                bond,
                bs,
                bsk,
                bst,
                bc,
                bf,
                spk,
                eta_secs,
                accept_hash,
                acc_lat,
                acc_lon,
                offered_packages,
            } => {
                if accepts.iter().any(|x| x.0 == who) {
                    continue;
                }
                if accept_bonds.values().any(|b| b == &bond) {
                    n.log(&format!(
                        "acceptance from {} refused: bond {} already accepted by another responder",
                        crate::pre(&who, 8),
                        crate::pre(&bond, 12)
                    ));
                    continue;
                }
                let tip_h = n.tip();
                if let Err(reason) = crate::twofa::verify_envelope(&n.history, &env, tip_h) {
                    n.log(&format!(
                        "acceptance from {} refused: {reason}",
                        crate::pre(&who, 8)
                    ));
                    continue;
                }
                if !verify_bond(&n, &bond, &bs, &bsk, bst, &bc, bf) {
                    n.log(&format!(
                        "acceptance from {} refused: bond missing, below floor or not a bond",
                        crate::pre(&who, 8)
                    ));
                    continue;
                }
                let bond_sats = OutPoint::from_str(&bond)
                    .ok()
                    .and_then(|op| n.rpc.output(&op))
                    .map(|(v, _)| v)
                    .unwrap_or(0);
                let Some(p) = point_from(&mk) else { continue };
                // a responder's first valid Accept stands (review N3)
                if bitcoin::ScriptBuf::from_hex(&spk).is_err() || accepts.iter().any(|x| x.0 == who) {
                    continue;
                }
                let within_tight = match (acc_lat, acc_lon) {
                    (Some(la), Some(lo)) if la.is_finite() && lo.is_finite() => {
                        crate::scene::haversine_m(la, lo, lat, lon) <= TIGHT_EARLY_CLOSE_RADIUS_M
                    }
                    _ => eta_secs <= 300,
                };
                if within_tight {
                    tight_radius_accepts.insert(who.clone());
                }
                if first_accept.is_none() {
                    let rtt = first_loc_req.unwrap_or_else(|| alert_t.elapsed());
                    first_accept = Some(alert_t.elapsed());
                    // Stretch measures link latency (first LocationRequest, falling back to first
                    // Accept if none), never human tap latency; capped at 60 s.
                    end = Instant::now() + window.max((rtt * 3).min(Duration::from_secs(60)));
                }
                n.log(&format!(
                    "accepted by {} (bond {}, eta {} s)",
                    crate::pre(&who, 8),
                    crate::pre(&bond, 12),
                    eta_secs
                ));
                rank_meta.insert(who.clone(), (eta_secs, accept_hash, bond_sats));
                accept_bonds.insert(who.clone(), bond.clone());
                accept_packages.insert(who.clone(), offered_packages);
                // If an older responder skipped LocationRequest, still seal the location on Accept.
                if sealed_bonds.insert(bond.clone()) {
                    if let Some(to) = wire::xonly(&who) {
                        let pt = serde_json::json!({"lat": format!("{lat:.6}"), "lon": format!("{lon:.6}"), "salt": salt}).to_string();
                        let sealed = hex::encode(wire::seal(&n.keys, &to, format!("{c}/place").as_bytes(), pt.as_bytes()));
                        n.send_case(&c, std::slice::from_ref(&who), Msg::Place { case_id: c.clone(), sealed }, false);
                    }
                }
                // Seal the separate coordination room key to every valid accepter (seated + standby).
                if let Some(to) = wire::xonly(&who) {
                    let sealed_ck = hex::encode(wire::seal(
                        &n.keys,
                        &to,
                        format!("{c}/coord").as_bytes(),
                        &coord_key,
                    ));
                    n.send_case(
                        &c,
                        std::slice::from_ref(&who),
                        Msg::CoordKey {
                            case_id: c.clone(),
                            sealed: sealed_ck,
                        },
                        false,
                    );
                }
                // Flush any caller updates queued before this responder confirmed.
                for (uk, ub) in &pending_updates {
                    send_update_to(&mut n, &who, uk, ub);
                }
                accepts.push((who, p, spk));
                crate::events::emit(crate::events::Event::CallerActive {
                    node: n.name.clone(),
                    case: c.clone(),
                    responders: accepts.len(),
                });
            }
            CallerJoinMsg::Release { who, reason, proof } => {
                released_pks.insert(who.clone());
                released_proofs.entry(who.clone()).or_insert(proof);
                let before = accepts.len();
                accepts.retain(|x| x.0 != who);
                if accepts.len() != before {
                    n.log(&format!(
                        "RELEASE from {} during joining window ({reason}); seat reopened",
                        crate::pre(&who, 8)
                    ));
                    crate::events::emit(crate::events::Event::CallerActive {
                        node: n.name.clone(),
                        case: c.clone(),
                        responders: accepts.len(),
                    });
                }
            }
        }
    }
    n.check(
        &format!(
            "{} responder(s) accepted within the joining window, bonds checked on chain",
            accepts.len()
        ),
        !accepts.is_empty(),
        &first_accept
            .map(|d| format!("first after {:.2} s", d.as_secs_f64()))
            .unwrap_or_default(),
    );
    if accepts.is_empty() {
        return n.summary();
    }
    // --go-silent (a test): a caller whose phone was destroyed, or who never meant to pay. It hears
    // no more, and only looks at the chain to see what became of its escrow
    if flag("--go-silent") {
        n.log("(test) going silent before any roster");
        if flag("--accuse") {
            claim_as_caller(&mut n, &a, &view);
        }
        return watch_stall(&mut n, &a);
    }
    // --sign-late N (a test): jammed for N blocks; the responders act meanwhile, and it signs once back
    let late = num("--sign-late", 0u32);
    if late > 0 {
        let until = n.rpc.height() + late;
        n.log(&format!("(test) out of reach until block {until}"));
        while n.rpc.height() < until {
            n.pull(Duration::from_secs(2));
        }
        n.log("(test) back in reach; signing now");
    }
    // --leave-out (a test): the last responder to accept is left out of every roster
    let left_out: Option<String> = flag("--leave-out").then(|| accepts.pop()).flatten().map(|x| x.0);

    // with the exit there is one roster the case may ever have: the one the closed intake gives (§3.6).
    // Nobody waits for it at the scene, so the caller's side takes the few hours that needs
    let mut canon: Option<Vec<stall_live::Seat>> = None;
    if a.stall.is_some() && left_out.is_none() {
        let end = n.rpc.height() + stall_live::sign_blocks();
        let ids = view.identities();
        let mut said = String::new();
        while canon.is_none() {
            match stall_live::canonical(&a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t)) {
                Ok((i, seats)) => {
                    n.log(&format!("the intake closed at block {}: {} seat(s)", i.close, seats.len()));
                    canon = Some(seats);
                }
                Err(e) => {
                    if e != said {
                        n.log(&format!("waiting to sign: {e}"));
                        said = e;
                    }
                    if n.rpc.height() > end {
                        n.check("the pool closed the intake", false, &said);
                        return n.summary();
                    }
                    let tip = n.rpc.height();
                    fill_gaps(&mut n, &a, tip);
                    n.pull(Duration::from_secs(2));
                }
            }
        }
    }

    // ------------------------------------------------ nonces reserved by the pool
    let nonces: Vec<String> = match pool::reserve_nonces(&mut n, &view, &c) {
        Ok((_, pts)) => pts.iter().map(point_hex).collect(),
        Err(e) => {
            n.check("pool reserved nonces for the case", false, &e);
            return n.summary();
        }
    };

    // ------------------------------------------------ roster and signing, re-rolled if a signer fails
    let case_key: [u8; 32] = rand::random();
    n.add_case_key(&c, case_key);
    let arch_urls: Vec<String> = archivists.iter().map(|(_, _, u)| u.clone()).collect();
    if !arch_urls.is_empty() {
        n.evidence_archivists.insert(c.clone(), arch_urls);
    }
    // Deterministically rank all accepts received during the window (§5.2, PR #48)
    // using settled-case Labor Score and standing replayed from signed history.
    let standings = crate::seat_rank::replay_responder_standings(&n.history);
    let rank_h = light
        .as_ref()
        .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
        .unwrap_or_else(|| n.rpc.height());
    let rank_cands: Vec<crate::seat_rank::SeatCandidate> = accepts
        .iter()
        .filter(|(who, _, _)| !released_pks.contains(who))
        .filter_map(|(who, _, _)| {
            let (ls, clean) = match standings.get(who) {
                Some((ls, st)) => match st.status_at(rank_h) {
                    crate::seat_rank::StandingStatus::Suspended => {
                        n.log(&format!(
                            "excluding {} from ranking: suspended for repeated silent no-shows",
                            crate::pre(who, 8)
                        ));
                        return None;
                    }
                    crate::seat_rank::StandingStatus::CooldownUntil(until) => {
                        n.log(&format!(
                            "excluding {} from ranking: in cooldown until block {until}",
                            crate::pre(who, 8)
                        ));
                        return None;
                    }
                    _ => (*ls, st.is_clean_at(rank_h)),
                },
                None => (0, true),
            };
            let ls = ls.max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
            let (eta, ah, bond_sats) = rank_meta
                .get(who)
                .cloned()
                .unwrap_or_else(|| (0, who.clone(), 0));
            Some(crate::seat_rank::SeatCandidate {
                pubkey: who.clone(),
                labor_score: ls,
                clean_no_show: clean,
                claimed_eta_secs: eta,
                bond_sats,
                accept_hash: ah,
            })
        })
        .collect();
    let rank_cands = case::dedup_bond_candidates(
        rank_cands,
        &accept_bonds,
        &std::collections::HashSet::new(),
    );
    let mut witness_envelopes: HashMap<u32, HashMap<String, String>> = HashMap::new();
    collect_accept_witnesses(
        &mut n, &view, &c, 0, Duration::from_secs(crate::slow(6).min(10)),
        witness_envelopes.entry(0).or_default(),
    );
    let bar_votes = |lists: &HashMap<String, String>| {
        if template.seat_classes.is_empty() {
            return Ok(std::collections::HashSet::<String>::new());
        }
        let signed: Vec<_> = lists.values().cloned().collect();
        case::bar_majority(&c, &view.identities(), &signed)
    };
    let (mut seated, mut committed_candidates): (Vec<_>, Vec<String>) = if let Some(ref offer) =
        template.service_offer
    {
        let funded = match case::funded_sp1_packages(offer) {
            Ok(f) => f,
            Err(e) => {
                n.check("SP1 offer validation succeeded", false, &e);
                return n.summary();
            }
        };
        let sp1_rank_cands: Vec<_> = rank_cands
            .iter()
            .filter(|rc| {
                accept_packages
                    .get(&rc.pubkey)
                    .is_some_and(|pkgs| pkgs.iter().any(|c| funded.contains(c)))
            })
            .cloned()
            .collect();
        let cand_list: Vec<String> = sp1_rank_cands.iter().map(|rc| rc.pubkey.clone()).collect();
        let timely = match bar_votes(&witness_envelopes[&0]) {
            Ok(ids) => ids,
            Err(e) => {
                n.check("pool witnessed the bar cutoff", false, &e);
                return n.summary();
            }
        };
        match case::select_sp1_seats(offer, &sp1_rank_cands, &accept_bonds, &accept_packages, &template.seat_classes, &timely) {
            Ok((seated_pks, uncovered)) => {
                if !uncovered.is_empty() {
                    n.log(&format!(
                        "SP1 roster left {:?} uncovered among {} candidate(s)",
                        uncovered,
                        sp1_rank_cands.len()
                    ));
                }
                let picked = seated_pks
                    .iter()
                    .filter_map(|pk| accepts.iter().find(|a| &a.0 == pk).cloned())
                    .collect();
                (picked, cand_list)
            }
            Err(e) => {
                n.check("SP1 seat reservation succeeded", false, &e);
                return n.summary();
            }
        }
    } else {
        let cand_list: Vec<String> = rank_cands.iter().map(|rc| rc.pubkey.clone()).collect();
        let timely = match bar_votes(&witness_envelopes[&0]) {
            Ok(ids) => ids,
            Err(e) => {
                n.check("pool witnessed the bar cutoff", false, &e);
                return n.summary();
            }
        };
        let seated_pks = case::select_ordinary_seats(&rank_cands, template.max_signers as usize, &template.seat_classes, &timely);
        n.log(&format!(
            "ranked {} accept(s): {} seated, {} candidate(s)",
            accepts.len(),
            seated_pks.len(),
            cand_list.len()
        ));
        let picked = seated_pks
            .iter()
            .filter_map(|pk| accepts.iter().find(|a| &a.0 == pk).cloned())
            .collect();
        (picked, cand_list)
    };
    if let Some(seats) = &canon {
        seated = seats
            .iter()
            .filter_map(|s| Some((s.who.clone(), point_from(&s.musig)?, s.spk.clone())))
            .collect();
        for s in seats {
            if !committed_candidates.contains(&s.who) {
                committed_candidates.push(s.who.clone());
            }
        }
    }
    if seated.is_empty() {
        n.check("at least one eligible responder seated", false, "all responders released or ineligible");
        return n.summary();
    }
    let mut version = 0u32;
    // the roster last sent, as it was signed: what the caller's side signs for with the exit (§3.6)
    let mut roster_signed: Vec<u8> = vec![];
    let mut reissue: u8 = 0;
    let mut faulted_pks: std::collections::HashSet<String> = std::collections::HashSet::new();
    let mut fault_proofs: Vec<wire::SigningFaultProof> = Vec::new();

    let mut answered_omissions: Vec<String> = Vec::new();
    let mut cosign_session = 1u32;
    // the caller's pot key: fresh for this case, never the scoped key (review finding 16)
    // but made from it and the case, so that whoever restores the scoped key restores this one too
    let pot_k = case_scalar(k.serialize(), &c, "pot");
    keep_case_key(&n, &c, "pot", &pot_k);
    #[allow(unused_assignments)]
    let (mut set_nonces, mut set_partials): (Vec<String>, String) = Default::default();
    let (set, final_roster) = loop {
        let (set, roster) = loop {
        // each version a full refund delay from now: a re-rolled set may come many blocks later
        let cur_h = light
            .as_ref()
            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
            .unwrap_or_else(|| n.rpc.height());
        let refund_height = cur_h + template.refund_delay;
        let witness_lists: Vec<String> = witness_envelopes
            .get(&version)
            .map(|m| {
                let mut keys: Vec<&String> = m.keys().collect();
                keys.sort();
                keys.into_iter().map(|k| m[k].clone()).collect()
            })
            .unwrap_or_default();
        let mut r = Rostered {
            set_version: version,
            seats: seated.iter().map(|x| x.0.clone()).collect(),
            musig_keys: seated.iter().map(|x| x.1).collect(),
            payout_spks: seated
                .iter()
                .map(|x| bitcoin::ScriptBuf::from_hex(&x.2).unwrap())
                .collect(),
            oracle_nonces: [
                point_from(&nonces[0]).unwrap(),
                point_from(&nonces[1]).unwrap(),
                point_from(&nonces[2]).unwrap(),
            ],
            refund_height,
            incident_txid: bitcoin::Txid::from_str(&"00".repeat(32)).unwrap(),
            sealed_keys: vec![],
            archivists: archivists.iter().map(|x| x.0.clone()).collect(),
            caller_musig: Some(pot_k * G),
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: committed_candidates.clone(),
            reissue,
            dropped_faults: fault_proofs.clone(),
            witness_lists: witness_lists.clone(),
            answered_omissions: answered_omissions.clone(),
            accepts: canon.iter().flatten().map(|s| s.accept.clone()).collect(),
        };
        r.incident_txid = case::incident_tx(&a, &r).compute_txid();
        let mut sealed: Vec<String> = r
            .seats
            .iter()
            .map(|s| {
                hex::encode(wire::seal(
                    &n.keys,
                    &wire::xonly(s).unwrap(),
                    c.as_bytes(),
                    &case_key,
                ))
            })
            .collect();
        // the pool members, then the case's archivists, who co-sign its seizure output (§12). In an alert with
        // the unsigned-case exit A's committee co-signs it, and comes between the two
        let committee = a.stall.as_ref().map(|s| s.committee.clone()).unwrap_or_default();
        let ids = view.identities();
        for (i, id) in ids.iter().chain(&committee).chain(r.archivists.iter()).enumerate() {
            // (tests) BITAID_TEST_BAD_CASE_KEY: the caller gives the pool and the committee keys that open nothing
            let wrong = i < ids.len() + committee.len() && crate::config::var("BITAID_TEST_BAD_CASE_KEY").is_ok();
            let k = if wrong { rand::random() } else { case_key };
            sealed.push(hex::encode(wire::seal(&n.keys, &wire::xonly(id).unwrap(), c.as_bytes(), &k)));
        }
        let msg = Msg::Roster {
            case_id: c.clone(),
            set_version: version,
            seats: r.seats.clone(),
            musig_keys: r.musig_keys.iter().map(point_hex).collect(),
            payout_spks: seated.iter().map(|x| x.2.clone()).collect(),
            oracle_nonces: nonces.clone(),
            refund_height,
            incident_txid: r.incident_txid.to_string(),
            sealed_keys: sealed.clone(),
            archivists: r.archivists.clone(),
            caller_musig: point_hex(&(pot_k * G)),
            dropped_releases: released_proofs.values().cloned().collect(),
            pot_slices: None,
            slice_nonces_reward: vec![],
            slice_nonces_bounty: vec![],
            candidates: committed_candidates.clone(),
            reissue,
            dropped_faults: fault_proofs.clone(),
            witness_lists,
            answered_omissions: answered_omissions.clone(),
            accepts: canon.iter().flatten().map(|s| s.accept.clone()).collect(),
        };
        r.sealed_keys = sealed;
        roster_signed = wire::sign(&n.keys, n.rpc.height(), msg.clone());
        n.send_case(&c, &r.seats.clone(), msg, false);
        n.log(&format!(
            "ROSTER v{version} (reissue {reissue}): {} seat(s), incident {}",
            r.seats.len(),
            &r.incident_txid.to_string()[..8]
        ));
        match wait_caller_roster_acks(&mut n, &view, &a, &r) {
            CallerRosterWait::Confirmed(k) => {
                n.log(&format!(
                    "roster v{version} r{reissue} confirmed by {k} pool members"
                ));
            }
            CallerRosterWait::Omission {
                missing_accepts,
                missing_witnesses,
                mut omission_digests,
            } => {
                if left_out.is_some() && reissue >= 1 {
                    n.log("(test) the pool refused both rosters; saying no more");
                    return watch_stall(&mut n, &a);
                }
                if reissue >= case::MAX_OMISSION_REISSUES {
                    n.check(
                        "the pool confirmed the roster",
                        false,
                        "omission re-issue limit reached",
                    );
                    return n.summary();
                }
                let mut added_any = false;
                let mut added_witness = false;
                let pool_ids: std::collections::HashSet<String> = view.identities().into_iter().collect();
                let w_map = witness_envelopes.entry(version).or_default();
                for w_b64 in missing_witnesses {
                    let Some(raw) = wire::unb64(&w_b64) else { continue };
                    let Ok(w_env) = wire::verify(&raw) else { continue };
                    let Msg::AcceptWitness {
                        case_id,
                        set_version,
                        ..
                    } = w_env.msg
                    else {
                        continue;
                    };
                    if case_id != c || set_version != version || !pool_ids.contains(&w_env.sender) {
                        continue;
                    }
                    if !w_map.contains_key(&w_env.sender) {
                        w_map.insert(w_env.sender, w_b64);
                        added_witness = true;
                    }
                }
                let tip_h_now = n.tip();
                for a_b64 in missing_accepts {
                    let Some(raw) = wire::unb64(&a_b64) else { continue };
                    let Ok(acc_env) = wire::verify(&raw) else { continue };
                    let Msg::Accept {
                        case_id,
                        musig_key,
                        bond,
                        bond_scoped,
                        bond_cold,
                        bond_fallback,
                        bond_scoped_keys,
                        bond_scoped_threshold,
                        payout_spk,
                        claimed_eta_secs,
                        offered_packages,
                        ..
                    } = acc_env.msg.clone()
                    else {
                        continue;
                    };
                    let who = acc_env.sender.clone();
                    if left_out.as_ref() == Some(&who) {
                        added_any = true; // told, and signs again without it
                        continue;
                    }
                    if case_id != c || accepts.iter().any(|x| x.0 == who) || accept_bonds.values().any(|b| b == &bond) {
                        continue;
                    }
                    if crate::twofa::verify_envelope(&n.history, &acc_env, tip_h_now).is_err() {
                        continue;
                    }
                    if !verify_bond(&n, &bond, &bond_scoped, &bond_scoped_keys, bond_scoped_threshold, &bond_cold, bond_fallback) {
                        continue;
                    }
                    let Some(p) = point_from(&musig_key) else { continue };
                    if bitcoin::ScriptBuf::from_hex(&payout_spk).is_err() {
                        continue;
                    }
                    let bond_sats = OutPoint::from_str(&bond)
                        .ok()
                        .and_then(|op| n.rpc.output(&op))
                        .map(|(v, _)| v)
                        .unwrap_or(0);
                    let accept_hash = {
                        use bitcoin::hashes::Hash as _;
                        hex::encode(bitcoin::hashes::sha256::Hash::hash(&raw).to_byte_array())
                    };
                    rank_meta.insert(who.clone(), (claimed_eta_secs, accept_hash, bond_sats));
                    accept_bonds.insert(who.clone(), bond.clone());
                    accept_packages.insert(who.clone(), offered_packages);
                    if sealed_bonds.insert(bond.clone()) {
                        if let Some(to) = wire::xonly(&who) {
                            let pt = serde_json::json!({"lat": format!("{lat:.6}"), "lon": format!("{lon:.6}"), "salt": salt}).to_string();
                            let s_place = hex::encode(wire::seal(&n.keys, &to, format!("{c}/place").as_bytes(), pt.as_bytes()));
                            n.send_case(&c, std::slice::from_ref(&who), Msg::Place { case_id: c.clone(), sealed: s_place }, false);
                        }
                    }
                    if let Some(to) = wire::xonly(&who) {
                        let s_ck = hex::encode(wire::seal(&n.keys, &to, format!("{c}/coord").as_bytes(), &coord_key));
                        n.send_case(&c, std::slice::from_ref(&who), Msg::CoordKey { case_id: c.clone(), sealed: s_ck }, false);
                    }
                    for (uk, ub) in &pending_updates {
                        send_update_to(&mut n, &who, uk, ub);
                    }
                    accepts.push((who, p, payout_spk));
                    added_any = true;
                }
                if !added_any && !added_witness {
                    n.check(
                        "the pool confirmed the roster",
                        false,
                        "pool reported RosterOmission without any valid new Accept or AcceptWitness",
                    );
                    return n.summary();
                }
                omission_digests.sort();
                omission_digests.dedup();
                answered_omissions = omission_digests;
                let st_now = crate::seat_rank::replay_responder_standings(&n.history);
                let h_now = light
                    .as_ref()
                    .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                    .unwrap_or_else(|| n.rpc.height());
                let funded_sp1 = template
                    .service_offer
                    .as_ref()
                    .and_then(|o| case::funded_sp1_packages(o).ok());
                let build_cands = |exclude_pks: &[String], exclude_bonds: &std::collections::HashSet<String>| -> Vec<crate::seat_rank::SeatCandidate> {
                    let raw_list: Vec<_> = accepts
                        .iter()
                        .filter(|(who, _, _)| {
                            !released_pks.contains(who)
                                && !faulted_pks.contains(who)
                                && !exclude_pks.contains(who)
                                && funded_sp1.as_ref().is_none_or(|funded| {
                                    accept_packages
                                        .get(who)
                                        .is_some_and(|pkgs| pkgs.iter().any(|c| funded.contains(c)))
                                })
                        })
                        .filter_map(|(who, _, _)| {
                            let (ls, clean) = match st_now.get(who) {
                                Some((ls, st)) => match st.status_at(h_now) {
                                    crate::seat_rank::StandingStatus::Suspended
                                    | crate::seat_rank::StandingStatus::CooldownUntil(_) => return None,
                                    _ => (*ls, st.is_clean_at(h_now)),
                                },
                                None => (0, true),
                            };
                            let ls = ls.max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
                            let (eta, ah, bond_sats) = rank_meta
                                .get(who)
                                .cloned()
                                .unwrap_or_else(|| (0, who.clone(), 0));
                            Some(crate::seat_rank::SeatCandidate {
                                pubkey: who.clone(),
                                labor_score: ls,
                                clean_no_show: clean,
                                claimed_eta_secs: eta,
                                bond_sats,
                                accept_hash: ah,
                            })
                        })
                        .collect();
                    case::dedup_bond_candidates(raw_list, &accept_bonds, exclude_bonds)
                };
                if version == 0 {
                    let cands = build_cands(&[], &std::collections::HashSet::new());
                    committed_candidates = cands.iter().map(|rc| rc.pubkey.clone()).collect();
                    let next_pks = if let Some(ref offer) = template.service_offer {
                        let timely = match bar_votes(&witness_envelopes[&version]) {
                            Ok(ids) => ids,
                            Err(e) => {
                                n.check("pool witnessed the corrected bar cutoff", false, &e);
                                return n.summary();
                            }
                        };
                        match case::select_sp1_seats(offer, &cands, &accept_bonds, &accept_packages, &template.seat_classes, &timely) {
                            Ok((pks, _)) => pks,
                            Err(e) => {
                                n.check("SP1 seat reservation succeeded", false, &e);
                                return n.summary();
                            }
                        }
                    } else {
                        let timely = match bar_votes(&witness_envelopes[&version]) {
                            Ok(ids) => ids,
                            Err(e) => {
                                n.check("pool witnessed the corrected bar cutoff", false, &e);
                                return n.summary();
                            }
                        };
                        case::select_ordinary_seats(&cands, template.max_signers as usize, &template.seat_classes, &timely)
                    };
                    seated = next_pks
                        .iter()
                        .filter_map(|pk| accepts.iter().find(|x| &x.0 == pk).cloned())
                        .collect();
                } else {
                    let pinned: Vec<_> = seated
                        .iter()
                        .filter(|x| !released_pks.contains(&x.0) && !faulted_pks.contains(&x.0))
                        .cloned()
                        .collect();
                    let pinned_pks: Vec<String> = pinned.iter().map(|x| x.0.clone()).collect();
                    let pinned_bonds: std::collections::HashSet<String> = pinned
                        .iter()
                        .filter_map(|p| accept_bonds.get(&p.0).cloned())
                        .collect();
                    let pool_cands = build_cands(&pinned_pks, &pinned_bonds);
                    let mut next_cands = pinned_pks.clone();
                    for rc in &pool_cands {
                        if !next_cands.contains(&rc.pubkey) {
                            next_cands.push(rc.pubkey.clone());
                        }
                    }
                    committed_candidates = next_cands;
                    let next_pks = if let Some(ref offer) = template.service_offer {
                        case::select_sp1_replacement_seats(
                            offer,
                            &pinned_pks,
                            &pool_cands,
                            &accept_packages,
                            template.max_signers as usize,
                        )
                        .unwrap_or(pinned_pks)
                    } else {
                        case::select_ordinary_replacement_seats(&pinned_pks, &pool_cands, template.max_signers as usize)
                    };
                    seated = next_pks
                        .iter()
                        .filter_map(|pk| accepts.iter().find(|x| &x.0 == pk).cloned())
                        .collect();
                }
                reissue += 1;
                cosign_session += 1;
                n.log(&format!("re-issuing roster v{version} (reissue {reissue}) after pool RosterOmission"));
                continue;
            }
            CallerRosterWait::Timeout(e) => {
                n.check("the pool confirmed the roster", false, &e);
                return n.summary();
            }
        }
        if let Some(cl) = light.as_deref() {
            use crate::light_client::ChainSource;
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            // A responder is already seated and on the way: a transient tip-source timeout must not
            // end the case. Retry the gate (refreshing each time) before giving up, and if it still
            // fails, tell the seats so they are released instead of waiting for an incident.
            let mut gate_err = None;
            for attempt in 0..3u32 {
                if attempt > 0 {
                    n.log(&format!("sign gate attempt {} failed; retrying", attempt));
                    n.pull(Duration::from_secs(5));
                }
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                let _ = cl.sync_once_at(
                    vec![],
                    vec![fop.to_string()],
                    None,
                    0,
                    Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                    now_ts,
                );
                match cl.sign_gate(&[], &[fop]) {
                    Ok(_) => {
                        gate_err = None;
                        break;
                    }
                    Err(e) => gate_err = Some(e),
                }
            }
            let _ = now_ts;
            if let Some(e) = gate_err {
                n.check("light client sign gate verified before pre-signing", false, &e);
                let h = crate::light_client::ChainSource::height(cl);
                n.send_case(
                    &c,
                    &[],
                    Msg::Cancel {
                        case_id: c.clone(),
                        at_height: h,
                        reason: "caller aborted before pre-signing (chain check failed)".into(),
                    },
                    true,
                );
                n.pull(Duration::from_secs(3));
                return n.summary();
            }
        }
        if canon.is_some() {
            n.send_case(&c, &[], Msg::CallerOpened { case_id: c.clone(), roster: b64(&roster_signed) }, false);
            // --open-only (a test): the caller's side never signs after that
            if flag("--open-only") {
                n.log("(test) opened the roster; signing nothing");
                return watch_stall(&mut n, &a);
            }
        }
        match sign_set(&mut n, &a, &r, 0, &pot_k, false) {
            Ok((s, nonces, partials)) => {
                set_nonces = nonces;
                set_partials = partials;
                break (s, r);
            }
            Err(err) if canon.is_some() => {
                // another roster would not be the one the intake gives; replacing a seat by the record
                // (§3.6) is not built, so the case stays as it is and nobody can take the deposit
                n.check("every seat signed its part", false, &err.message);
                return n.summary();
            }
            Err(err) => {
                n.log(&format!("set v{version} failed: {}", err.message));
                match err.signer_idx {
                    Some(j) if j >= 1 && version < 3 => {
                        if err.message.contains("invalid partial signature") {
                            n.check(&format!("signer {j} caught sending an invalid partial signature; its seat is given up and the set re-signed"), true, &err.message);
                        } else {
                            n.log(&format!("signer {j} dropped for provable fault ({}); re-rolling set", err.message));
                        }
                        let dropped = seated.remove(j - 1);
                        faulted_pks.insert(dropped.0);
                        if let Some(fp) = err.fault {
                            fault_proofs.push(fp);
                        }
                        let pinned_pks: Vec<String> = seated.iter().map(|x| x.0.clone()).collect();
                        let pinned_bonds: std::collections::HashSet<String> = seated
                            .iter()
                            .filter_map(|p| accept_bonds.get(&p.0).cloned())
                            .collect();
                        let st_now = crate::seat_rank::replay_responder_standings(&n.history);
                        let h_now = light
                            .as_ref()
                            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                            .unwrap_or_else(|| n.rpc.height());
                        let funded_sp1 = template
                            .service_offer
                            .as_ref()
                            .and_then(|o| case::funded_sp1_packages(o).ok());
                        let raw_pool: Vec<_> = accepts
                            .iter()
                            .filter(|(who, _, _)| {
                                !released_pks.contains(who)
                                    && !faulted_pks.contains(who)
                                    && !pinned_pks.contains(who)
                                    && funded_sp1.as_ref().is_none_or(|funded| {
                                        accept_packages
                                            .get(who)
                                            .is_some_and(|pkgs| pkgs.iter().any(|c| funded.contains(c)))
                                    })
                            })
                            .filter_map(|(who, _, _)| {
                                let (ls, clean) = match st_now.get(who) {
                                    Some((ls, st)) => match st.status_at(h_now) {
                                        crate::seat_rank::StandingStatus::Suspended
                                        | crate::seat_rank::StandingStatus::CooldownUntil(_) => return None,
                                        _ => (*ls, st.is_clean_at(h_now)),
                                    },
                                    None => (0, true),
                                };
                                let ls = ls.max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
                                let (eta, ah, bond_sats) = rank_meta
                                    .get(who)
                                    .cloned()
                                    .unwrap_or_else(|| (0, who.clone(), 0));
                                Some(crate::seat_rank::SeatCandidate {
                                    pubkey: who.clone(),
                                    labor_score: ls,
                                    clean_no_show: clean,
                                    claimed_eta_secs: eta,
                                    bond_sats,
                                    accept_hash: ah,
                                })
                            })
                            .collect();
                        let pool_cands = case::dedup_bond_candidates(raw_pool, &accept_bonds, &pinned_bonds);
                        let mut next_cands = pinned_pks.clone();
                        for rc in &pool_cands {
                            if !next_cands.contains(&rc.pubkey) {
                                next_cands.push(rc.pubkey.clone());
                            }
                        }
                        committed_candidates = next_cands;
                        let next_pks = if let Some(ref offer) = template.service_offer {
                            case::select_sp1_replacement_seats(
                                offer,
                                &pinned_pks,
                                &pool_cands,
                                &accept_packages,
                                template.max_signers as usize,
                            )
                            .unwrap_or(pinned_pks)
                        } else {
                            case::select_ordinary_replacement_seats(&pinned_pks, &pool_cands, template.max_signers as usize)
                        };
                        seated = next_pks
                            .iter()
                            .filter_map(|pk| accepts.iter().find(|a| &a.0 == pk).cloned())
                            .collect();
                        version += 1;
                        reissue = 0;
                        answered_omissions.clear();
                        cosign_session += 1;
                        if seated.is_empty() {
                            return n.summary();
                        }
                    }
                    _ => {
                        n.check("pre-signed set completed", false, &err.message);
                        return n.summary();
                    }
                }
            }
        }
    };
    if let Some(cl) = light.as_deref() {
        cl.set_active_case(true);
    }
    n.check(
        &format!(
            "pre-signed set v{} complete and verified across machines",
            roster.set_version
        ),
        set.verify_all(),
        &format!(
            "{} payouts + {} refunds, {} signers",
            set.len(),
            set.refunds.len(),
            roster.seats.len() + 1
        ),
    );

    // ------------------------------------------------ incident transaction
    let mut inc = case::incident_tx(&a, &roster);
    let leaf = &tree.scripts[funding_leaf::ACCEPT];
    let dd = txbuild::scriptspend_digest(
        &inc,
        0,
        &[txbuild::txout(total, tree.script_pubkey())],
        leaf,
    );
    if canon.is_some() {
        // the caller's side has signed (§3.6), for the log. The pool acts on it once it is anchored and
        // buried, never before: what it then signs is what every node will find at the deadline
        let sig = hex::encode(sign_bip340(&k, &dd));
        let m = Msg::CallerSigned { case_id: c.clone(), roster: b64(&roster_signed), nonces: set_nonces, partials: set_partials, sig };
        n.send_case(&c, &[], m, false);
        let ids = view.identities();
        let id = inc.compute_txid();
        let mut t = stall_live::Tracker::default();
        t.open(&a);
        let end = n.rpc.height() + stall_live::sign_blocks();
        let mut said = String::new();
        while let Err(e) = t.may_sign(&a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t), &id) {
            if e != said {
                n.log(&format!("the pool cannot co-sign yet: {e}"));
                said = e;
            }
            if n.rpc.height() > end {
                n.check("the caller's signature was anchored", false, &said);
                return n.summary();
            }
            let tip = n.rpc.height();
            fill_gaps(&mut n, &a, tip);
            n.pull(Duration::from_secs(2));
        }
        n.log("the caller's side signed: roster, every payout and the incident, anchored and buried");
    }
    let t_co = Instant::now();
    let osig = match pool::cosign(&mut n, &view, &c, &serialize_hex(&inc), 0, &dd, cosign_session) {
        Ok((sig, sessions, signers)) => {
            n.check(
                &format!(
                    "pool co-signed the incident (FROST, {} of {} members)",
                    signers.len(),
                    view.members.len()
                ),
                bitaid_core::oracle::verify_bip340(&view.cosign.xonly(), &dd, &sig),
                &format!(
                    "{sessions} session(s), signers {signers:?}, {:.2} s",
                    t_co.elapsed().as_secs_f64()
                ),
            );
            sig.to_vec()
        }
        Err(e) => {
            n.check("pool co-signed the incident transaction", false, &e);
            return n.summary();
        }
    };
    inc.input[0].witness = Witness::from_slice(&[
        osig,
        sign_bip340(&k, &dd).to_vec(),
        leaf.to_bytes(),
        tree.control(funding_leaf::ACCEPT).serialize(),
    ]);
    // the incident is urgent: its fee is for the next block (bumping child fee on RBF replacements)
    let r = n.rpc.package_within_bump(&inc, 1, (version as u64).saturating_mul(2_000));
    n.check(
        "incident transaction: scoped key + oracle co-signature, zero fee, accepted as a package",
        r.is_ok(),
        &r.as_ref().err().cloned().unwrap_or_default(),
    );
    if flag("--mine") && !(flag("--hold-incident") && version == 0) {
        n.rpc.mine(1).ok();
    }
    n.send_case(
        &c,
        &[],
        Msg::Incident {
            case_id: c.clone(),
            txid: inc.compute_txid().to_string(),
        },
        false,
    );
    n.log(&format!(
        "time from alert to a funded, fully pre-signed incident: {:.2} s",
        alert_t.elapsed().as_secs_f64()
    ));
    cosign_session += 1;

    // Pre-confirmation batched roster replacement (§5.2, PR #48):
    // While the incident tx is still unconfirmed (confirmations == 0) and version < 3, act on
    // Msg::Release from seated responders and late Msg::Accept when seats are open/reopened.
    // Once confirmed (confirmations >= 1), pot outputs are n-of-n MuSig2 and cannot be replaced.
    let confirmed_now = light
        .as_ref()
        .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &roster.incident_txid))
        .is_some()
        || n.rpc.confirmations(&roster.incident_txid) >= 1;
    // (an escrow with the exit funds one incident ever, so its roster is final here, §3.6)
    if confirmed_now || version >= 3 || a.stall.is_some() {
        break (set, roster);
    }
    let mut changed = false;
    let preconf_wait_secs = num("--preconf-wait-secs", 1u64);
    let preconf_batch_secs = num("--preconf-batch-secs", 15u64);
    let mut batch_end = Instant::now() + Duration::from_secs(preconf_wait_secs);
    while Instant::now() < batch_end {
        let confirmed_during = light
            .as_ref()
            .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &roster.incident_txid))
            .is_some()
            || n.rpc.confirmations(&roster.incident_txid) >= 1;
        if confirmed_during {
            changed = false;
            break;
        }
        let left = batch_end
            .saturating_duration_since(Instant::now())
            .min(Duration::from_millis(500));
        let got = n.wait(left, |env, ev| match &env.msg {
            Msg::Release { case_id, reason, .. } if *case_id == c => {
                Some(CallerJoinMsg::Release {
                    who: env.sender.clone(),
                    reason: reason.clone(),
                    proof: ev.content.clone(),
                })
            }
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
                claimed_eta_secs,
                lat: acc_lat,
                lon: acc_lon,
                offered_packages,
                ..
            } if *case_id == c => Some(CallerJoinMsg::Accept {
                env: env.clone(),
                who: env.sender.clone(),
                mk: musig_key.clone(),
                bond: bond.clone(),
                bs: bond_scoped.clone(),
                bsk: bond_scoped_keys.clone(),
                bst: *bond_scoped_threshold,
                bc: bond_cold.clone(),
                bf: *bond_fallback,
                spk: payout_spk.clone(),
                eta_secs: *claimed_eta_secs,
                accept_hash: ev.id.clone(),
                acc_lat: *acc_lat,
                acc_lon: *acc_lon,
                offered_packages: offered_packages.clone(),
            }),
            _ => None,
        });
        match got {
            Some(CallerJoinMsg::Release { who, reason, proof }) => {
                released_proofs.entry(who.clone()).or_insert(proof);
                if released_pks.insert(who.clone()) {
                    n.log(&format!(
                        "pre-confirmation RELEASE from {} ({reason})",
                        crate::pre(&who, 8)
                    ));
                    if roster.seats.contains(&who) {
                        if !changed {
                            batch_end = Instant::now() + Duration::from_secs(preconf_batch_secs);
                        }
                        changed = true;
                    }
                }
            }
            Some(CallerJoinMsg::Accept {
                env,
                who,
                mk,
                bond,
                bs,
                bsk,
                bst,
                bc,
                bf,
                spk,
                eta_secs,
                accept_hash,
                offered_packages,
                ..
            }) => {
                let tip_h = n.tip();
                if !released_pks.contains(&who)
                    && !accepts.iter().any(|x| x.0 == who)
                    && !accept_bonds.values().any(|b| b == &bond)
                    && crate::twofa::verify_envelope(&n.history, &env, tip_h).is_ok()
                    && bitcoin::ScriptBuf::from_hex(&spk).is_ok()
                    && verify_bond(&n, &bond, &bs, &bsk, bst, &bc, bf)
                {
                    if let Some(p) = point_from(&mk) {
                        let bond_sats = OutPoint::from_str(&bond)
                            .ok()
                            .and_then(|op| n.rpc.output(&op))
                            .map(|(v, _)| v)
                            .unwrap_or(0);
                        rank_meta.insert(who.clone(), (eta_secs, accept_hash, bond_sats));
                        accept_bonds.insert(who.clone(), bond.clone());
                        accept_packages.insert(who.clone(), offered_packages);
                        if sealed_bonds.insert(bond.clone()) {
                            if let Some(to) = wire::xonly(&who) {
                                let pt = serde_json::json!({"lat": format!("{lat:.6}"), "lon": format!("{lon:.6}"), "salt": salt}).to_string();
                                let sealed = hex::encode(wire::seal(&n.keys, &to, format!("{c}/place").as_bytes(), pt.as_bytes()));
                                n.send_case(&c, std::slice::from_ref(&who), Msg::Place { case_id: c.clone(), sealed }, false);
                            }
                        }
                        if let Some(to) = wire::xonly(&who) {
                            let sealed_ck = hex::encode(wire::seal(
                                &n.keys,
                                &to,
                                format!("{c}/coord").as_bytes(),
                                &coord_key,
                            ));
                            n.send_case(
                                &c,
                                std::slice::from_ref(&who),
                                Msg::CoordKey {
                                    case_id: c.clone(),
                                    sealed: sealed_ck,
                                },
                                false,
                            );
                        }
                        for (uk, ub) in &pending_updates {
                            send_update_to(&mut n, &who, uk, ub);
                        }
                        accepts.push((who, p, spk));
                        if seated.len() < max {
                            if !changed {
                                batch_end = Instant::now() + Duration::from_secs(preconf_batch_secs);
                            }
                            changed = true;
                        }
                    }
                }
            }
            _ => {}
        }
    }
    if !changed {
        if flag("--mine") && flag("--hold-incident") {
            n.rpc.mine(1).ok();
        }
        break (set, roster);
    }
    // Pin all non-released currently seated responders (honoring the pool's anti-swap invariant)
    // and fill open/reopened seats from standby/late accepts via rank_seats.
    let mut pinned: Vec<_> = seated
        .iter()
        .filter(|x| !released_pks.contains(&x.0) && !faulted_pks.contains(&x.0))
        .cloned()
        .collect();
    let open_slots = max.saturating_sub(pinned.len());
    if open_slots > 0 {
        let standings_now = crate::seat_rank::replay_responder_standings(&n.history);
        let h_now = light
            .as_ref()
            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
            .unwrap_or_else(|| n.rpc.height());
        let funded_sp1: Option<Vec<bitaid_core::packages::PackageCode>> = template
            .service_offer
            .as_ref()
            .and_then(|o| case::funded_sp1_packages(o).ok());
        let pool_cands: Vec<crate::seat_rank::SeatCandidate> = accepts
            .iter()
            .filter(|(who, _, _)| {
                !released_pks.contains(who)
                    && !faulted_pks.contains(who)
                    && !pinned.iter().any(|p| p.0 == *who)
                    && funded_sp1.as_ref().is_none_or(|funded| {
                        accept_packages
                            .get(who)
                            .is_some_and(|pkgs| pkgs.iter().any(|c| funded.contains(c)))
                    })
            })
            .filter_map(|(who, _, _)| {
                let (ls, clean) = match standings_now.get(who) {
                    Some((ls, st)) => match st.status_at(h_now) {
                        crate::seat_rank::StandingStatus::Suspended
                        | crate::seat_rank::StandingStatus::CooldownUntil(_) => return None,
                        _ => (*ls, st.is_clean_at(h_now)),
                    },
                    None => (0, true),
                };
                let ls = ls.max(if test_labor_pk.as_deref() == Some(who.as_str()) { 5 } else { 0 });
                let (eta, ah, bond_sats) = rank_meta
                    .get(who)
                    .cloned()
                    .unwrap_or_else(|| (0, who.clone(), 0));
                Some(crate::seat_rank::SeatCandidate {
                    pubkey: who.clone(),
                    labor_score: ls,
                    clean_no_show: clean,
                    claimed_eta_secs: eta,
                    bond_sats,
                    accept_hash: ah,
                })
            })
            .collect();
        let pinned_bonds: std::collections::HashSet<String> = pinned
            .iter()
            .filter_map(|p| accept_bonds.get(&p.0).cloned())
            .collect();
        let pool_cands = case::dedup_bond_candidates(pool_cands, &accept_bonds, &pinned_bonds);
        let mut next_cands: Vec<String> = pinned.iter().map(|p| p.0.clone()).collect();
        for rc in &pool_cands {
            if !next_cands.contains(&rc.pubkey) {
                next_cands.push(rc.pubkey.clone());
            }
        }
        committed_candidates = next_cands;
        let pinned_pks: Vec<String> = pinned.iter().map(|x| x.0.clone()).collect();
        if let Some(ref offer) = template.service_offer {
            if let Ok(next_pks) = case::select_sp1_replacement_seats(
                offer,
                &pinned_pks,
                &pool_cands,
                &accept_packages,
                max,
            ) {
                pinned = next_pks
                    .iter()
                    .filter_map(|pk| accepts.iter().find(|a| &a.0 == pk).cloned())
                    .collect();
            }
        } else {
            let next_pks = case::select_ordinary_replacement_seats(&pinned_pks, &pool_cands, max);
            pinned = next_pks
                .iter()
                .filter_map(|pk| accepts.iter().find(|a| &a.0 == pk).cloned())
                .collect();
        }
    }
    let new_seats: Vec<String> = pinned.iter().map(|x| x.0.clone()).collect();
    if pinned.is_empty() || new_seats == roster.seats {
        break (set, roster);
    }
    seated = pinned;
    version += 1;
    reissue = 0;
    answered_omissions.clear();
    n.log(&format!(
        "pre-confirmation roster replacement v{version}: {} seat(s) (re-signing & replacing unconfirmed incident tx)",
        seated.len()
    ));
    };

    // Attach live coord + scene channel pump so the caller keeps receiving stills, voice clips,
    // positions, and Q5 on-scene attestations throughout settlement (§11.5).
    n.active_channel = Some(crate::node::ActiveChannelPump {
        case_id: c.clone(),
        me: n.me(),
        caller_id: n.me(),
        seats: final_roster.seats.clone(),
        coord_key: Some(coord_key),
        scene_key: Some(case_key),
        rl: crate::scene::ChannelRateLimiter::default(),
        reg: crate::scene::UnitMemberRegistry::default(),
        resolved: crate::scene::ResolvedTracker::default(),
        alert_point: Some(latest_caller_pos),
        caller_trail: caller_trail.clone(),
        seen_hist: 0,
        sent_on_scene: false,
        sent_resolve: false,
        cancelled: false,
        initial_pos: None,
        last_pos_sent: None,
        last_pos_log: None,
        last_pos_rx_log: None,
    });
    n.pump_active_channel();

    // ------------------------------------------------ evidence, then wait for settlement
    let cancel_reason = cancelled_early.or_else(|| {
        flag("--cancel-after-seat").then(|| "test cancel after seat".to_string())
    });
    let was_cancelled = cancel_reason.is_some();
    if let Some(reason) = cancel_reason {
        let h = light
            .as_ref()
            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
            .unwrap_or_else(|| n.rpc.height());
        n.send_case(
            &c,
            &[],
            Msg::Cancel {
                case_id: c.clone(),
                at_height: h,
                reason: reason.clone(),
            },
            false,
        );
        n.log(&format!("CANCEL sent after seating ({reason}) at height {h}"));
    }
    // In non-app mode (automated regtest), upload simulated footage before settlement.
    // In interactive app mode (--ask-alert), keep `n.evidence_streamers` alive throughout the
    // emergency so ALL segments recorded until resolution/stop go into the single streamer and
    // are committed together once recording stops (never spawning a second orphaned streamer).
    if !flag("--ask-alert") && !was_cancelled && !crate::production() {
        upload_evidence(
            &mut n,
            &a,
            &archivists,
            num("--footage-kib", 512usize) * 1024,
            None,
        );
    }
    if let Some((coop_tx, _)) = maybe_coop_close(&mut n, &a, &final_roster, 0, &pot_k, true) {
        let coop_txid = coop_tx.compute_txid();
        if flag("--mine") {
            n.rpc.mine(1).ok();
        }
        let ok = if let Some(cl) = light.as_deref() {
            use crate::light_client::ChainSource;
            let deadline = Instant::now()
                + Duration::from_secs((cl.median_block_spacing_secs() * 3).max(60));
            while Instant::now() < deadline && cl.tx_height(&coop_txid).is_none() {
                let now_ts = std::time::SystemTime::now()
                    .duration_since(std::time::UNIX_EPOCH)
                    .unwrap_or_default()
                    .as_secs() as u32;
                let _ = cl.sync_once_at(
                    vec![coop_txid.to_string()],
                    vec![],
                    None,
                    0,
                    Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                    now_ts,
                );
                if cl.tx_height(&coop_txid).is_some() {
                    break;
                }
                let _ = n.wait(secs(crate::slow(2)), |_, _| None::<()>);
            }
            cl.tx_height(&coop_txid).is_some()
        } else {
            n.rpc.confirmations(&coop_txid) > 0
        };
        n.check(
            "case cooperatively closed by all parties with exact shares in one tx",
            ok,
            &coop_txid.to_string(),
        );
        return n.summary();
    }
    let Some(paid) = settle(&mut n, &a, &final_roster, &set, &view, true) else {
        return n.summary();
    };
    if flag("--ask-alert") {
        // Give RecordingService a brief drain window to flush its final segment on close, then
        // commit the Merkle root over ALL recorded segments and mark the case committed so
        // `drain_evidence_segments` never spawns a second orphaned streamer.
        n.pull(Duration::from_secs(2));
        n.evidence_committed.insert(c.clone());
        if let Some(streamer) = n.evidence_streamers.remove(&c) {
            let queued = streamer.queued_count();
            let sum = streamer.finish();
            if sum.total_chunks > 0 {
                let decl = format!("caller_merkle:{}:{}", sum.merkle_root, sum.total_chunks);
                n.check(
                    &format!(
                        "BCAEN live footage: {}/{} chunks uploaded from {} segment(s), merkle_root={}",
                        sum.blobs.len(),
                        sum.total_chunks,
                        sum.segments_uploaded,
                        crate::pre(&sum.merkle_root, 16)
                    ),
                    !sum.blobs.is_empty() && !sum.archivists.is_empty(),
                    &decl,
                );
                n.send_case(
                    &c,
                    &[],
                    Msg::Evidence {
                        case_id: c.clone(),
                        blobs: sum.blobs,
                        slice_roots: sum.slice_roots,
                        archivists: sum.archivists,
                        source_declaration: Some(decl),
                        unit_member_note_hash: None,
                        clips: sum.clips,
                        receipts: vec![],
                    },
                    true,
                );
            } else if queued > 0 {
                n.check(
                    &format!("BCAEN live footage ({queued} segment(s) queued, 0 chunks sealed)"),
                    false,
                    "footage kept on the device",
                );
            }
        }
    }
    if flag("--mine") {
        n.rpc.mine(1).ok();
    }
    let mut protected_children: Vec<(Pot, bitcoin::Txid)> = Vec::new();
    for (p, label) in &paid {
        if label == "protected distribution" {
            if let Some(parent) = set
                .payouts
                .iter()
                .find(|x| x.ending.pot == *p && x.ending.label == *label)
            {
                if let Some(child) = find_verified_protected_child(
                    &mut n,
                    &a,
                    &final_roster,
                    *p,
                    parent.tx.compute_txid(),
                    0,
                ) {
                    protected_children.push((*p, child.compute_txid()));
                }
            }
        }
    }
    // settled means: the incident confirmed, and a payout of every pot broadcast and confirmed
    let pots = set.pot_outpoints.iter().flatten().count();
    // light: ask the Core about the incident and every paid payout in ONE LightAsk (a few tries, a
    // block apart), not one ask per transaction: the Core's ask budget for a link is a burst of 4, so
    // per-transaction asks lost one to the limit and its check timed out (the "2 payouts confirmed")
    if let Some(cl) = light.as_deref() {
        use crate::light_client::ChainSource;
        let mut want: Vec<bitcoin::Txid> = vec![set.incident_txid];
        want.extend(
            set.payouts
                .iter()
                .filter(|x| paid.iter().any(|(p, l)| *p == x.ending.pot && *l == x.ending.label))
                .map(|x| x.tx.compute_txid()),
        );
        want.extend(protected_children.iter().map(|(_, txid)| *txid));
        // Wait up to three block intervals (at least 60 s) for the payouts to confirm: four 2 s tries
        // ended the check before the next block whenever a payout was broadcast late (2026-12-05 test:
        // the bounty went out 11 s before the check, with 20 s blocks, and was confirmed a block later).
        let deadline = Instant::now()
            + Duration::from_secs((cl.median_block_spacing_secs() * 3).max(60));
        while Instant::now() < deadline {
            let missing: Vec<String> =
                want.iter().filter(|t| cl.tx_height(t).is_none()).map(|t| t.to_string()).collect();
            if missing.is_empty() {
                break;
            }
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            let _ = cl.sync_once_at(
                missing,
                vec![],
                None,
                0,
                Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                now_ts,
            );
            if want.iter().all(|t| cl.tx_height(t).is_some()) {
                break;
            }
            let _ = n.wait(secs(crate::slow(2)), |_, _| None::<()>);
        }
    }
    let (confirmed, spent, child_checks) = {
        let is_confirmed = |txid: &bitcoin::Txid| -> bool {
            if let Some(cl) = light.as_deref() {
                use crate::light_client::ChainSource;
                cl.tx_height(txid).is_some()
            } else {
                n.rpc.confirmations(txid) > 0
            }
        };
        let confirmed = set
            .payouts
            .iter()
            .filter(|x| {
                paid.iter()
                    .any(|(p, l)| *p == x.ending.pot && *l == x.ending.label)
            })
            .filter(|x| is_confirmed(&x.tx.compute_txid()))
            .count();
        let spent = is_confirmed(&set.incident_txid) && confirmed == pots;
        let child_checks: Vec<(Pot, bool, String)> = paid
            .iter()
            .filter(|(_, label)| label == "protected distribution")
            .map(|(p, _)| {
                let child_txid = protected_children
                    .iter()
                    .find(|(cp, _)| cp == p)
                    .map(|(_, t)| *t);
                let child_ok = child_txid.is_some_and(|t| is_confirmed(&t));
                (
                    *p,
                    child_ok,
                    child_txid.map(|t| t.to_string()).unwrap_or_default(),
                )
            })
            .collect();
        (confirmed, spent, child_checks)
    };
    n.check(
        &format!(
            "all {pots} pots settled on chain by the attested outcome ({confirmed} payouts confirmed)"
        ),
        spent,
        &paid
            .iter()
            .map(|(p, l)| format!("{}: {l}", p.name()))
            .collect::<Vec<_>>()
            .join("; "),
    );
    for (p, child_ok, child_txid) in child_checks {
        n.check(
            &format!("{}: protected distribution child confirmed on chain", p.name()),
            child_ok,
            &child_txid,
        );
    }
    n.summary()
}

// =================================================================== responder

fn responder(mut n: Node) -> i32 {
    let secp = Secp256k1::new();
    n.subscribe("svc", vec![Filter::kinds(&[kind::ANNOUNCE]).recent(3600)]);
    let Some(view) = pool::discover(
        &mut n,
        &arg("--pool").unwrap_or("bitaid".into()),
        secs(num("--setup-wait", 3600u64)),
    ) else {
        n.check("oracle pool found and checked on the relays", false, "");
        return n.summary();
    };
    let okey = view.key_hex();
    let opid = view.pool_id();
    let archivists = n.all_services("archivist", num("--archivists", 1usize), secs(60));
    let light = init_responder_light(&n);
    n.light = light.clone();
    crate::pool_health::emit_for_node(&n, &view);
    // ------------------------------------------------ bond
    let tip_now = light
        .as_ref()
        .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
        .unwrap_or_else(|| n.rpc.height());
    let external_bond_mode = flag("--external-bond")
        || arg("--bond-outpoint").is_some()
        || arg("--bond-cold-key").is_some()
        || crate::config::var("BITAID_BOND_COLD_KEY")
            .ok()
            .is_some_and(|v| !v.trim().is_empty())
        || (crate::events::attached()
            && !flag("--fund-bond-from-rpc")
            && crate::config::var("BITAID_FUND_BOND_FROM_RPC").ok().as_deref() != Some("1"));

    let (bond_scoped, bond_cold_xo, bf, bond, bond_scoped_keys, bond_scoped_threshold) = if external_bond_mode {
        let who = name_of(&n);
        let secret_name = format!("bond_{who}");
        let home_dir = crate::config::var("HOME")
            .ok()
            .map(|h| std::path::PathBuf::from(h).join(".bitaid-home"))
            .unwrap_or_else(std::env::temp_dir);
        let fallback_path = home_dir.join(format!("bond_{who}.json")).to_string_lossy().to_string();

        let desc = match crate::external_bond::ExternalBondDescriptor::load(&secret_name, &fallback_path) {
            Ok(Some(d)) => d,
            Ok(None) => {
                let sc = random_scalar();
                let sc_xo = xo(&sc);
                // The cold key must be the user's own wallet key (their fallback and withdrawal path).
                let cold_arg = arg("--bond-cold-key").or_else(|| crate::config::var("BITAID_BOND_COLD_KEY").ok());
                let cold_hex = match cold_arg {
                    Some(ck) => match wire::xonly(ck.trim()) {
                        Some(x) => x.to_string(),
                        None => {
                            n.check("bond descriptor", false, "invalid --bond-cold-key (expected 64-hex x-only pubkey)");
                            return n.summary();
                        }
                    },
                    None if n.rpc.network() == bitcoin::Network::Bitcoin => {
                        n.check(
                            "bond descriptor",
                            false,
                            "no cold key: set --bond-cold-key to a key from your own wallet (refused on mainnet)",
                        );
                        return n.summary();
                    }
                    None => {
                        // Test chains only: a stand-in cold key, kept with the scoped key in the
                        // reclaim ledger so `--role reclaim` can still take the bond back.
                        let cold_sc = random_scalar();
                        keep_keys("bond", &who, &sc, &cold_sc, &okey, tip_now + fallback_blocks());
                        n.log("bond: no --bond-cold-key; test-chain stand-in cold key kept for reclaim");
                        xo(&cold_sc).to_string()
                    }
                };
                let home_arg = arg("--bond-home-key")
                    .or_else(|| crate::config::var("BITAID_BOND_HOME_KEY").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let (scoped_keys, scoped_threshold) = match home_arg {
                    Some(hk) => {
                        let Some(home_xo) = wire::xonly(&hk) else {
                            n.check("bond descriptor", false, "invalid --bond-home-key (expected 64-hex x-only pubkey)");
                            return n.summary();
                        };
                        if home_xo == sc_xo {
                            n.check("bond descriptor", false, "--bond-home-key must differ from phone bond scoped key");
                            return n.summary();
                        }
                        (vec![sc_xo.to_string(), home_xo.to_string()], 2)
                    }
                    None => (vec![sc_xo.to_string()], 1),
                };
                let raw_cold_origin = arg("--bond-cold-origin")
                    .or_else(|| crate::config::var("BITAID_BOND_COLD_ORIGIN").ok())
                    .map(|s| s.trim().to_string())
                    .filter(|s| !s.is_empty());
                let cold_origin = match raw_cold_origin {
                    Some(orig) => {
                        if let Err(e) = crate::withdraw::parse_key_origin(&orig) {
                            n.check(
                                "bond descriptor",
                                false,
                                &format!("invalid --bond-cold-origin: {e}"),
                            );
                            return n.summary();
                        }
                        let inner = orig
                            .strip_prefix('[')
                            .and_then(|x| x.strip_suffix(']'))
                            .unwrap_or(&orig)
                            .trim();
                        Some(format!("[{inner}]"))
                    }
                    None => None,
                };
                let created = crate::external_bond::ExternalBondDescriptor {
                    scoped_keys,
                    scoped_threshold,
                    cold_key: cold_hex,
                    oracle_key: wire::xonly(&okey).map(|x| x.to_string()).unwrap_or_else(|| okey.clone()),
                    fallback_height: tip_now + fallback_blocks(),
                    sats: amt("--bond", RESPONDER_BOND),
                    scoped_secret_hex: Some(hex::encode(sc.serialize())),
                    cold_origin,
                };
                if let Err(e) = created.save(&secret_name, &fallback_path) {
                    n.check("bond descriptor", false, &format!("save failed: {e}"));
                    return n.summary();
                }
                created
            }
            Err(e) => {
                n.check("bond descriptor", false, &e);
                return n.summary();
            }
        };

        let bond_scoped = match desc.scoped_secret_hex.as_deref().and_then(scalar_from) {
            Some(s) => s,
            None => {
                n.check("bond descriptor", false, "missing scoped_secret_hex in persisted bond descriptor");
                return n.summary();
            }
        };
        let bond_cold_xo = match wire::xonly(&desc.cold_key) {
            Some(x) => x,
            None => {
                n.check("bond descriptor", false, "invalid cold_key in persisted bond descriptor");
                return n.summary();
            }
        };
        let bf = desc.fallback_height;
        let net = n.rpc.network();
        let bond_addr = match desc.address(net) {
            Ok(a) => a.to_string(),
            Err(e) => {
                n.check("bond descriptor", false, &e);
                return n.summary();
            }
        };
        let fb_desc = desc.public_fallback_descriptor();
        // Publish public watch-only contract metadata (never scoped_secret_hex) for Home Node dashboard
        if let Ok(home_env) = crate::config::var("HOME") {
            let hd = std::path::PathBuf::from(home_env).join(".bitaid-home");
            if hd.is_dir() {
                let pub_meta = serde_json::json!({
                    "address": bond_addr,
                    "p_cold": desc.cold_key,
                    "cold_origin": desc.cold_origin,
                    "scoped_keys": desc.scoped_keys,
                    "scoped_threshold": desc.scoped_threshold,
                    "p_oracle": desc.oracle_key,
                    "fallback_height": bf,
                    "fallback_descriptor": fb_desc,
                    "sats": desc.sats,
                });
                let _ = std::fs::write(hd.join("bond_external.json"), pub_meta.to_string());
            }
        }

        let explicit_op: Option<OutPoint> = arg("--bond-outpoint").and_then(|s| s.parse().ok());
        let mut emitted_wait = false;
        let wait_started = Instant::now();
        let op = loop {
            if crate::commands::pending(|c| matches!(c, crate::commands::Command::OffDuty)) {
                n.log("OffDuty requested while awaiting external bond funding");
                return 0;
            }
            let found = if let Some(ref ex_op) = explicit_op {
                let res = match light.as_ref() {
                    Some(cl) => desc.verify_outpoint_light(cl.as_ref(), ex_op),
                    None => desc.verify_outpoint(&n.rpc, ex_op),
                };
                res.ok().map(|_| *ex_op)
            } else {
                n.rpc.find_utxo_by_address(&bond_addr, desc.sats).ok().flatten().map(|(op, _)| op)
            };
            if let Some(op) = found {
                break op;
            }
            if !emitted_wait {
                emitted_wait = true;
                n.log(&format!("awaiting external Taproot bond funding at {bond_addr} ({} sats, fallback #{bf})", desc.sats));
                crate::events::emit(crate::events::Event::BondNeedsFunding {
                    node: n.name.clone(),
                    address: bond_addr.clone(),
                    sats: desc.sats,
                    fallback_height: bf,
                    fallback_descriptor: fb_desc.clone(),
                });
            }
            // Poll every 3 s for the first minute (fast regtest UX), then back off to 30 s so
            // `scantxoutset` doesn't churn signet/mainnet bitcoind.
            let poll_ticks = if wait_started.elapsed() < Duration::from_secs(60) {
                12
            } else {
                120
            };
            for _ in 0..poll_ticks {
                if crate::commands::pending(|c| matches!(c, crate::commands::Command::OffDuty)) {
                    return 0;
                }
                n.pull(Duration::from_millis(250));
            }
        };
        (
            bond_scoped,
            bond_cold_xo,
            bf,
            op,
            desc.scoped_keys.clone(),
            desc.scoped_threshold.clamp(1, desc.scoped_keys.len().max(1)) as u8,
        )
    } else {
        let (bond_scoped, bond_cold) = (random_scalar(), random_scalar());
        let bf = tip_now + fallback_blocks();
        keep_keys("bond", &name_of(&n), &bond_scoped, &bond_cold, &okey, bf);
        let btree = outputs::bond(
            &secp,
            &xo(&bond_scoped),
            &xo(&bond_cold),
            &wire::xonly(&okey).unwrap(),
            bf,
        );
        // Fund the bond off the message thread so Tor wallet RPC latency never stalls incoming events.
        let bond = {
            let rpc = n.rpc.clone();
            let spk = btree.script_pubkey();
            let bond_amt = amt("--bond", RESPONDER_BOND);
            let (tx_f, rx_f) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let _ = tx_f.send(rpc.fund(&spk, bond_amt));
            });
            let res = loop {
                match rx_f.try_recv() {
                    Ok(r) => break r,
                    Err(std::sync::mpsc::TryRecvError::Empty) => {
                        n.pull(Duration::from_millis(250));
                    }
                    Err(std::sync::mpsc::TryRecvError::Disconnected) => {
                        break Err("bond funding thread exited unexpectedly".into());
                    }
                }
            };
            match res {
                Ok(op) => op,
                Err(e) => {
                    n.check("bond posted", false, &e);
                    return n.summary();
                }
            }
        };
        if flag("--mine") {
            n.rpc.mine(1).ok();
        }
        (
            bond_scoped,
            xo(&bond_cold),
            bf,
            bond,
            vec![hex::encode(xo(&bond_scoped).serialize())],
            1u8,
        )
    };
    let wire_bond_scoped_keys = if bond_scoped_keys.len() > 1 {
        bond_scoped_keys.clone()
    } else {
        vec![]
    };
    let wire_bond_scoped_threshold = if bond_scoped_keys.len() > 1 {
        Some(bond_scoped_threshold)
    } else {
        None
    };
    // ------------------------------------------------ listen to my cell and its neighbours
    let (mut lat, mut lon) = (num("--lat", 13.6929f64), num("--lon", -89.2182f64));
    // Fail closed: starting --lat/--lon has unknown age and accuracy unless explicitly passed via
    // --pos-at / --pos-accuracy-m or updated by a live Command::Position from the app.
    let mut pos_accuracy_m = arg("--pos-accuracy-m")
        .and_then(|v| v.parse::<f64>().ok())
        .filter(|v| v.is_finite() && *v >= 0.0)
        .unwrap_or(f64::INFINITY);
    let now_epoch = || {
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_secs()
    };
    let mut pos_at_secs = num("--pos-at", 0u64);
    let mut pos_stationary_since_fix = false;
    let mut max_distance_m = num("--max-distance-m", 0u64);
    let reach_m = num(
        "--reach-m",
        if max_distance_m > 0 { max_distance_m } else { 1_500u64 },
    );
    let (mut home, mut cells) = reach_cells(lat, lon, reach_m);
    let reg_cid = arb::registry_case();
    n.subscribe_history(
        "registry",
        vec![Filter::kinds(&[kind::CASE])
            .tag('c', std::slice::from_ref(&reg_cid))
            .recent(86_400)],
    );
    n.subscribe(
        "alerts",
        vec![Filter::kinds(&[kind::ALERT]).tag('g', &cells)],
    );
    n.log(&format!(
        "bond {} posted; listening on {} cells (reach {} m, res {}) around {home}",
        &bond.to_string()[..12],
        cells.len(),
        reach_m,
        u8::from(home.resolution()),
    ));
    crate::events::emit(crate::events::Event::Listening { node: n.name.clone(), home: home.to_string(), cells: cells.len() });
    let local_twofa_kp = arg("--twofa-key-file").as_deref().and_then(load_secret_keypair_file);
    let mut flag_twofa_key = parse_flag_twofa_key();
    let mut min_deposit = num("--min-deposit", 0u64);
    let mut min_reward = num("--min-reward", 0u64);
    let mut min_bounty = num("--min-bounty", 1u64);
    let my_packages = parse_package_list(&arg("--packages").unwrap_or_default());
    let mut auto_accept = flag("--auto-accept");
    let twofa_enrolled_now = enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref()).is_some();
    if twofa_enrolled_now && auto_accept {
        auto_accept = false;
        n.log("auto-accept disabled: 2FA key enrolled (tap required per acceptance)");
    }
    let effective_auto = auto_accept && max_distance_m > 0 && !twofa_enrolled_now;
    if effective_auto {
        n.log(&format!(
            "auto-accept: on, max {max_distance_m} m (min deposit {min_deposit}, reward {min_reward}, bounty {min_bounty} sats)"
        ));
    } else if auto_accept {
        n.log("auto-accept: off (max distance is 0 m)");
    } else {
        n.log("auto-accept: off");
    }
    crate::events::emit(crate::events::Event::AutoAcceptPolicy {
        node: n.name.clone(),
        enabled: effective_auto,
        max_distance_m,
    });
    let delay = num("--accept-delay-ms", 0u64);
    let me = n.me();
    let listen_until = Instant::now() + secs(num("--exit-after", 600u64));
    let mut last_sub_center = (lat, lon);
    let mut last_sub_at = Instant::now();
    let mut passed_alerts: u32 = 0;
    let (a, alert_raw, sealed_point, loc_detail, confirm_after_ask) = loop {
        // Process any queued 2FA enrolment/removal commands from the app.
        while let Some(cmd) = crate::commands::take(Duration::ZERO, |x| {
            matches!(
                x,
                crate::commands::Command::EnrolTwoFa { .. }
                    | crate::commands::Command::RemoveTwoFa { .. }
            )
        }) {
            match cmd {
                crate::commands::Command::EnrolTwoFa {
                    scheme,
                    twofa_pubkey,
                    credential_id,
                    rp_id,
                    derivation_path,
                    proof,
                    cold_key,
                } => {
                    let id_xo = n.keys.x_only_public_key().0;
                    if let Some(key) = crate::twofa::TwoFaKey::from_wire(
                        &scheme,
                        &twofa_pubkey,
                        credential_id.as_deref(),
                        rp_id.as_deref(),
                        derivation_path.as_deref(),
                    ) {
                        let ck = cold_key.as_deref().and_then(wire::xonly);
                        let same_as_id = matches!(key, crate::twofa::TwoFaKey::Bip340(pk) if pk == id_xo)
                            || matches!(
                                key,
                                crate::twofa::TwoFaKey::BtcMessage {
                                    target: crate::twofa::BtcMessageTarget::CompressedPubkey(pk),
                                    ..
                                } if pk.x_only_public_key().0 == id_xo
                            );
                        if !same_as_id && crate::twofa::verify_enrol_proof(&id_xo, &key, ck.as_ref(), &proof) {
                            let canonical_scheme = key.scheme().as_str().to_string();
                            n.send_case(
                                &reg_cid,
                                &[],
                                Msg::TwoFaEnrol {
                                    case_id: reg_cid.clone(),
                                    scheme: canonical_scheme,
                                    twofa_pubkey: twofa_pubkey.clone(),
                                    credential_id,
                                    rp_id,
                                    derivation_path,
                                    proof,
                                    cold_key,
                                },
                                false,
                            );
                            flag_twofa_key = Some(key);
                            if auto_accept {
                                auto_accept = false;
                                crate::events::emit(crate::events::Event::AutoAcceptPolicy {
                                    node: n.name.clone(),
                                    enabled: false,
                                    max_distance_m: 0,
                                });
                            }
                            n.log(&format!("2FA enrolment published for key {}", crate::pre(&twofa_pubkey, 12)));
                        } else {
                            n.log("2FA enrolment refused: proof or key invalid");
                        }
                    } else {
                        n.log("2FA enrolment refused: invalid scheme or key");
                    }
                }
                crate::commands::Command::RemoveTwoFa {
                    new_scheme,
                    new_twofa_pubkey,
                    new_credential_id,
                    new_rp_id,
                    new_derivation_path,
                    enrol_height,
                    auth,
                    new_proof,
                } => {
                    let cur = crate::twofa::active_key_at(&n.history, &n.me(), u32::MAX);
                    let eh = if enrol_height > 0 {
                        enrol_height
                    } else {
                        cur.as_ref().map(|x| x.enrol_height).unwrap_or(0)
                    };
                    let parsed_new = new_twofa_pubkey.as_deref().and_then(|pk| {
                        let sc = new_scheme
                            .as_deref()
                            .or_else(|| cur.as_ref().map(|c| c.scheme.as_str()))
                            .unwrap_or("bip340");
                        crate::twofa::TwoFaKey::from_wire(
                            sc,
                            pk,
                            new_credential_id.as_deref(),
                            new_rp_id.as_deref(),
                            new_derivation_path.as_deref(),
                        )
                    });
                    n.send_case(
                        &reg_cid,
                        &[],
                        Msg::TwoFaRemove {
                            case_id: reg_cid.clone(),
                            new_scheme,
                            new_twofa_pubkey: new_twofa_pubkey.clone(),
                            new_credential_id,
                            new_rp_id,
                            new_derivation_path,
                            enrol_height: eh,
                            auth,
                            new_proof,
                        },
                        false,
                    );
                    flag_twofa_key = parsed_new;
                    n.log("2FA removal/replacement message published");
                }
                _ => {}
            }
        }
        // If anchored registry history newly shows an active 2FA key, enforce auto_accept = false.
        if enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref()).is_some()
            && auto_accept
        {
            auto_accept = false;
            n.log("auto-accept disabled: 2FA key enrolled (tap required per acceptance)");
            crate::events::emit(crate::events::Event::AutoAcceptPolicy {
                node: n.name.clone(),
                enabled: false,
                max_distance_m: 0,
            });
        }
        // Apply any live auto-accept policy updates from Settings while on duty.
        while let Some(crate::commands::Command::SetAutoAccept {
            enabled,
            max_distance_m: md,
            min_deposit: dep,
            min_reward: rew,
            min_bounty: bnt,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::SetAutoAccept { .. })
        }) {
            let twofa_on = enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref()).is_some();
            auto_accept = enabled && !twofa_on;
            max_distance_m = md;
            min_deposit = dep;
            min_reward = rew;
            min_bounty = bnt;
            let eff = auto_accept && max_distance_m > 0;
            if twofa_on && enabled {
                n.log("auto-accept ignored: 2FA key enrolled (tap required per acceptance)");
            } else if eff {
                n.log(&format!(
                    "auto-accept updated live: on, max {max_distance_m} m (min deposit {min_deposit}, reward {min_reward}, bounty {min_bounty} sats)"
                ));
            } else {
                n.log("auto-accept updated live: off");
            }
            crate::events::emit(crate::events::Event::AutoAcceptPolicy {
                node: n.name.clone(),
                enabled: eff,
                max_distance_m: if eff { max_distance_m } else { 0 },
            });
        }
        // Drain any live position updates from the app and re-centre cells if we moved a cell+.
        while let Some(crate::commands::Command::Position {
            lat: nlat,
            lon: nlon,
            accuracy_m,
            at,
            stationary_since_fix: st,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::Position { .. })
        }) {
            if nlat.is_finite()
                && nlon.is_finite()
                && (-90.0..=90.0).contains(&nlat)
                && (-180.0..=180.0).contains(&nlon)
                && accuracy_m.is_finite()
                && accuracy_m >= 0.0
            {
                lat = nlat;
                lon = nlon;
                pos_accuracy_m = accuracy_m as f64;
                pos_at_secs = at;
                pos_stationary_since_fix = st;
                // Re-centre alert cells only on a real move (> 200 m and > accuracy) and at most
                // once every 2 min, preventing subscription jitter on stationary ±100 m fixes.
                let moved_m = crate::scene::haversine_m(
                    lat,
                    lon,
                    last_sub_center.0,
                    last_sub_center.1,
                );
                let move_threshold = 200.0_f64.max(pos_accuracy_m);
                if moved_m > move_threshold && last_sub_at.elapsed() >= Duration::from_secs(120) {
                    let (new_home, new_cells) = reach_cells(lat, lon, reach_m);
                    last_sub_center = (lat, lon);
                    last_sub_at = Instant::now();
                    if new_cells != cells {
                        home = new_home;
                        cells = new_cells;
                        n.subscribe(
                            "alerts",
                            vec![Filter::kinds(&[kind::ALERT]).tag('g', &cells)],
                        );
                        n.log(&format!("moved ({moved_m:.0} m); alert subscription now {} cells around {home}", cells.len()));
                        crate::events::emit(crate::events::Event::ListeningCells {
                            node: n.name.clone(),
                            home: home.to_string(),
                            cells: cells.len(),
                        });
                    }
                }
            }
        }
        // off duty (the app): stop listening; nothing accepted yet, so nothing is left open
        if crate::commands::take(Duration::ZERO, |x| matches!(x, crate::commands::Command::OffDuty)).is_some() {
            n.log("off duty");
            return n.summary();
        }
        let slice = Duration::from_secs(5).min(listen_until.saturating_duration_since(Instant::now()));
        let Some((env, alert_raw, got, alert_sent_ms)) = n.wait(slice, |env, ev| {
            if let Msg::Alert { sent_ms, .. } = &env.msg {
                let ts_ms = if *sent_ms > 0 {
                    *sent_ms as u128
                } else {
                    (ev.created_at as u128) * 1000
                };
                Some((
                    env.clone(),
                    wire::unb64(&ev.content).unwrap_or_default(),
                    crate::gossip::arrived(&ev.id).unwrap_or_else(Instant::now),
                    ts_ms,
                ))
            } else {
                None
            }
        }) else {
            if Instant::now() < listen_until {
                continue;
            }
            if passed_alerts > 0 {
                n.check(
                    "an alert arrived in my cells",
                    true,
                    &format!("passed on {passed_alerts} alert(s)"),
                );
            } else {
                n.check("an alert arrived in my cells", false, "");
            }
            return n.summary();
        };
        let rx_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap_or_default()
            .as_millis();
        n.log(&format!(
            "alert received at {rx_ms} (sent {alert_sent_ms}, Δ {} ms)",
            rx_ms.saturating_sub(alert_sent_ms)
        ));
        // Pick up any position update that arrived while waiting for the alert.
        while let Some(crate::commands::Command::Position {
            lat: nlat,
            lon: nlon,
            accuracy_m,
            at,
            stationary_since_fix: st,
        }) = crate::commands::take(Duration::ZERO, |x| {
            matches!(x, crate::commands::Command::Position { .. })
        }) {
            if nlat.is_finite()
                && nlon.is_finite()
                && (-90.0..=90.0).contains(&nlat)
                && (-180.0..=180.0).contains(&nlon)
                && accuracy_m.is_finite()
                && accuracy_m >= 0.0
            {
                lat = nlat;
                lon = nlon;
                pos_accuracy_m = accuracy_m as f64;
                pos_at_secs = at;
                pos_stationary_since_fix = st;
            }
        }
        let t_check = Instant::now();
        let checked = match &light {
            Some(cl) => Alerted::check(&env.sender, &env.msg, light_chain_view(cl), &opid),
            None => Alerted::check(&env.sender, &env.msg, chain_view(&n.rpc), &opid),
        };
        let cur_h = light
            .as_ref()
            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
            .unwrap_or_else(|| n.rpc.height());
        match checked {
            Ok(a) if a.fallback_height < cur_h + funding_margin() => {
                n.log("alert whose funding fallback is too near; ignored")
            }
            // beyond my reach: the subscribed cells overshoot the reach circle a little, and the
            // alert's own (finest) cell says how far it is to within a cell, before any location is
            // asked for; like a bounty under my minimum, it is dropped quietly
            Ok(a) if beyond_reach_m(lat, lon, pos_accuracy_m, reach_m, &a.cell).is_some() => {
                let d = beyond_reach_m(lat, lon, pos_accuracy_m, reach_m, &a.cell).unwrap_or(0.0);
                n.log(&format!("alert beyond my reach ({:.0} m to its cell, reach {reach_m} m); ignored", d))
            }
            Ok(a) if a.template.pots[2] >= min_bounty
                && amt("--bond", RESPONDER_BOND) < case::exposure_bond(&a, crate::sats(BOND_FLOOR)) =>
            {
                n.log("alert above what my bond backs (twice the reward and bounty); ignored")
            }
            Ok(a) if a.template.service_offer.as_ref().is_some_and(|o| {
                !my_packages.is_empty()
                    && !flag("--force-accept")
                    && !o.packages.iter().any(|p| p.split_bps > 0 && my_packages.contains(&p.code))
            }) => {
                n.log(&format!(
                    "alert {}: offers no SP1 package I cover; ignored",
                    crate::pre(&a.case_hex, 8)
                ))
            }
            Ok(a) if a.template.pots[2] >= min_bounty => {
                // Drop replayed alerts for cases already closed/cancelled or past their expiry
                // window so restarting the responder role never rings again for a finished case.
                let already_closed = n.is_case_cancelled(&a.case_hex)
                    || n.history.iter().any(|e| {
                        e.msg.case_id() == Some(a.case_hex.as_str())
                            && matches!(e.msg, Msg::Resolve { .. } | Msg::Cancel { .. })
                    });
                let max_age_ms = ((a.template.joining_window as u128)
                    .max(HUMAN_PROMPT_SECS as u128)
                    + 120)
                    * 1000;
                let alert_age_ms = rx_ms.saturating_sub(alert_sent_ms);
                if already_closed || (flag("--ask-accept") && alert_age_ms > max_age_ms) {
                    n.log(&format!(
                        "alert {} already closed or expired (age {} ms); ignored",
                        crate::pre(&a.case_hex, 8),
                        alert_age_ms
                    ));
                    continue;
                }
                n.log(&format!(
                    "alert {} in cell {} arrived and checked in {:.2} s",
                    crate::pre(&a.case_hex, 8),
                    a.cell,
                    t_check.elapsed().as_secs_f64()
                ));
                // Wake high-rate GPS immediately in both manual and auto-accept modes so any
                // waiting fresh fix arrives during or shortly after the Place round-trip.
                crate::events::emit(crate::events::Event::AlertIncoming {
                    node: n.name.clone(),
                    case: a.case_hex.clone(),
                });
                // Speed first (Batch J): emit the approximate prompt IMMEDIATELY in manual mode
                // OR when auto-accept is already guaranteed to fail before Place (distrusted Core,
                // pots below minimums, poor accuracy, or cell edge beyond max_distance_m).
                let mut early_prompted = false;
                let distrusted_early = light.as_ref().is_some_and(|cl| cl.is_distrusted());
                let auto_impossible_pre_place = auto_accept
                    && (distrusted_early
                        || max_distance_m == 0
                        || !pos_accuracy_m.is_finite()
                        || pos_accuracy_m < 0.0
                        || pos_accuracy_m > AUTO_ACCEPT_MAX_ACCURACY_M
                        || a.template.pots[0] < min_deposit
                        || a.template.pots[1] < min_reward
                        || a.template.pots[2] < min_bounty
                        || min_distance_to_cell_m(lat, lon, &a.cell)
                            .is_some_and(|d| d + pos_accuracy_m > max_distance_m as f64));
                if flag("--ask-accept") && (!auto_accept || auto_impossible_pre_place) {
                    let pos_age_early = position_age_secs(now_epoch(), pos_at_secs);
                    let acc_pad_early = if pos_accuracy_m.is_finite() { pos_accuracy_m } else { 0.0 };
                    let approx_dist_m = min_distance_to_cell_m(lat, lon, &a.cell)
                        .map(|d| (d + acc_pad_early).round() as u32);
                    let prompt_secs_early = (a.template.joining_window as u64).max(HUMAN_PROMPT_SECS);
                    let window_early = Duration::from_secs(prompt_secs_early).saturating_sub(got.elapsed());
                    if !window_early.is_zero() {
                        crate::events::emit(crate::events::Event::Alert {
                            node: n.name.clone(),
                            case: a.case_hex.clone(),
                            cell: a.cell.clone(),
                            deposit: a.template.pots[0],
                            reward: a.template.pots[1],
                            bounty: a.template.pots[2],
                            intervener_pct: a.template.intervener_pct,
                            distance_m: approx_dist_m,
                            position_age_secs: pos_age_early,
                            my_lat: Some(lat),
                            my_lon: Some(lon),
                            target_lat: None,
                            target_lon: None,
                            window_secs: window_early.as_secs(),
                        });
                        early_prompted = true;
                    }
                }
                // Location on request (§14.1): ask the caller for the sealed coordinates before
                // deciding, committing to nothing. Verify against the alert's commitment and cell.
                let req_t = Instant::now();
                let mut sealed_point: Option<(f64, f64)> = None;
                let mut loc_detail = String::new();
                if !a.place.is_empty() {
                    let cid = a.case_hex.clone();
                    n.subscribe(
                        "case",
                        vec![Filter::kinds(&[kind::CASE]).tag('c', std::slice::from_ref(&cid))],
                    );
                    n.place_expect.insert(cid.clone(), (a.caller.clone(), a.place.clone()));
                    let loc_req = Msg::LocationRequest {
                        case_id: cid.clone(),
                        bond: bond.to_string(),
                        bond_scoped: hex::encode(xo(&bond_scoped).serialize()),
                        bond_cold: hex::encode(bond_cold_xo.serialize()),
                        bond_fallback: bf,
                        bond_scoped_keys: wire_bond_scoped_keys.clone(),
                        bond_scoped_threshold: wire_bond_scoped_threshold,
                    };
                    n.send_case(&cid, std::slice::from_ref(&a.caller), loc_req.clone(), false);
                    n.log(&format!("LOCATION_REQUEST sent for {}", crate::pre(&cid, 8)));
                    let loc_wait = Duration::from_secs(a.template.joining_window as u64)
                        .saturating_sub(got.elapsed())
                        .min(secs(30));
                    let loc_until = Instant::now() + loc_wait;
                    let from_caller = |n: &Node| {
                        n.places
                            .get(&cid)
                            .and_then(|v| v.iter().find(|p| p.0 == a.caller))
                            .map(|p| (p.1.clone(), p.2))
                    };
                    // ask again every few seconds while no answer: a caller whose chain view cannot see
                    // a bond still in the mempool (a light caller sees only what is in a block) refuses
                    // until it confirms, and sealing is once per bond, so a repeat costs it nothing
                    let mut last_ask = Instant::now();
                    while from_caller(&n).is_none() && Instant::now() < loc_until {
                        n.pull(Duration::from_millis(100));
                        if last_ask.elapsed() >= secs(crate::slow(3)) && from_caller(&n).is_none() {
                            n.send_case(&cid, std::slice::from_ref(&a.caller), loc_req.clone(), false);
                            last_ask = Instant::now();
                        }
                    }
                    let place_sealed = from_caller(&n).map(|p| p.0);
                    let place_at = from_caller(&n).map(|p| p.1.saturating_duration_since(req_t));
                    let opened = place_sealed.and_then(|sealed| {
                        let pt = wire::unseal(
                            &n.keys,
                            &wire::xonly(&a.caller)?,
                            format!("{cid}/place").as_bytes(),
                            &hex::decode(sealed).ok()?,
                        )?;
                        let v: serde_json::Value = serde_json::from_slice(&pt).ok()?;
                        let (la, lo) = (
                            v["lat"].as_str()?.parse::<f64>().ok()?,
                            v["lon"].as_str()?.parse::<f64>().ok()?,
                        );
                        Some((la, lo, v["salt"].as_str()?.to_string()))
                    });
                    let loc_ok = opened.as_ref().is_some_and(|(la, lo, salt)| {
                        let in_cell = h3o::CellIndex::from_str(&a.cell).ok().is_some_and(|ac| {
                            h3o::LatLng::new(*la, *lo)
                                .ok()
                                .is_some_and(|ll| ll.to_cell(ac.resolution()) == ac)
                        });
                        case::place_commitment(&cid, *la, *lo, salt) == a.place && in_cell
                    });
                    if let Some((la, lo, _)) = opened.filter(|_| loc_ok) {
                        sealed_point = Some((la, lo));
                        let true_d = metres(lat, lon, la, lo);
                        loc_detail = format!(
                            "{true_d:.0} m from here{}",
                            place_at
                                .map(|d| format!(", {:.1} s after asking", d.as_secs_f64()))
                                .unwrap_or_default()
                        ) + &n
                            .places_read
                            .get(&cid)
                            .map(|t| {
                                format!(
                                    " (read by this node {:.1} s after asking)",
                                    t.saturating_duration_since(req_t).as_secs_f64()
                                )
                            })
                            .unwrap_or_default();
                        n.log(&format!(
                            "exact location verified for {}: {loc_detail}",
                            crate::pre(&cid, 8)
                        ));
                    } else {
                        n.log(&format!(
                            "alert {}: exact location missing or failed commitment check; passing",
                            crate::pre(&cid, 8)
                        ));
                        if early_prompted {
                            crate::events::emit(crate::events::Event::AlertWithdrawn {
                                node: n.name.clone(),
                                case: cid.clone(),
                            });
                        }
                        continue;
                    }
                }
                // Drain any fresh Command::Position that arrived during the Place round trip.
                while let Some(crate::commands::Command::Position {
                    lat: nlat,
                    lon: nlon,
                    accuracy_m,
                    at,
                    stationary_since_fix: st,
                }) = crate::commands::take(Duration::ZERO, |x| {
                    matches!(x, crate::commands::Command::Position { .. })
                }) {
                    if nlat.is_finite()
                        && nlon.is_finite()
                        && (-90.0..=90.0).contains(&nlat)
                        && (-180.0..=180.0).contains(&nlon)
                        && accuracy_m.is_finite()
                        && accuracy_m >= 0.0
                    {
                        lat = nlat;
                        lon = nlon;
                        pos_accuracy_m = accuracy_m as f64;
                        pos_at_secs = at;
                        pos_stationary_since_fix = st;
                    }
                }
                let mut pos_age = position_age_secs(now_epoch(), pos_at_secs);
                if auto_accept {
                    // Check OffDuty one last time before auto-accepting.
                    if crate::commands::take(Duration::ZERO, |x| matches!(x, crate::commands::Command::OffDuty)).is_some() {
                        n.log("off duty");
                        return n.summary();
                    }
                    let distrusted = light.as_ref().is_some_and(|cl| cl.is_distrusted());
                    let mut aa_res = evaluate_auto_accept(
                        true,
                        distrusted,
                        lat,
                        lon,
                        pos_accuracy_m,
                        pos_age,
                        pos_stationary_since_fix,
                        sealed_point,
                        max_distance_m,
                        a.template.pots,
                        min_deposit,
                        min_reward,
                        min_bounty,
                    );
                    // If auto-accept failed only because the fix age is stale/unknown while
                    // high-rate GPS is waking from AlertIncoming, wait up to 8 s for a fresh fix.
                    let only_age_failed = aa_res.is_err()
                        && (!pos_stationary_since_fix
                            || pos_age.is_none_or(|age| age > AUTO_ACCEPT_MAX_STATIONARY_AGE_SECS))
                        && pos_age.is_none_or(|age| age > AUTO_ACCEPT_MAX_POS_AGE_SECS)
                        && evaluate_auto_accept(
                            true,
                            distrusted,
                            lat,
                            lon,
                            pos_accuracy_m,
                            Some(0),
                            true,
                            sealed_point,
                            max_distance_m,
                            a.template.pots,
                            min_deposit,
                            min_reward,
                            min_bounty,
                        )
                        .is_ok();
                    if only_age_failed {
                        let prompt_secs = (a.template.joining_window as u64).max(HUMAN_PROMPT_SECS);
                        let rem = Duration::from_secs(prompt_secs).saturating_sub(got.elapsed());
                        let wait_cap = Duration::from_secs(8).min(rem.saturating_sub(Duration::from_secs(2)));
                        let wait_until = Instant::now() + wait_cap;
                        while Instant::now() < wait_until && aa_res.is_err() {
                            if crate::commands::take(Duration::ZERO, |x| matches!(x, crate::commands::Command::OffDuty)).is_some() {
                                n.log("off duty");
                                return n.summary();
                            }
                            let slice = Duration::from_millis(250).min(wait_until.saturating_duration_since(Instant::now()));
                            if slice.is_zero() {
                                break;
                            }
                            if let Some(crate::commands::Command::Position {
                                lat: nlat,
                                lon: nlon,
                                accuracy_m,
                                at,
                                stationary_since_fix: st,
                            }) = crate::commands::take(slice, |x| {
                                matches!(x, crate::commands::Command::Position { .. })
                            }) {
                                if nlat.is_finite()
                                    && nlon.is_finite()
                                    && (-90.0..=90.0).contains(&nlat)
                                    && (-180.0..=180.0).contains(&nlon)
                                    && accuracy_m.is_finite()
                                    && accuracy_m >= 0.0
                                {
                                    lat = nlat;
                                    lon = nlon;
                                    pos_accuracy_m = accuracy_m as f64;
                                    pos_at_secs = at;
                                    pos_stationary_since_fix = st;
                                    pos_age = position_age_secs(now_epoch(), pos_at_secs);
                                    aa_res = evaluate_auto_accept(
                                        true,
                                        distrusted,
                                        lat,
                                        lon,
                                        pos_accuracy_m,
                                        pos_age,
                                        pos_stationary_since_fix,
                                        sealed_point,
                                        max_distance_m,
                                        a.template.pots,
                                        min_deposit,
                                        min_reward,
                                        min_bounty,
                                    );
                                }
                            }
                        }
                    }
                    match aa_res {
                        Ok(dist_m) => {
                            let max_d = dist_m.round() as u32;
                            n.log(&format!(
                                "alert {} auto-accepted (true distance {max_d} m <= {max_distance_m} m)",
                                crate::pre(&a.case_hex, 8),
                            ));
                            crate::events::emit(crate::events::Event::AutoAccepted {
                                node: n.name.clone(),
                                case: a.case_hex.clone(),
                                cell: a.cell.clone(),
                                max_distance_m: max_d,
                                deposit: a.template.pots[0],
                                reward: a.template.pots[1],
                                bounty: a.template.pots[2],
                                intervener_pct: a.template.intervener_pct,
                            });
                            break (a, alert_raw, sealed_point, loc_detail, req_t.elapsed());
                        }
                        Err(why) => {
                            n.log(&format!(
                                "alert {} not auto-accepted ({why}); offering manual prompt",
                                crate::pre(&a.case_hex, 8)
                            ));
                        }
                    }
                }
                let acc_pad = if pos_accuracy_m.is_finite() { pos_accuracy_m } else { 0.0 };
                let dist_m = sealed_point
                    .map(|(la, lo)| (metres(lat, lon, la, lo) + acc_pad).round() as u32)
                    .or_else(|| {
                        min_distance_to_cell_m(lat, lon, &a.cell)
                            .map(|d| (d + acc_pad).round() as u32)
                    });
                // a person deciding on a prompt gets at least HUMAN_PROMPT_SECS: the caller's window opens
                // at its FIRST acceptance and it waits minutes for that one, so a short ranking window
                // must not cut a person off at the prompt (2026-12-01, tablet: the accept came ~10 s in,
                // after a 15 s window). An accept after the roster closed lands on standby.
                let prompt_secs = if flag("--ask-accept") {
                    (a.template.joining_window as u64).max(HUMAN_PROMPT_SECS)
                } else {
                    a.template.joining_window as u64
                };
                let window = Duration::from_secs(prompt_secs).saturating_sub(got.elapsed());
                crate::events::emit(crate::events::Event::Alert {
                    node: n.name.clone(),
                    case: a.case_hex.clone(),
                    cell: a.cell.clone(),
                    deposit: a.template.pots[0],
                    reward: a.template.pots[1],
                    bounty: a.template.pots[2],
                    intervener_pct: a.template.intervener_pct,
                    distance_m: dist_m,
                    position_age_secs: pos_age,
                    my_lat: Some(lat),
                    my_lon: Some(lon),
                    target_lat: sealed_point.map(|p| p.0),
                    target_lon: sealed_point.map(|p| p.1),
                    window_secs: window.as_secs(),
                });
                if !flag("--ask-accept") {
                    break (a, alert_raw, sealed_point, loc_detail, req_t.elapsed());
                }
                // --ask-accept (the app): the responder decides; no answer within the joining window
                // is a pass
                // the joining window runs from the alert's arrival, not from when this prompt opens
                // (an alert queued behind another prompt has had part of its window already)
                let cs = a.case_hex.clone();
                if window.is_zero() {
                    crate::events::emit(crate::events::Event::AlertPassed {
                        node: n.name.clone(),
                        case: a.case_hex.clone(),
                        timed_out: true,
                    });
                    n.log(&format!("alert {}: its joining window passed before it could be shown", crate::pre(&a.case_hex, 8)));
                    continue;
                }
                let prompt_end = Instant::now() + window;
                let decision = loop {
                    if let Some(cmd) = crate::commands::take(Duration::ZERO, |x| {
                        matches!(x, crate::commands::Command::Accept { case } | crate::commands::Command::Decline { case } if *case == cs)
                            || matches!(x, crate::commands::Command::OffDuty)
                    }) {
                        break Some(cmd);
                    }
                    if Instant::now() >= prompt_end {
                        break None;
                    }
                    n.pull(Duration::from_millis(250));
                };
                match decision {
                    Some(crate::commands::Command::Accept { .. }) => {
                        break (a, alert_raw, sealed_point, loc_detail, req_t.elapsed())
                    }
                    Some(crate::commands::Command::OffDuty) => {
                        n.log("off duty");
                        return n.summary();
                    }
                    other => {
                        passed_alerts += 1;
                        let timed_out = other.is_none();
                        crate::events::emit(crate::events::Event::AlertPassed {
                            node: n.name.clone(),
                            case: a.case_hex.clone(),
                            timed_out,
                        });
                        n.log(&format!(
                            "alert {} passed on ({})",
                            crate::pre(&a.case_hex, 8),
                            if timed_out { "the joining window closed before an accept" } else { "declined" }
                        ));
                    }
                }
            }
            Ok(_) => n.log("alert below my price; ignored"),
            // an earlier case, replayed from the log: its funding is already spent, or it names a
            // pool from an earlier run
            Err(e) if e.contains("missing or spent") || e.contains("another oracle") => {}
            Err(e) => n.check("alert checked", false, &e),
        }
    };
    if let Some(cl) = light.as_deref() {
        cl.set_active_case(true);
    }
    n.check(
        &format!(
            "alert {} in cell {} checked: registration, wallet signature, funding output on chain",
            crate::pre(&a.case_hex, 8),
            a.cell
        ),
        true,
        "",
    );
    let c = a.case_hex.clone();
    if !a.place.is_empty() {
        n.check(
            "exact location: sealed to me on request, the one the alert committed to, inside its cell",
            sealed_point.is_some(),
            &loc_detail,
        );
        if let Some((la, lo)) = sealed_point {
            crate::events::emit(crate::events::Event::Location {
                node: n.name.clone(),
                case: c.clone(),
                lat: la,
                lon: lo,
            });
        }
        n.location_open.insert(c.clone());
        // The caller may have streamed a newer fix while we were confirming acceptance.
        if let Some(&(la, lo)) = n.caller_live_pos.get(c.as_str()) {
            crate::events::emit(crate::events::Event::Location {
                node: n.name.clone(),
                case: c.clone(),
                lat: la,
                lon: lo,
            });
        }
    }
    n.subscribe(
        "case",
        vec![Filter::kinds(&[kind::CASE]).tag('c', std::slice::from_ref(&c))],
    );
    // every case, into the history only: arbitrators' momentum is read from all of them (§10.4)
    n.subscribe_history("ledger", vec![Filter::kinds(&[kind::ALERT, kind::CASE])]);
    std::thread::sleep(Duration::from_millis(300 + delay));
    // made from this responder's own key and the case, so that any device that holds that key can make it
    // again; the signing nonces never are
    let sk = case_scalar(n.keys.secret_key().secret_bytes(), &c, "seat");
    keep_case_key(&n, &c, "seat", &sk);
    let payout = if let Some(spk) = crate::commands::take_payout_spk(&c, n.rpc.network()) {
        n.log("payout address taken from PayoutAddressQueue (own-wallet derived)");
        spk
    } else {
        let tried = Instant::now();
        loop {
            match n.rpc.new_spk() {
                Ok(spk) => break spk,
                Err(e) if tried.elapsed() < Duration::from_secs(30) => {
                    n.log(&format!("payout address rpc error ({e}); retrying"));
                    n.pull(Duration::from_secs(2));
                }
                Err(e) => {
                    n.check("responder payout address", false, &e.to_string());
                    return n.summary();
                }
            }
        }
    };
    let mode = crate::seat_rank::TravelMode::parse(&arg("--mode").unwrap_or_else(|| "walk".into()));
    // in an alert with the unsigned-case exit the bond is at stake from the accept on (§3.6)
    let mut forfeits: Vec<String> = vec![];
    if a.stall.is_some() {
        let signed = (|| {
            let value = n.rpc.output(&bond).ok_or("the bond is not on the chain")?.0;
            let keys = if bond_scoped_keys.is_empty() { vec![hex::encode(xo(&bond_scoped).serialize())] } else { bond_scoped_keys.clone() };
            let pol = wire::bond_policy_from_fields(&hex::encode(xo(&bond_scoped).serialize()), &bond_scoped_keys, Some(bond_scoped_threshold)).ok_or("invalid bond policy")?;
            let b = arb::Bond::with_policy(bond, value, pol, bond_cold_xo, bf, payout.clone());
            let ds = arb::accept_forfeit_digests(&a, &b).ok_or("the alert names no seizure output")?;
            sign_forfeits(&mut n, &a, &b, &ds, &bond_scoped, &keys, bond_scoped_threshold, &alert_raw, &[])
        })();
        match signed {
            Ok(x) => forfeits = x,
            Err(e) => {
                n.check("bond forfeitures signed with the accept", false, &e);
                return n.summary();
            }
        }
        n.log(&format!("the bond's {} forfeitures are signed with the accept, to the output the alert fixes", forfeits.len()));
        if crate::config::var("BITAID_TEST_BAD_FORFEITS").is_ok_and(|w| w == n.name) {
            forfeits.pop();
        }
    }
    let est_dist_m = h3o::CellIndex::from_str(&a.cell)
        .ok()
        .and_then(|cell| {
            let origin = h3o::LatLng::new(lat, lon).ok()?;
            let target = h3o::LatLng::from(cell);
            Some(origin.distance_m(target))
        })
        .unwrap_or(1_000.0);
    let claimed_eta_secs = crate::seat_rank::estimate_eta_secs(est_dist_m, mode);
    let acc_unsigned = Msg::Accept {
        case_id: c.clone(),
        musig_key: point_hex(&(sk * G)),
        bond: bond.to_string(),
        bond_scoped: hex::encode(xo(&bond_scoped).serialize()),
        bond_cold: hex::encode(bond_cold_xo.serialize()),
        bond_fallback: bf,
        bond_scoped_keys: wire_bond_scoped_keys.clone(),
        bond_scoped_threshold: wire_bond_scoped_threshold,
        payout_spk: payout.to_hex_string(),
        mode: mode.as_str().into(),
        claimed_eta_secs,
        lat: Some(lat),
        lon: Some(lon),
        accuracy_m: if pos_accuracy_m > 0.0 {
            Some(pos_accuracy_m as f32)
        } else {
            None
        },
        offered_packages: my_packages.clone(),
        forfeits,
        twofa_sig: None,
    };
    let active_twofa = enrolled_twofa_key(&n, flag_twofa_key.as_ref(), local_twofa_kp.as_ref());
    let acc = if let Some(ref twofa_key) = active_twofa {
        let bond_sats = n
            .rpc
            .output(&bond)
            .map(|(v, _)| v)
            .unwrap_or_else(|| crate::sats(RESPONDER_BOND));
        let reward_sats = a.template.pots[1];
        let dist_m = sealed_point
            .map(|(tl, tlo)| crate::scene::haversine_m(lat, lon, tl, tlo).round().max(0.0) as u32);
        let acc_digest = crate::twofa::action_digest(&acc_unsigned).unwrap_or_default();
        let prompt = crate::twofa::display_prompt_for_accept(
            Some(twofa_key.scheme()),
            &c,
            dist_m,
            reward_sats,
            bond_sats,
            &acc_digest,
        );
        let signer_req = Some(crate::twofa_signer::SignerRequest {
            v: 1,
            kind: "accept".into(),
            case_id: c.clone(),
            digest: hex::encode(acc_digest),
            payload: crate::twofa_signer::SignerPayload::Accept {
                msg: acc_unsigned.clone(),
                dist_m,
                reward_sats,
                bond_sats,
                lat: Some(lat),
                lon: Some(lon),
                cell: Some(a.cell.clone()),
            },
        });
        let Some(signed_acc) = request_or_sign_twofa(
            &mut n,
            acc_unsigned,
            Some(twofa_key),
            local_twofa_kp.as_ref(),
            prompt,
            signer_req,
            Duration::from_secs((a.template.joining_window as u64).max(HUMAN_PROMPT_SECS)),
        ) else {
            crate::events::emit(crate::events::Event::AlertPassed {
                node: n.name.clone(),
                case: c.clone(),
                timed_out: false,
            });
            n.log("ACCEPT aborted: 2FA confirmation declined or timed out");
            return n.summary();
        };
        signed_acc
    } else {
        acc_unsigned
    };
    n.send_case(&c, std::slice::from_ref(&a.caller), acc, false);
    crate::events::emit(crate::events::Event::SeatStatus {
        node: n.name.clone(),
        case: c.clone(),
        status: "pending".into(),
        detail: format!("Head out now. Seat and payment eligibility pending (ETA ~{} min, {})", claimed_eta_secs.div_ceil(60), mode.as_str()),
    });
    n.log(&format!(
        "Head out now. Seat pending. ACCEPT sent ({:.2} s after asking; mode={}, eta={} s)",
        confirm_after_ask.as_secs_f64(),
        mode.as_str(),
        claimed_eta_secs
    ));

    // ------------------------------------------------ rosters until a set completes with me in it
    let corrupt = flag("--bad-partial");
    let caller_id = a.caller.clone();
    let coord_key: Option<[u8; 32]> = None;
    let mut scene_key: Option<[u8; 32]>;
    let mut saw_standby = false;
    let roster_case_key = n.case_keys.get(&c).copied();
    let mut pending_roster: Option<(Rostered, Vec<u8>)> = None;
    let waited = Instant::now();
    // nobody signed for the caller (§3.6): every seat saves its footage halfway to the deadline, a seat may
    // claim after it, and all of them give the panel their keys
    let mut served: std::collections::HashSet<String> = Default::default();
    let mut stalls = stall_live::Tracker::default();
    let mut asked_at = 0;
    let mut claim_due = a.stall.is_some() && flag("--claim");
    n.footage_due = a.stall.is_some().then(|| view.identities());
    if claim_due {
        stalls.open(&a);
    }
    let (set, r, my_seat, inc) = loop {
        if n.footage_due.is_some() {
            save_footage(&mut n, &a);
        }
        if a.stall.is_some() {
            serve_panels(&mut n, &a, &mut served);
        }
        if claim_due {
            let ids = view.identities();
            if let Some(why) = stalls.look(&a, &n.history, &n.rpc, &ids, &|f, t| n.knows_log(f, t)) {
                n.log(&why);
            }
            if stalls.wants_log(&c) {
                let tip = n.rpc.height();
                if std::mem::replace(&mut asked_at, tip) != tip {
                    n.fetch_case(&c, tip, true);
                }
                fill_gaps(&mut n, &a, tip);
            }
            if let Some(found) = stalls.unsigned(&c).cloned() {
                claim_due = false;
                CLAIM.with(|x| *x.borrow_mut() = Some(found));
                let v = escalate_tier(&mut n, &a, &view, 1, "nobody signed for the caller");
                n.check("a panel ruled on the claim", v.is_some(), &v.as_ref().map(verdict_classes).unwrap_or_default());
                // a ruling that takes this seat for something other than what it did is appealed, once
                let seat = arb::unsigned_roster(&n.history, &a, &n.rpc).and_then(|r| r.seats.iter().position(|s| *s == me));
                let truth = class_of(&arg("--act").unwrap_or("I".into()));
                let wrong = v.as_ref().zip(seat).is_some_and(|(v, i)| v.acts.iter().any(|x| x.seat as usize == i && x.class != truth));
                if wrong && !flag("--no-appeal") {
                    let v = escalate_tier(&mut n, &a, &view, 2, "the first panel misread my footage");
                    n.check("the appeal was heard", v.is_some(), &v.as_ref().map(verdict_classes).unwrap_or_default());
                }
            }
        }
        // Handle explicit ReleaseSeat while waiting for or holding a seat (§5.2)
        if let Some(crate::commands::Command::ReleaseSeat { reason, .. }) =
            crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::ReleaseSeat { .. })
            })
        {
            let h = light
                .as_ref()
                .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                .unwrap_or_else(|| n.rpc.height());
            n.send_case(
                &c,
                &[],
                Msg::Release {
                    case_id: c.clone(),
                    reason: reason.clone(),
                    at_height: h,
                    seq: 1,
                },
                false,
            );
            crate::events::emit(crate::events::Event::SeatStatus {
                node: n.name.clone(),
                case: c.clone(),
                status: "released".into(),
                detail: "Seat released cleanly before deadline".into(),
            });
            if a.stall.is_some() {
                n.send_case(&c, &[], Msg::IntakeRelease { case_id: c.clone() }, false);
            }
            n.log(&format!("RELEASE sent ({reason}) at height {h}"));
            return n.summary();
        }
        // the roster comes once the joining window has closed (the template's window from the
        // first acceptance, or longer on slow links) and the pool has reserved nonces: the window
        // and then a reply's worth, never less
        let roster_wait = Duration::from_secs(3 * a.template.joining_window as u64) + secs(120);
        let roster_wait = if a.stall.is_some() { Duration::from_secs(5) } else { roster_wait };
        let (r, roster_raw) = match pending_roster.take() {
            Some(pair) => pair,
            None => {
                let Some(pair) = n.wait(roster_wait, |env, ev| {
                    (env.sender == caller_id)
                        .then(|| {
                            Rostered::from_msg(&env.msg)
                                .map(|r| (r, event_raw_bytes(&c, roster_case_key, ev)))
                        })
                        .flatten()
                }) else {
                    // no roster yet: with the exit the caller's side has a week to sign, and the log
                    // already says who came. Nothing is lost by waiting
                    if a.stall.is_some() {
                        if n.rpc.confirmed_spent(&a.funding) == Ok(true) {
                            n.check("the escrow of a case nobody signed was settled by the log", true, "");
                            if let Some(r) = arb::unsigned_roster(&n.history, &a, &n.rpc) {
                                n.log(&format!("a panel ruled on a case nobody signed: {} sats arrived at my payout address (seat {:?})", n.rpc.received(&payout), r.seats.iter().position(|s| *s == me)));
                            }
                            return n.summary();
                        }
                        if waited.elapsed() < secs(num("--unsigned-wait", 3 * 7 * 86_400u64)) {
                            continue;
                        }
                    }
                    if saw_standby {
                        n.log("standby: case proceeded without needing my seat");
                        return n.summary();
                    }
                    n.check("seated in a roster", false, "no roster");
                    return n.summary();
                };
                pair
            }
        };
        let Some(seat) = r.seats.iter().position(|s| *s == me) else {
            saw_standby = true;
            n.log(&format!("roster v{} does not seat me (standby)", r.set_version));
            crate::events::emit(crate::events::Event::SeatStatus {
                node: n.name.clone(),
                case: c.clone(),
                status: "standby".into(),
                detail: format!("Standby: {} higher-ranked units took the seats; you'll join if one opens", r.seats.len()),
            });
            if corrupt {
                n.check("dropped from the set after sending a bad partial signature (expected for this test)", true, "");
                return n.summary();
            }
            continue;
        };
        crate::events::emit(crate::events::Event::SeatStatus {
            node: n.name.clone(),
            case: c.clone(),
            status: "seated".into(),
            detail: format!("Seated (seat #{})", seat + 1),
        });
        let Some(key) = hex::decode(&r.sealed_keys[seat]).ok().and_then(|k| {
            wire::unseal(&n.keys, &wire::xonly(&caller_id).unwrap(), c.as_bytes(), &k)
        }) else {
            n.check("case key unsealed", false, "");
            return n.summary();
        };
        n.add_case_key(&c, key.clone());
        scene_key = <[u8; 32]>::try_from(key).ok();
        // the roster must be the template's: same incident txid as I compute
        if case::incident_tx(&a, &r).compute_txid() != r.incident_txid {
            n.check(
                "roster's incident transaction matches the template",
                false,
                "",
            );
            return n.summary();
        }
        // my own entry is what I accepted with, and the refund is a full refund delay away: a caller
        // cannot redirect my pay or refund the pots right after the incident confirms
        let cur_h = light
            .as_ref()
            .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
            .unwrap_or_else(|| n.rpc.height());
        let mine_ok = r.musig_keys.get(seat) == Some(&(sk * G))
            && r.payout_spks.get(seat) == Some(&payout)
            && r.refund_height + 12 >= cur_h + a.template.refund_delay;
        if !mine_ok {
            n.check(
                "roster carries my signing key and payout script, and a full refund delay",
                false,
                &format!("v{}", r.set_version),
            );
            return n.summary();
        }
        match wait_roster_acks(&mut n, &view, &a, &r) {
            WaitRosterResult::Confirmed(k) => {
                n.log(&format!("roster v{} r{} confirmed by {k} pool members", r.set_version, r.reissue));
                // Start the live coord + scene channel pump immediately at roster confirmation
                // (do not wait ~70 s for the incident tx to confirm on chain), so nearby responders
                // can stream `"pos"`, verify Q5 on-scene, and exchange chat/stills right away.
                let sk_now = n.case_keys.get(&c).copied();
                if let Some(ch) = n.active_channel.as_mut() {
                    if ch.case_id == c {
                        ch.seats = r.seats.clone();
                        if ch.scene_key.is_none() {
                            ch.scene_key = sk_now;
                        }
                        if ch.coord_key.is_none() {
                            ch.coord_key = coord_key;
                        }
                    }
                } else {
                    n.active_channel = Some(crate::node::ActiveChannelPump {
                        case_id: c.clone(),
                        me: me.clone(),
                        caller_id: caller_id.clone(),
                        seats: r.seats.clone(),
                        coord_key,
                        scene_key: sk_now,
                        rl: crate::scene::ChannelRateLimiter::default(),
                        reg: crate::scene::UnitMemberRegistry::default(),
                        resolved: crate::scene::ResolvedTracker::default(),
                        alert_point: n.caller_live_pos.get(c.as_str()).copied().or(sealed_point),
                        caller_trail: sealed_point
                            .into_iter()
                            .chain(n.caller_live_pos.get(c.as_str()).copied())
                            .collect(),
                        seen_hist: 0,
                        sent_on_scene: false,
                        sent_resolve: false,
                        cancelled: false,
                        initial_pos: (pos_at_secs > 0).then_some((lat, lon, pos_accuracy_m as f32, pos_at_secs)),
                        last_pos_sent: None,
                        last_pos_log: None,
                        last_pos_rx_log: None,
                    });
                }
                n.pump_active_channel();
            }
            WaitRosterResult::Superseded((new_r, new_raw)) => {
                n.log(&format!(
                    "roster v{} r{} superseded by v{} r{}; switching",
                    r.set_version, r.reissue, new_r.set_version, new_r.reissue
                ));
                pending_roster = Some((new_r, new_raw));
                continue;
            }
            WaitRosterResult::Timeout(e) => {
                n.log(&format!("roster v{} r{} not confirmed: {e}; waiting for another", r.set_version, r.reissue));
                continue;
            }
        }
        // Light client sign gate (`design/phone_light.md`): before signing any forfeiture or
        // pre-signed payout set, verify the funding output and our bond against the PoW header
        // chain, Merkle proofs, and >= 2 independent tip/unspent sources.
        if let Some(cl) = &light {
            use crate::light_client::ChainSource;
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            let _ = cl.sync_once_at(
                vec![],
                vec![a.funding.to_string(), bond.to_string()],
                None,
                0,
                Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                now_ts,
            );
            if let Err(why) = cl.sign_gate(&[], &[a.funding, bond]) {
                n.check(
                    "light sign gate (verified proofs + 2-source tip and unspent cross-check)",
                    false,
                    &why,
                );
                return n.summary();
            }
            n.check(
                "light sign gate (verified proofs + 2-source tip and unspent cross-check)",
                true,
                "",
            );
        }
        // the loser pays (§9): pre-sign, before the incident, a forfeiture of one tier-1 panel fee
        // from my bond into the case's seizure output, taken only if a panel rules against my ballot
        {
            let primary_scoped_hex = hex::encode(xo(&bond_scoped).serialize());
            let Some(my_bond_pol) = wire::bond_policy_from_fields(
                &primary_scoped_hex,
                &bond_scoped_keys,
                Some(bond_scoped_threshold),
            ) else {
                n.check("responder bond policy valid", false, "invalid bond scoped policy");
                return n.summary();
            };
            let my_bond = arb::Bond::with_policy(
                bond,
                amt("--bond", RESPONDER_BOND),
                my_bond_pol.clone(),
                bond_cold_xo,
                bf,
                payout.clone(),
            );
            // (with the unsigned-case exit its accept carried them already)
            if let Some((st, _)) = arb::case_seizure(&a, Some(&r)).filter(|_| a.stall.is_none()) {
                // and, apart from it, the forfeitures a panel's fault finding takes (§11.8) and the
                // full exposure-bond silent no-show forfeiture (§5.2, §11.5, §12)
                let fee = arb::loser_fee(&a);
                let ds = arb::attendee_forfeit_digests_for_case(&a, &my_bond, &wire::xonly(&okey).unwrap(), fee, &st.script_pubkey());
                let forfeit_sigs = match sign_forfeits(&mut n, &a, &my_bond, &ds, &bond_scoped, &bond_scoped_keys, bond_scoped_threshold, &alert_raw, &roster_raw) {
                    Ok(x) => x,
                    Err(e) => {
                        n.check("home node co-signed bond forfeiture", false, &e);
                        return n.summary();
                    }
                };
                n.send_case(
                    &c,
                    &[],
                    Msg::Forfeits {
                        case_id: c.clone(),
                        tier: 0,
                        stake: bond.to_string(),
                        value: my_bond.value,
                        sigs: forfeit_sigs,
                        holders: vec![],
                        preferred: String::new(),
                    },
                    false,
                );
                n.log(&format!(
                    "loser-pays forfeiture of {fee} sats pre-signed for roster v{}, with the fault forfeitures ({} and {} sats)",
                    r.set_version,
                    my_bond.value / 4,
                    my_bond.value
                ));
            }
        }
        let s = match sign_set(&mut n, &a, &r, seat + 1, &sk, corrupt) {
            Ok((s, _, _)) => s,
            Err(err) => {
                n.log(&format!(
                    "set v{} failed: {}; waiting for a re-roll",
                    r.set_version, err.message
                ));
                continue;
            }
        };
        n.check(
            &format!(
                "pre-signed set v{} verified (seat {seat})",
                r.set_version
            ),
            s.verify_all(),
            &format!("{} payouts", s.len()),
        );
        // Wait for Msg::Incident matching this roster's txid (or a pre-confirmation replacement Msg::Roster).
        let cid = caller_id.clone();
        let cur_v = r.set_version;
        let expected_txid = r.incident_txid.to_string();
        enum IncOrReplace {
            Incident(String),
            Replace((Rostered, Vec<u8>)),
            Aborted(String),
        }
        let inc_ck = n.case_keys.get(&c).copied();
        let got_inc = collect_saving(&mut n, &a, secs(1800), |env, ev| {
            if env.sender != cid {
                return None;
            }
            match &env.msg {
                Msg::Incident { case_id, txid } if *case_id == c && *txid == expected_txid => {
                    Some(IncOrReplace::Incident(txid.clone()))
                }
                // The caller gave up before the incident existed (nothing is pre-signed or paid
                // yet): release the seat at once instead of waiting 30 minutes.
                Msg::Cancel { case_id, reason, .. } if *case_id == c => {
                    Some(IncOrReplace::Aborted(reason.clone()))
                }
                Msg::Roster { case_id, set_version, .. }
                    if *case_id == c && *set_version > cur_v =>
                {
                    Rostered::from_msg(&env.msg)
                        .map(|nr| IncOrReplace::Replace((nr, event_raw_bytes(&c, inc_ck, ev))))
                }
                _ => None,
            }
        }, |v| !v.is_empty())
        .pop();
        let inc_txid = match got_inc {
            Some(IncOrReplace::Replace((new_r, new_raw))) => {
                n.log(&format!(
                    "received replacement roster v{} before incident; re-signing",
                    new_r.set_version
                ));
                pending_roster = Some((new_r, new_raw));
                continue;
            }
            Some(IncOrReplace::Incident(txid)) => Some(txid),
            Some(IncOrReplace::Aborted(reason)) => {
                n.log(&format!("caller ended the case before the incident: {reason}; seat released"));
                crate::events::emit(crate::events::Event::SeatStatus {
                    node: n.name.clone(),
                    case: c.clone(),
                    status: "released".into(),
                    detail: format!("The caller ended the case before it started ({reason})"),
                });
                n.active_channel = None;
                return n.summary();
            }
            None => None,
        };
        if flag("--release-on-v0") && r.set_version == 0 {
            let h = light
                .as_ref()
                .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                .unwrap_or_else(|| n.rpc.height());
            n.send_case(
                &c,
                &[],
                Msg::Release {
                    case_id: c.clone(),
                    reason: "test pre-conf release".into(),
                    at_height: h,
                    seq: 1,
                },
                false,
            );
            n.check("sent pre-confirmation Release on v0", true, &format!("height {h}"));
            // Keep the links up briefly so the Release is actually flushed before this process exits
            // (returning at once could drop it, and the caller then never promotes the standby).
            n.pull(Duration::from_secs(3));
            return n.summary();
        }
        // If the incident tx is still unconfirmed (confirmations == 0) and replacement revisions
        // remain (set_version < 3), stay ready to re-sign if another seat sends Release and the
        // caller publishes a replacement Roster before confirmation.
        let mut replaced_preconf = false;
        if inc_txid.is_some() && r.set_version < 3 {
            let wait_deadline = Instant::now() + secs(120);
            while Instant::now() < wait_deadline {
                let confirmed = light
                    .as_ref()
                    .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &r.incident_txid))
                    .is_some()
                    || n.rpc.confirmations(&r.incident_txid) >= 1;
                if confirmed {
                    break;
                }
                if let Some(crate::commands::Command::ReleaseSeat { reason, .. }) =
                    crate::commands::take(Duration::ZERO, |x| {
                        matches!(x, crate::commands::Command::ReleaseSeat { .. })
                    })
                {
                    let h = light
                        .as_ref()
                        .map(|cl| crate::light_client::ChainSource::height(cl.as_ref()))
                        .unwrap_or_else(|| n.rpc.height());
                    n.send_case(
                        &c,
                        &[],
                        Msg::Release {
                            case_id: c.clone(),
                            reason: reason.clone(),
                            at_height: h,
                            seq: 1,
                        },
                        false,
                    );
                    crate::events::emit(crate::events::Event::SeatStatus {
                        node: n.name.clone(),
                        case: c.clone(),
                        status: "released".into(),
                        detail: "Seat released cleanly before deadline".into(),
                    });
                    if a.stall.is_some() {
                        n.send_case(&c, &[], Msg::IntakeRelease { case_id: c.clone() }, false);
                    }
                    n.log(&format!("RELEASE sent ({reason}) at height {h}"));
                    return n.summary();
                }
                let preconf_ck = n.case_keys.get(&c).copied();
                if let Some((new_r, new_raw)) = n.wait(Duration::from_millis(500), |env, ev| {
                    if env.sender != cid {
                        return None;
                    }
                    match &env.msg {
                        Msg::Roster { case_id, set_version, .. }
                            if *case_id == c && *set_version > cur_v =>
                        {
                            Rostered::from_msg(&env.msg)
                                .map(|nr| (nr, event_raw_bytes(&c, preconf_ck, ev)))
                        }
                        _ => None,
                    }
                }) {
                    n.log(&format!(
                        "received pre-confirmation replacement roster v{}; re-signing",
                        new_r.set_version
                    ));
                    pending_roster = Some((new_r, new_raw));
                    replaced_preconf = true;
                    break;
                }
            }
        }
        if replaced_preconf {
            continue;
        }
        break (s, r, seat, inc_txid);
    };

    // ------------------------------------------------ incident confirmed, then evidence and ballot
    // with the exit, a signed case cannot be kept from the pool, or from the committee that takes what is
    // forfeited in it, by a caller that gives them a key that opens nothing: every seat gives its own too
    if let Some(s) = &a.stall {
        let to: Vec<String> = view.identities().into_iter().chain(s.committee.iter().cloned()).collect();
        pass_case_key(&mut n, &a, &to);
    }
    let live = match &light {
        Some(cl) => {
            use crate::light_client::ChainSource;
            let ops: Vec<String> = set
                .pot_outpoints
                .iter()
                .flatten()
                .map(|op| op.to_string())
                .collect();
            let now_ts = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap_or_default()
                .as_secs() as u32;
            let _ = cl.sync_once_at(
                vec![],
                ops,
                Some(c.clone()),
                0,
                Duration::from_secs(crate::light_client::REFRESH_TIMEOUT_SECS),
                now_ts,
            );
            set.pot_outpoints
                .iter()
                .flatten()
                .all(|op| cl.utxo(op).is_some())
        }
        None => set
            .pot_outpoints
            .iter()
            .flatten()
            .all(|op| n.rpc.utxo(op).is_some()),
    };
    n.check(
        "incident transaction on chain: every pot output exists",
        inc.is_some() && live,
        &inc.unwrap_or_default(),
    );
    if flag("--wait-cancel") {
        let got_cancel = n.wait(secs(120), |env, _| match &env.msg {
            Msg::Cancel { case_id, reason, .. } if *case_id == c && env.sender == caller_id => {
                Some(reason.clone())
            }
            _ => None,
        });
        n.check(
            "caller cancelled after seating; settling arrival bounty without a vote",
            got_cancel.is_some(),
            &got_cancel.unwrap_or_default(),
        );
        let paid = settle(&mut n, &a, &r, &set, &view, flag("--broadcast"));
        let bounty_split = paid.as_ref().is_some_and(|p| {
            // "split (a, b, ...)": every seat a share, all shares equal (no movement exclusion)
            p.iter().any(|(pot, label)| {
                *pot == Pot::Bounty
                    && label.strip_prefix("split (").and_then(|r| r.strip_suffix(')')).is_some_and(|inner| {
                        let v: Vec<&str> = inner.split(',').map(str::trim).collect();
                        v.len() >= 2 && v.iter().all(|x| *x != "0" && *x == v[0])
                    })
            })
        });
        // a pot back to the caller is labelled "withheld" for the reward (bitaid-core endings.rs)
        let reward_caller = paid.as_ref().is_some_and(|p| {
            p.iter().any(|(pot, label)| *pot == Pot::Reward && label == "withheld")
        });
        n.check(
            "cancel settlement: arrival bounty split equally, outcome reward returned to caller",
            bounty_split && reward_caller,
            &format!("{paid:?}"),
        );
        return n.summary();
    }
    // Ensure live coord + scene channel pump is attached and has final roster seats & keys
    // (preserving resolved/on-scene/trail state if already started at roster v0 confirmation).
    if let Some(ch) = n.active_channel.as_mut().filter(|ch| ch.case_id == c) {
        ch.seats = r.seats.clone();
        if ch.coord_key.is_none() {
            ch.coord_key = coord_key;
        }
        if ch.scene_key.is_none() {
            ch.scene_key = scene_key;
        }
    } else {
        n.active_channel = Some(crate::node::ActiveChannelPump {
            case_id: c.clone(),
            me: me.clone(),
            caller_id: caller_id.clone(),
            seats: r.seats.clone(),
            coord_key,
            scene_key,
            rl: crate::scene::ChannelRateLimiter::default(),
            reg: crate::scene::UnitMemberRegistry::default(),
            resolved: crate::scene::ResolvedTracker::default(),
            alert_point: n.caller_live_pos.get(c.as_str()).copied().or(sealed_point),
            caller_trail: sealed_point
                .into_iter()
                .chain(n.caller_live_pos.get(c.as_str()).copied())
                .collect(),
            seen_hist: 0,
            sent_on_scene: false,
            sent_resolve: false,
            cancelled: false,
            initial_pos: (pos_at_secs > 0).then_some((lat, lon, pos_accuracy_m as f32, pos_at_secs)),
            last_pos_sent: None,
            last_pos_log: None,
            last_pos_rx_log: None,
        });
    }
    n.pump_active_channel();

    if !crate::production() && !flag("--ask-accept") && !flag("--ask-vote") {
        upload_evidence(
            &mut n,
            &a,
            &archivists,
            num("--footage-kib", 512usize) * 1024,
            None,
        );
    } else {
        n.log("no responder footage");
    }
    let my_ballot = if flag("--ask-vote") {
        // --ask-vote (the app): the attendee's incident report, editable locally from seating and
        // submitted whenever ready (§9, PR #52). The commit window opens at case resolution
        // (on-scene majority RESOLVED, caller "I'm safe" after arrival, or template endpoint) and
        // stays open for `commit_blocks` (~24 h in app mode), closing early once all seats commit.
        let inc_h = n
            .light
            .as_ref()
            .and_then(|cl| crate::light_client::ChainSource::tx_height(cl.as_ref(), &r.incident_txid).map(|t| t.value))
            .or_else(|| n.rpc.tx_height(&r.incident_txid.to_string()))
            .unwrap_or_else(|| n.tip());
        let margin = if a.template.commit_blocks >= 4 {
            2
        } else if a.template.commit_blocks == 3 {
            1
        } else {
            0
        };
        let block_secs_of = |n: &Node| -> u64 {
            match &n.light {
                Some(cl) => cl.median_block_spacing_secs().max(1),
                None => match n.rpc.network() {
                    bitcoin::Network::Regtest => 2,
                    _ => 600,
                },
            }
        };
        let compute_deadline = |n: &Node| -> (u32, u32, u32, bool) {
            let mine: Vec<&wire::Envelope> = n
                .history
                .iter()
                .filter(|e| e.msg.case_id() == Some(c.as_str()))
                .collect();
            let (res_h, resolved_now) = arb::resolution_height(&mine, &a, &r.seats, inc_h);
            let commit_end = res_h.saturating_add(a.template.commit_blocks);
            let deadline_h = commit_end.saturating_sub(margin);
            (res_h, commit_end, deadline_h, resolved_now)
        };
        let (mut last_res_h, commit_end, mut deadline_h, _) = compute_deadline(&n);
        let cur_h = n.tip();
        let rem_blocks = deadline_h.saturating_sub(cur_h);
        let block_secs = block_secs_of(&n);
        let rem_secs = (rem_blocks as u64) * block_secs;
        n.log(&format!(
            "incident report open: {rem_blocks} block(s) (~{rem_secs} s at {block_secs} s/block) until commit cutoff at height {deadline_h} (resolution {last_res_h}, window ends {commit_end})"
        ));
        crate::events::emit(crate::events::Event::BallotDue {
            node: n.name.clone(),
            case: c.clone(),
            seats: r.seats.len(),
            my_seat,
            remaining_blocks: rem_blocks,
            remaining_secs: rem_secs,
        });
        let cs = c.clone();
        let wall_cap = Instant::now() + settle_wait(&n, &a);
        let mut last_h = cur_h;
        let got_vote = loop {
            if n.is_case_cancelled(&c) {
                n.log("case cancelled before any seat arrived; skipping incident report");
                break None;
            }
            if let Some(crate::commands::Command::ReleaseSeat { reason, .. }) =
                crate::commands::take(Duration::ZERO, |x| {
                    matches!(x, crate::commands::Command::ReleaseSeat { .. })
                })
            {
                let h = n.tip();
                n.send_case(
                    &c,
                    &[],
                    Msg::Release {
                        case_id: c.clone(),
                        reason: reason.clone(),
                        at_height: h,
                        seq: 1,
                    },
                    false,
                );
                crate::events::emit(crate::events::Event::SeatStatus {
                    node: n.name.clone(),
                    case: c.clone(),
                    status: "released".into(),
                    detail: "Seat released cleanly before deadline".into(),
                });
                if a.stall.is_some() {
                    n.send_case(&c, &[], Msg::IntakeRelease { case_id: c.clone() }, false);
                }
                n.log(&format!("RELEASE sent ({reason}) at height {h}"));
                return n.summary();
            }
            if let Some(cmd) = crate::commands::take(Duration::ZERO, |x| {
                matches!(x, crate::commands::Command::Vote { case, .. } if *case == cs)
            }) {
                break Some(cmd);
            }
            let (res_h, _, new_deadline_h, _) = compute_deadline(&n);
            deadline_h = new_deadline_h;
            let h = n.tip();
            if h >= deadline_h {
                n.log(&format!(
                    "ballot window closed at height {h} (cutoff {deadline_h}); no ballot cast"
                ));
                break None;
            }
            if h > last_h || res_h != last_res_h {
                last_h = h;
                last_res_h = res_h;
                let rb = deadline_h.saturating_sub(h);
                let bs = block_secs_of(&n);
                crate::events::emit(crate::events::Event::BallotTick {
                    node: n.name.clone(),
                    case: c.clone(),
                    remaining_blocks: rb,
                    remaining_secs: (rb as u64) * bs,
                });
            }
            if Instant::now() >= wall_cap {
                n.log("ballot wait wall-clock cap reached; no ballot cast");
                break None;
            }
            n.pull(Duration::from_millis(250));
        };
        if got_vote.is_none() {
            crate::events::emit(crate::events::Event::BallotClosed {
                node: n.name.clone(),
                case: c.clone(),
            });
        }
        match got_vote {
            Some(crate::commands::Command::Vote { classes, achieved, misuse, .. }) => {
                ballot_of(r.seats.len(), &classes, achieved, misuse)
            }
            _ => None,
        }
    } else {
        Some(ballot_from_args(r.seats.len(), my_seat))
    };
    match &my_ballot {
        Some(b) => vote(&mut n, &a, &r, b.clone()),
        None if n.is_case_cancelled(&c) => {}
        None => n.check("ballot given by the attendee", false, "none, or not one class per seat: no ballot cast"),
    }
    // --escalate: if the attending vote does not settle the case, take it to arbitration (§10.1).
    // --appeal: re-roll a verdict that rules against this attendee's claim to the next tier (§10.5),
    // up to --max-tier. Every party follows each tier, including appeals filed by others.
    if flag("--post-late") {
        // (a test: a party that asks for the first panel just after the window, to hold the payout up)
        collect_reveals(&mut n, &a, &r);
        let v = escalate_tier(&mut n, &a, &view, 1, "too late");
        n.check("tier 1: asked for after the window, and no panel heard it (expected for this test)", v.is_none() && CLOSED.with(|x| x.get()), "");
    } else if flag("--escalate") || flag("--appeal") {
        let ballots = collect_reveals(&mut n, &a, &r);
        if let Decision::Escalate(why) =
            decide(r.seats.len(), a.template.pots, &a.template, &ballots)
        {
            let max_tier = num("--max-tier", 2u32);
            let mut tier = 1;
            let mut verdict = if flag("--escalate") {
                n.check(
                    &format!("attending vote did not settle ({why}); escalating to arbitration"),
                    true,
                    "",
                );
                escalate_tier(&mut n, &a, &view, 1, &why)
            } else {
                n.log(&format!(
                    "attending vote did not settle ({why}); following the arbitration"
                ));
                {
                    let until = n.tip() + a.template.dispute_blocks + 2;
                    watch_tier(&mut n, &a, 1, until).flatten()
                }
            };
            let mut standing: Option<Ballot> = None;
            loop {
                if CLOSED.with(|x| x.get()) {
                    break;
                }
                match verdict.take() {
                    Some(v) => standing = Some(v),
                    None => n.log(&format!(
                        "tier {tier}: no two-thirds verdict; {}",
                        if standing.is_some() {
                            "the last verdict stands"
                        } else {
                            "the deadlock stands"
                        }
                    )),
                }
                let Some(v) = standing.clone() else {
                    // a hung first panel leaves the case undecided, like a deadlocked attending vote:
                    // the party that escalated takes it on to the next tier
                    if flag("--escalate") && tier < max_tier && !NO_CARRY.with(|x| x.get()) {
                        tier += 1;
                        n.check(
                            &format!("no verdict yet; taking the case on to tier {tier}"),
                            true,
                            "",
                        );
                        verdict = escalate_tier(&mut n, &a, &view, tier, "hung panel");
                        continue;
                    }
                    let until = n.tip() + a.template.dispute_blocks + 1;
                    match watch_tier(&mut n, &a, tier + 1, until) {
                        Some(v2) => {
                            tier += 1;
                            verdict = v2;
                            continue;
                        }
                        None => break,
                    }
                };
                let mine_ok = v
                    .acts
                    .get(my_seat)
                    .map(|x| my_ballot.as_ref().is_some_and(|b| x.class == b.acts[my_seat].class))
                    .unwrap_or(false);
                n.log(&format!(
                    "standing verdict after tier {tier}: {} — {}",
                    verdict_classes(&v),
                    if mine_ok {
                        "upholds my claim"
                    } else {
                        "against my claim"
                    }
                ));
                if !mine_ok && flag("--appeal") && tier < max_tier {
                    tier += 1;
                    n.check(
                        &format!("appealing the verdict against my claim to tier {tier}"),
                        true,
                        "",
                    );
                    verdict = escalate_tier(&mut n, &a, &view, tier, "appeal");
                    continue;
                }
                // --stall-appeal (a test): the party the verdict favours opens the appeal itself,
                // for the price of one record, and never draws it, so that the loser's appeal would be
                // shut out if one appellant could hold a tier alone
                if mine_ok && flag("--stall-appeal") && tier < max_tier {
                    let id = n.send_case(&c, &[], Msg::Escalate { case_id: c.clone(), tier: tier + 1, reason: "stall".into(), post: String::new() }, false);
                    let h = n.wait_anchored(&id, secs(crate::slow(1800)));
                    n.check(
                        &format!("opened tier {} myself, as the party the verdict favours, and will not draw it (expected for this test)", tier + 1),
                        h.is_some(),
                        &h.map(|h| format!("anchored at block {h}")).unwrap_or_default(),
                    );
                }
                // another party may appeal within the window; follow it if so
                let until = n.tip() + a.template.dispute_blocks + 1;
                match watch_tier(&mut n, &a, tier + 1, until) {
                    Some(v2) => {
                        tier += 1;
                        verdict = v2;
                    }
                    None => break,
                }
            }
        }
    }
    release_stood_down(&mut n, &a, &view);
    if let Some((coop_tx, coop_outs)) =
        maybe_coop_close(&mut n, &a, &r, my_seat + 1, &sk, flag("--broadcast"))
    {
        if flag("--mine") {
            n.rpc.mine(1).ok();
        }
        let expected = coop_outs
            .iter()
            .filter(|(amt, spk)| *spk == payout && *amt > 0)
            .map(|(amt, _)| *amt)
            .sum::<u64>();
        let mut got = 0;
        let end = Instant::now() + secs(300);
        while Instant::now() < end && expected > 0 {
            got = n.rpc.received(&payout);
            if got >= expected {
                break;
            }
            std::thread::sleep(secs(2));
        }
        n.check(
            "my shares arrived via cooperative close",
            expected == 0 || got > 0,
            &format!("{} ({got} sats)", coop_tx.compute_txid()),
        );
        return n.summary();
    }
    let Some(paid) = settle(&mut n, &a, &r, &set, &view, flag("--broadcast")) else {
        return n.summary();
    };
    if flag("--mine") {
        n.rpc.mine(1).ok();
    }
    let mut has_protected = false;
    let mut expected_protected = 0u64;
    // a protected pot whose child this seat could not find: what it is owed is unknown, so the
    // arrival check below must fail rather than treat "not found" as "owed nothing"
    let mut missing_child = false;
    for (p, label) in &paid {
        if label == "protected distribution" {
            has_protected = true;
            let child = set
                .payouts
                .iter()
                .find(|x| x.ending.pot == *p && x.ending.label == *label)
                .and_then(|parent| {
                    // as long as the payout window below: the child follows the parent's confirmation
                    find_verified_protected_child(&mut n, &a, &r, *p, parent.tx.compute_txid(), crate::slow(300))
                });
            match child {
                Some(child) => {
                    expected_protected += child
                        .output
                        .iter()
                        .filter(|o| o.script_pubkey == payout)
                        .map(|o| o.value.to_sat())
                        .sum::<u64>();
                }
                None => {
                    missing_child = true;
                    n.check(
                        &format!("{}: verified protected distribution child found", p.name()),
                        false,
                        "not seen within the payout window",
                    );
                }
            }
        }
    }
    // my seat's part of a split (a seat found at fault has none, §12; protected pots use child outputs)
    let mine_of = |l: &str| -> bool {
        l.split('(')
            .nth(1)
            .and_then(|x| x.trim_end_matches(')').split(',').nth(my_seat).map(|v| v.trim().parse::<u32>().unwrap_or(1)))
            .is_none_or(|v| v > 0)
    };
    let expected_non_protected = paid
        .iter()
        .any(|(p, l)| {
            *p != Pot::Deposit
                && l != "protected distribution"
                && !l.contains("returned")
                && !l.contains("withheld")
                && mine_of(l)
        });
    let expected_some = expected_non_protected || expected_protected > 0;
    // the payouts confirm in the next block after whoever broadcasts them (a phone over Tor may be
    // the one): up to 5 minutes, stretched with the blocks
    let mut got = 0;
    let end = Instant::now() + secs(300);
    while Instant::now() < end && expected_some {
        got = n.rpc.received(&payout);
        let ready = if expected_protected > 0 && !expected_non_protected {
            got >= expected_protected
        } else {
            got > 0
        };
        if ready {
            break;
        }
        std::thread::sleep(secs(2));
    }
    let arrived_ok = if missing_child {
        false
    } else if !expected_some {
        if has_protected {
            n.rpc.received(&payout) == 0
        } else {
            true
        }
    } else if expected_protected > 0 && !expected_non_protected {
        got == expected_protected
    } else {
        got > 0
    };
    n.check(
        "my shares arrived at my payout address",
        arrived_ok,
        &format!("{got} sats"),
    );
    if flag("--escalate") || flag("--appeal") {
        collect_seizure(&mut n, &a, &r, &view);
    }
    n.summary()
}

/// After a case is final, the party that paid for its deciding tier collects what the ruling seizes:
/// each incoherent arbitrator's pre-signed forfeiture, co-signed by the pool, moves the penalty from
/// its bond into the case's seizure output; the case's archivists and the pool then co-sign the
/// distribution of §12 (vindicated dissenters, then the appeal subsidy). Every co-signer replays the
/// log and signs only what its own replay calls for.
fn collect_seizure(n: &mut Node, a: &Alerted, r: &Rostered, view: &PoolView) {
    let c = a.case_hex.clone();
    // read whatever is still in flight into the log
    let _ = n.collect(secs(3), |_, _| None::<()>, |_| false);
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else {
        return;
    };
    let Some((ft, _)) = rp.final_ruling() else {
        return;
    };
    if rp.tiers[&ft].escalator != n.me() {
        return;
    }
    let Ok(pens) = arb::takeable(&rp, &n.rpc) else { return };
    if pens.is_empty() {
        n.log("no incoherent votes against the final ruling; nothing to forfeit");
        return;
    }
    let oxo = rp.oracle;
    let mut session = 100;
    let mut ok_all = true;
    // --greedy (test): also ask the pool to take a penalty from an arbitrator who ruled with the final
    // verdict, and the archivists to sign a distribution paying everything to this party; both must refuse
    if flag("--greedy") {
        let fin = &rp.tiers[&ft];
        let fk = arb::verdict_key(&rp.final_ruling().unwrap().1);
        let coherent = fin
            .reveals
            .iter()
            .find(|x| arb::verdict_key(&x.1) == fk)
            .map(|x| x.0.clone());
        if let (Some(who), Some(spk)) = (coherent, rp.seizure_spk()) {
            let Some(b) = fin.offers.get(&who).cloned() else { return };
            let (tx, d) = b.penalty_tx(&oxo, 4 * arb::seat_fee(rp.base_fee, ft), &spk);
            let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &d, 900);
            n.check(
                &format!("the pool refuses to co-sign a forfeiture the log does not call for (coherent arbitrator {})", crate::pre(&who, 8)),
                res.is_err(),
                &res.err().unwrap_or_default(),
            );
        }
    }
    for p in &pens {
        let mut tx = p.tx.clone();
        let res = pool::cosign(n, view, &c, &serialize_hex(&tx), 0, &p.digest, session).and_then(
            |(osig, _, signers)| {
                if !p.bond.witness_from_pre(&oxo, &mut tx, &p.pre, &osig) {
                    return Err("invalid forfeiture witness pre-signature".into());
                }
                n.rpc.package(&tx).map(|t| (t, signers))
            },
        );
        session += 10;
        ok_all &= res.is_ok();
        let what = if p.tier == 0 && p.step > 0 {
            format!(
                "attendee {}: found at fault by the final ruling, {} sats of its bond forfeited (§11.8)",
                crate::pre(&p.arbitrator, 8),
                p.amount
            )
        } else if p.tier == 0 {
            format!(
                "attendee {}: the loser pays, one tier-1 panel fee ({} sats) forfeited from its bond",
                crate::pre(&p.arbitrator, 8),
                p.amount
            )
        } else {
            format!(
                "tier {} arbitrator {}: {:.1}× the {}-sat fee ({} sats) forfeited from its stake",
                p.tier,
                crate::pre(&p.arbitrator, 8),
                p.step as f64 / 10.0,
                arb::seat_fee(rp.base_fee, p.tier),
                p.amount
            )
        };
        n.check(
            &format!("{what} into the case's seizure output by its pre-signed forfeiture and the pool's co-signature"),
            res.is_ok(),
            &match &res {
                Ok((t, signers)) => format!("{} (pool members {signers:?})", &t.to_string()[..16]),
                Err(e) => e.clone(),
            },
        );
    }
    if !ok_all {
        return;
    }
    // the distribution spends the forfeitures' outputs: they must be in a block first
    let ids: Vec<bitcoin::Txid> = pens.iter().map(|p| p.tx.compute_txid()).collect();
    n.rpc.confirm(&ids);
    let Some((mut dist, prev)) = rp.distribution(&pens) else {
        return;
    };
    let arch = rp.holders.clone();
    let need = arch.len().div_ceil(2); // half the case's archivists (FaithStandard)
    if flag("--greedy") {
        let mut greedy = dist.clone();
        let total: u64 = greedy.output.iter().map(|o| o.value.to_sat()).sum();
        // all to one party the log does not pay it all to (when the log itself pays one party
        // everything, as after a unanimous panel overturned on appeal, another party is the greedy one)
        let top = dist.output.iter().max_by_key(|o| o.value).map(|o| o.script_pubkey.clone());
        let grab = r
            .payout_spks
            .iter()
            .find(|s| dist.output.len() > 2 || Some((*s).clone()) != top)
            .unwrap_or(&r.payout_spks[0])
            .clone();
        greedy.output = vec![
            bitcoin::TxOut {
                value: bitcoin::Amount::from_sat(total),
                script_pubkey: grab,
            },
            bitcoin::TxOut {
                value: bitcoin::Amount::ZERO,
                script_pubkey: bitaid_core::scripts::p2a(),
            },
        ];
        let gid = greedy.compute_txid().to_string();
        n.send_case(
            &c,
            &arch,
            Msg::SeizureRequest {
                case_id: c.clone(),
                tx: serialize_hex(&greedy),
            },
            false,
        );
        let cc = c.clone();
        let signed = n.wait(Duration::from_secs(crate::reply(20)), |env, _| match &env.msg {
            Msg::SeizureSig { case_id, txid, .. } if *case_id == cc && *txid == gid => Some(()),
            _ => None,
        });
        n.check("the archivists refuse to sign a distribution the log does not call for (all to one party)", signed.is_none(), "");
    }
    let txid = dist.compute_txid().to_string();
    if a.stall.is_some() {
        pass_case_key(n, a, &arch);
    }
    let ask = Msg::SeizureRequest { case_id: c.clone(), tx: serialize_hex(&dist) };
    let (cc, tt, aa) = (c.clone(), txid.clone(), arch.clone());
    // an archivist convening a review stage answers between its steps: up to the length of a stage. Asked
    // again every minute, since one that has just got the case's key still has its messages to read
    let mut got: Vec<(String, Vec<String>)> = vec![];
    for _ in 0..6 {
        if got.len() >= need {
            break;
        }
        n.send_case(&c, &arch, ask.clone(), false);
        let more = n.collect(
        secs(crate::slow(60)),
        |env, _| match &env.msg {
            Msg::SeizureSig {
                case_id,
                txid,
                sigs,
            } if *case_id == cc && *txid == tt && aa.contains(&env.sender) => {
                Some((env.sender.clone(), sigs.clone()))
            }
            _ => None,
        },
        |v| v.len() + got.len() >= need,
        );
        for x in more {
            if !got.iter().any(|y| y.0 == x.0) {
                got.push(x);
            }
        }
    }
    n.check(
        &format!(
            "seizure distribution signed by {} of {} archivist(s) after their own replay",
            got.len(),
            arch.len()
        ),
        got.len() >= need,
        "",
    );
    for i in 0..dist.input.len() {
        let Some(d) = rp.distribution_digest(&dist, &prev, i) else {
            return;
        };
        let mut m: HashMap<bitcoin::XOnlyPublicKey, Vec<u8>> = HashMap::new();
        for (who, sigs) in &got {
            if let (Some(k), Some(g)) = (wire::xonly(who), sigs.get(i)) {
                if arb::schnorr_ok(&k, &d, g) {
                    if let Ok(b) = hex::decode(g) {
                        m.insert(k, b);
                    }
                }
            }
        }
        match pool::cosign(n, view, &c, &serialize_hex(&dist), i as u32, &d, session) {
            Ok((osig, _, _)) => {
                if rp.distribution_witness(&mut dist, i, &osig, &m).is_none() {
                    n.check(
                        "seizure distribution witness",
                        false,
                        "too few archivist signatures",
                    );
                    return;
                }
            }
            Err(e) => {
                n.check("pool co-signed the seizure distribution", false, &e);
                return;
            }
        }
        session += 10;
    }
    let res = n.rpc.package(&dist);
    n.rpc.mine(1).ok();
    let vind = rp.vindicated();
    let detail: Vec<String> = dist
        .output
        .iter()
        .filter(|o| o.value.to_sat() > 0)
        .map(|o| {
            let harmed_spk: Vec<&bitcoin::ScriptBuf> = rp
                .final_ruling()
                .map(|(_, v)| v.faults.iter().filter_map(|f| f.harmed).filter_map(|h| r.payout_spks.get(h as usize)).collect())
                .unwrap_or_default();
            let who = if vind.iter().any(|v| v.1 == o.script_pubkey) {
                "to a vindicated dissenter"
            } else if harmed_spk.contains(&&o.script_pubkey) {
                "to the responder harmed (its loss, first)"
            } else if r.payout_spks.contains(&o.script_pubkey) {
                "to the appellant (appeal subsidy and excess)"
            } else {
                "to the archivists"
            };
            format!("{} sats {who}", o.value.to_sat())
        })
        .collect();
    let confirmed = res
        .as_ref()
        .map(|t| n.rpc.confirmations(t) > 0)
        .unwrap_or(false);
    n.check(
        &format!(
            "seizure output distributed (§12) by the pool and the archivists: {}",
            detail.join(", ")
        ),
        confirmed,
        &match &res {
            Ok(t) => t.to_string()[..16].to_string(),
            Err(e) => e.clone(),
        },
    );
}

#[allow(dead_code)]
fn unused(_: OutPoint) -> Option<Scalar> {
    scalar_from("")
}

#[cfg(test)]
mod auto_accept_tests {
    use super::*;

    #[test]
    fn a_case_key_is_made_again_from_the_owners_key() {
        let own = |b: u8| [b; 32];
        // another device holding the same key makes the same one; another case, role or owner does not
        assert_eq!(super::case_scalar(own(1), &"aa".repeat(32), "seat"), super::case_scalar(own(1), &"aa".repeat(32), "seat"));
        let others = [super::case_scalar(own(1), &"ab".repeat(32), "seat"), super::case_scalar(own(1), &"aa".repeat(32), "pot"), super::case_scalar(own(2), &"aa".repeat(32), "seat")];
        assert!(others.iter().all(|k| *k != super::case_scalar(own(1), &"aa".repeat(32), "seat")));
        // a fixed value (Python's hmac module), so that another implementation restores the same key
        for bad in ["AB".repeat(32), "ab".repeat(31), format!("{}g0", "ab".repeat(31)), String::new()] {
            assert!(!case::canonical_case_id(&bad));
        }
        assert_eq!(hex::encode(super::case_scalar(own(1), &"ab".repeat(32), "seat").serialize()), "c84c1e98f09c40a06686a40aecb095e1ba2db6f268101ac8e11d821ee8e40329");
        // the nonces are new each time: the same key signs a repeated round without showing itself
        let (k, m) = (super::case_scalar(own(1), &"aa".repeat(32), "seat"), [7u8; 32]);
        assert_ne!(bitaid_core::musig::nonce(&k, &m).public_nonce(), bitaid_core::musig::nonce(&k, &m).public_nonce());
    }

    #[test]
    fn the_exit_is_refused_off_regtest() {
        assert!(crate::stall_live::allowed(false).is_err());
        assert!(crate::stall_live::allowed(true).is_ok());
    }

    #[test]
    fn auto_accept_enforces_true_distance_pots_freshness_and_trust() {
        let (lat, lon) = (13.6929, -89.2182);
        let home = cell_of(lat, lon);
        assert_eq!(min_distance_to_cell_m(lat, lon, &home.to_string()), Some(0.0));
        let neighbor = home
            .grid_disk::<Vec<_>>(1)
            .into_iter()
            .find(|c| *c != home)
            .unwrap();
        let min_nb = min_distance_to_cell_m(lat, lon, &neighbor.to_string()).unwrap();
        assert!(min_nb > 0.0 && min_nb < 1000.0, "neighbor min edge distance {min_nb}");

        // Position age helper: unknown (0) and future (>30 s) return None; small skew (<=30 s) -> 0.
        assert_eq!(position_age_secs(1000, 0), None);
        assert_eq!(position_age_secs(1000, 1031), None);
        assert_eq!(position_age_secs(1000, 1030), Some(0));
        assert_eq!(position_age_secs(1000, 970), Some(30));

        // Target ~109 m north of responder.
        let target = Some((lat + 0.00098, lon));
        let true_d = metres(lat, lon, target.unwrap().0, target.unwrap().1);
        assert!((true_d - 109.0).abs() < 5.0, "expected ~109 m, got {true_d}");

        let pots = [100_000, 200_000, 50_000];

        // Positive: 109 m + 15 m accuracy = 124 m <= 200 m -> auto-accepts!
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(10), false, target, 200, pots, 100_000, 200_000, 50_000).is_ok());
        // Stationary since fix: fresh up to ~2 hours (7,200 s), then falls back to stale so Doze/sensor misses trigger fresh-fix wait.
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(837), true, target, 200, pots, 100_000, 200_000, 50_000).is_ok());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(3_600), true, target, 200, pots, 100_000, 200_000, 50_000).is_ok());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(AUTO_ACCEPT_MAX_STATIONARY_AGE_SECS), true, target, 200, pots, 100_000, 200_000, 50_000).is_ok());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(AUTO_ACCEPT_MAX_STATIONARY_AGE_SECS + 1), true, target, 200, pots, 100_000, 200_000, 50_000).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 150.0, Some(837), true, target, 500, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, None, true, target, 200, pots, 0, 0, 0).is_err());

        // Negative: 109 m > 100 m limit -> rejects even inside home cell.
        assert!(evaluate_auto_accept(true, false, lat, lon, 0.0, Some(10), false, target, 100, pots, 0, 0, 0).is_err());

        // Negative: accuracy pushes 109 + 15 = 124 m > 120 m limit -> rejects.
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(10), false, target, 120, pots, 0, 0, 0).is_err());

        // Negative: deposit, reward, or bounty below minimum.
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(10), false, target, 200, pots, 100_001, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(10), false, target, 200, pots, 0, 200_001, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(10), false, target, 200, pots, 0, 0, 50_001).is_err());

        // Negative: unknown age (None -> "position age unknown"), stale (>120 s), inaccurate (>100 m / INFINITY).
        let err_unk = evaluate_auto_accept(true, false, lat, lon, 15.0, None, false, target, 200, pots, 0, 0, 0).unwrap_err();
        assert_eq!(err_unk, "position age unknown");
        assert!(evaluate_auto_accept(true, false, lat, lon, 15.0, Some(121), false, target, 200, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 101.0, Some(10), false, target, 500, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, f64::INFINITY, Some(10), false, target, 500, pots, 0, 0, 0).is_err());

        // Negative: moved 5 km away, Core distrusted, disabled, max_distance_m == 0, or no verified target.
        assert!(evaluate_auto_accept(true, false, lat + 0.045, lon, 10.0, Some(5), false, target, 3_000, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, true, lat, lon, 10.0, Some(10), false, target, 200, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(false, false, lat, lon, 10.0, Some(10), false, target, 200, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 10.0, Some(10), false, target, 0, pots, 0, 0, 0).is_err());
        assert!(evaluate_auto_accept(true, false, lat, lon, 10.0, Some(10), false, None, 200, pots, 0, 0, 0).is_err());
    }

    #[test]
    fn alerts_beyond_the_reach_are_dropped_by_their_cell() {
        let (lat, lon) = (13.6929, -89.2182);
        let near = cell_of(lat + 900.0 / 111_320.0, lon).to_string();
        let far = cell_of(lat + 2_000.0 / 111_320.0, lon).to_string();
        assert!(beyond_reach_m(lat, lon, 10.0, 1_000, &near).is_none(), "900 m alert is within a 1 km reach");
        assert!(beyond_reach_m(lat, lon, 10.0, 1_000, &far).is_some(), "2 km alert is beyond a 1 km reach");
        assert!(beyond_reach_m(lat, lon, 1_500.0, 1_000, &far).is_none(), "a poor fix widens the margin");
        assert!(beyond_reach_m(lat, lon, 10.0, 1_000, "not-a-cell").is_none());
    }

    #[test]
    fn reach_cells_cover_the_whole_reach_from_anywhere_in_the_home_cell() {
        // Deterministic sweep: positions across a city, alerts at 99% of the reach in 72 directions.
        let mut miss = Vec::new();
        for reach in [300u64, 500, 900, 1_500, 3_500, 10_000, 25_000, 30_000] {
            for i in 0..12 {
                let lat = 13.60 + 0.017 * i as f64;
                let lon = -89.30 + 0.013 * ((i * 7) % 12) as f64;
                let (_, sub) = reach_cells(lat, lon, reach);
                assert!(sub.len() <= REACH_MAX_CELLS, "reach {reach}: {} cells", sub.len());
                for a in 0..72 {
                    let th = (a as f64 * 5.0).to_radians();
                    let d = reach as f64 * 0.99;
                    let alat = lat + d * th.cos() / 111_320.0;
                    let alon = lon + d * th.sin() / (111_320.0 * lat.to_radians().cos());
                    let tags = alert_hierarchy_tags(cell_of(alat, alon));
                    if !tags.iter().any(|t| sub.contains(t)) {
                        miss.push((reach, i, a));
                    }
                }
            }
        }
        assert!(miss.is_empty(), "alerts inside the reach not heard: {:?}", &miss[..miss.len().min(10)]);
    }

    #[test]
    fn h3_hierarchy_matches_neighbourhood_city_and_village_reaches() {
        let (lat, lon) = (13.6929, -89.2182);
        // Alert ~100 m away: heard at 300 m (res 9), 3 km (res 7), and 30 km (res 5).
        let near_tags = alert_hierarchy_tags(cell_of(lat + 0.0009, lon));
        assert_eq!(near_tags.len(), 5, "must publish res 9, 8, 7, 6, 5 parent tags");
        for reach in [300u64, 3_000, 30_000] {
            let (_, sub) = reach_cells(lat, lon, reach);
            assert!(sub.len() <= REACH_MAX_CELLS, "reach {reach} m must use <= {REACH_MAX_CELLS} cells, got {}", sub.len());
            assert!(
                near_tags.iter().any(|t| sub.contains(t)),
                "alert 100 m away must match responder subscription at reach {reach} m"
            );
        }

        // Village alert ~15 km away: heard by 30 km regional firm, NOT by 300 m foot responder.
        let village_tags = alert_hierarchy_tags(cell_of(lat + 0.135, lon));
        let (_, foot_sub) = reach_cells(lat, lon, 300);
        let (_, firm_sub) = reach_cells(lat, lon, 30_000);
        assert!(
            !village_tags.iter().any(|t| foot_sub.contains(t)),
            "300 m foot responder must not receive 15 km village alert"
        );
        assert!(
            village_tags.iter().any(|t| firm_sub.contains(t)),
            "30 km firm must receive 15 km village alert"
        );
    }
}

#[cfg(test)]
mod resumed_panel_tests {
    use super::*;
    const K: u32 = 112;
    fn env(who: &str, msg: Msg) -> crate::wire::Envelope {
        crate::wire::Envelope { v: 1, height: 1, sender: who.into(), msg, seen: Default::default() }
    }
    fn posted(fee: u64) -> crate::wire::Envelope {
        env("leaver", Msg::ReviewAnswer { case_id: "c".into(), tier: K, accept: false, fee, seat: "".into() })
    }
    fn paid(who: &str) -> crate::wire::Envelope {
        env(who, Msg::FeePaid { case_id: "c".into(), tier: K, txid: "t".into() })
    }
    #[test]
    fn a_resuming_relayer_keeps_a_replacement_its_leaver_paid() {
        let owed = ("leaver".to_string(), 700);
        let of = |h: &[crate::wire::Envelope], sats: u64| leaver_paid(h, "c", K, &owed, |_| sats);
        assert!(of(&[paid("leaver")], 700));
        assert!(!of(&[paid("leaver")], 699), "short of the fee it posted");
        assert!(!of(&[], 700), "never paid: an ordinary seat, replaced once silent");
        assert!(!of(&[paid("other")], 700), "paid by someone else");
    }
    #[test]
    fn the_fee_owed_is_the_one_posted_when_the_seat_was_taken() {
        let h = [posted(500), posted(700), paid("x"), posted(900)];
        let mine: Vec<&crate::wire::Envelope> = h.iter().collect();
        assert_eq!(arb::agreed_fee(&mine, &h[2], "leaver", K), Some(700), "a higher fee posted afterwards binds nobody");
        assert_eq!(arb::agreed_fee(&mine, &h[2], "other", K), None);
    }
}

#[cfg(test)]
mod review_payout_tests {
    use super::*;

    #[test]
    fn each_input_needs_its_own_distinct_committee_quorum() {
        let secp = Secp256k1::new();
        let key = |n: u8| {
            let sk = bitcoin::secp256k1::SecretKey::from_slice(&[n; 32]).unwrap();
            sk.public_key(&secp).x_only_public_key().0
        };
        let mut votes = vec![ArchivistSigs::new(); 2];
        let need = 4usize.div_ceil(2);
        for input in &mut votes {
            input.insert(key(1), vec![1]);
        }
        votes[0].insert(key(2), vec![2]);
        votes[1].insert(key(1), vec![1]);
        assert!(!inputs_ready(&votes, need));
        votes[1].insert(key(3), vec![3]);
        assert!(inputs_ready(&votes, need));
        assert!(!inputs_ready(&[], need));
        assert!(!inputs_ready(&votes, 0));
    }

    #[test]
    fn requests_are_throttled_without_sleeping() {
        let start = Instant::now();
        assert!(request_due(None, start));
        assert!(!request_due(Some(&start), start));
        assert!(request_due(Some(&start), start + secs(120)));
    }

    #[test]
    fn missing_distribution_is_only_terminal_without_collectible_value() {
        assert!(no_collectible_amount(std::iter::empty()));
        assert!(no_collectible_amount([0, 0].into_iter()));
        assert!(!no_collectible_amount([0, 1].into_iter()));
    }
}

// Poll even after a cleared review. The only durable completion marker is the confirmed spend
// of the particular holding, so restarts and competing relayers target the same outpoint.
fn bill_step(n: &mut Node, view: &PoolView, a: &Alerted, r: &Rostered,
    rounds: &mut pool::BillRounds, seen: &mut HashMap<String, Instant>) -> bool {
    let c = &a.case_hex;
    if !n.history.iter().any(|e| matches!(&e.msg, Msg::Seated { case_id, tier, .. }
        if case_id == c && arb::is_review(*tier))) { return true; }
    if !n.reviews_unread(&a.oracle_key).is_empty() { return false; }
    let Some(rp) = arb::Replay::build(&n.history, a, r, &n.rpc) else { return false };
    let mut waiting = rp.bills_pending() || rp.pending_claims(a,r);
    // a bond already spent, here or by the case that collects for this one, is done with
    let mut settled: std::collections::HashSet<String> = rp.entry_gone.keys().cloned().collect();
    for (who, b, pre, mut parent, d, mut mv, d2, _, holders) in rp.entry_seizures(a, r) {
        if !rp.bills_hold(&who) { continue; }
        let id = mv.compute_txid();
        if n.rpc.confirmations(&id) > 0 {
            if seen.insert(format!("billtaken:{id}"), Instant::now()).is_none() {
                n.check(&format!("overdue no-show bill of {} collected from its entry bond for its replacement", crate::pre(&who, 8)), true, &id.to_string());
            }
            settled.insert(who);
            continue;
        }
        waiting = true;
        if n.rpc.knows(&id) { continue; }
        let bo = rp.bond_oracle(&b.op);
        let pref = rp.entry_preferred(a, &who, &b.op, &bo);
        if n.rpc.confirmations(&parent.compute_txid()) == 0 {
            if n.rpc.knows(&parent.compute_txid()) { continue; }
            let Some(sig) = rounds.poll(n, view, c, &serialize_hex(&parent), &d, false) else { continue };
            if b.witness_from_pre(&bo, &mut parent, &pre, &sig) {
                if let Err(e) = n.rpc.package(&parent) { n.log(&format!("entry hold: {e}")); }
            }
            continue;
        }
        let raw = serialize_hex(&mv);
        if let Some(p) = pref.as_ref() {
            let start = seen.entry(format!("bill-pref:{id}")).or_insert_with(Instant::now);
            if start.elapsed() < secs(crate::reply(120)) {
                let Some(pd) = arb::holding_preferred_digest(&bo, p, &holders, &b.cold, &mv, b.value) else { continue };
                let Some(sig) = rounds.poll(n, view, c, &raw, &pd, true) else { continue };
                if arb::holding_preferred_witness(&bo, p, &holders, &b.cold, &mut mv, &sig).is_some() {
                    if let Err(e) = n.rpc.package(&mv) { n.log(&format!("replacement payout: {e}")); }
                }
                continue;
            }
        }
        let Some(arch) = seizure_signatures(n, c, &mv, &[d2], &holders, seen).and_then(|mut s| s.pop()) else { continue };
        let Some(sig) = rounds.poll(n, view, c, &raw, &d2, false) else { continue };
        if arb::holding_witness(&bo, pref.as_ref(), &holders, &b.cold, &mut mv, &sig, &arch).is_some() {
            if let Err(e) = n.rpc.package(&mv) { n.log(&format!("replacement payout: {e}")); }
        }
    }
    !waiting || (!settled.is_empty() && rp.noshow_bills.iter()
        .all(|bill| bill.paid || settled.contains(&bill.debtor)))
}

#[cfg(test)]
mod sp1_offer_tests {
    use super::*;
    use bitaid_core::packages::DEFAULT_CAPTURE_SHARE_BPS;

    #[test]
    fn parse_sp1_offer_reads_capture_share_and_defaults_p01_to_50pct() {
        let pots = [100_000, 600_000, 300_000];
        let p01_def = parse_sp1_offer("01:10000", pots, 70, 50, None, 4).unwrap();
        assert_eq!(p01_def.capture_share_bps, DEFAULT_CAPTURE_SHARE_BPS);
        assert_eq!(parse_sp1_offer("01:10000", pots, 70, 50, Some(0), 4).unwrap().capture_share_bps, 0);
        assert_eq!(parse_sp1_offer("01:10000", pots, 70, 50, Some(2_500), 4).unwrap().capture_share_bps, 2_500);
        assert_eq!(parse_sp1_offer("01:10000", pots, 70, 50, Some(5_000), 4).unwrap().capture_share_bps, 5_000);
        assert!(parse_sp1_offer("01:10000", pots, 70, 50, Some(5_001), 4).is_err());

        assert_eq!(parse_sp1_offer("03:10000", pots, 70, 50, None, 4).unwrap().capture_share_bps, 0);
        assert_eq!(parse_sp1_offer("09:10000", pots, 70, 50, None, 4).unwrap().capture_share_bps, 0);
        assert!(parse_sp1_offer("03:10000", pots, 70, 50, Some(1_000), 4).is_err());
        assert!(parse_sp1_offer("09:10000", pots, 70, 50, Some(1_000), 4).is_err());

        assert_eq!(
            parse_sp1_offer("01:5000,03:5000", pots, 70, 50, None, 4)
                .unwrap()
                .capture_share_bps,
            DEFAULT_CAPTURE_SHARE_BPS
        );
    }
}

#[cfg(test)]
mod doubt_checks {
    use super::Doubts;
    use crate::arb::Late::{AsRead, No, Sure};

    #[test]
    fn a_doubtful_appeal_waits_once_for_the_archive() {
        let g = Doubts::grace();
        let mut d = Doubts::default();
        assert!(d.over(Sure, "a", 1, "x", 100) && !d.over(No, "a", 1, "x", 100));
        assert!(d.to_read(100).is_empty(), "nothing was in doubt");
        // in doubt from block 100: the case is read at once and again every grace, and new appeals by the
        // same party do not start the time again
        let mut reads = vec![];
        for tip in 100..100 + 4 * g {
            assert!(d.running("a", 1, "x", tip) && !d.over(AsRead, "a", 1, "x", tip), "{tip}");
            reads.extend(d.to_read(tip).iter().map(|_| tip));
        }
        assert_eq!(reads, (0..4).map(|i| 100 + i * g).collect::<Vec<_>>());
        let end = 100 + 4 * g;
        // what reached the archive in the last grace is read before the appeal is dropped (Neon, 29 December)
        assert!(!d.running("a", 1, "x", end) && !d.over(AsRead, "a", 1, "x", end));
        assert_eq!(d.to_read(end), vec!["a".to_string()]);
        assert!(d.over(AsRead, "a", 1, "x", end) && d.to_read(end).is_empty());
        assert!(!d.running("a", 1, "x", end + 99) && d.over(AsRead, "a", 1, "x", end + 99), "for good");
        // what the archive brought can still show the appeal was in time; another tier has its own time
        assert!(!d.over(No, "a", 1, "x", end + 99));
        assert!(d.running("a", 2, "x", end + 99));
        // a member that slept through the time reads the case before it decides
        let mut d = Doubts::default();
        assert!(!d.over(AsRead, "b", 1, "x", 100));
        let woke = 100 + 20 * g;
        assert!(!d.over(AsRead, "b", 1, "x", woke));
        assert_eq!(d.to_read(woke), vec!["b".to_string()]);
        assert!(d.over(AsRead, "b", 1, "x", woke));
    }

    #[test]
    fn nobody_uses_up_the_time_of_another_party() {
        let g = Doubts::grace();
        let mut d = Doubts::default();
        // a stranger and the winner send early appeals; their time runs out while the window is still open
        assert!(d.running("a", 1, "", 100) && d.running("a", 1, "winner", 100));
        for tip in 100..100 + 9 * g {
            d.to_read(tip);
        }
        let now = 100 + 9 * g;
        assert!(!d.running("a", 1, "", now) && !d.running("a", 1, "winner", now));
        // the loser's appeal still has all of its time, with the archive read again meanwhile
        assert!(d.running("a", 1, "loser", now));
        assert_eq!(d.to_read(now), vec!["a".to_string()]);
        // and while it runs, the winner's appeal, which took the case first, is not dropped alone
        assert!(!d.over(AsRead, "a", 1, "winner", now + 1));
        for tip in now + 1..now + 4 * g {
            assert!(!d.over(AsRead, "a", 1, "winner", tip));
            d.to_read(tip);
        }
        d.to_read(now + 4 * g);
        assert!(d.over(AsRead, "a", 1, "winner", now + 4 * g));
        // a stranger's message never prolongs it
        let mut d = Doubts::default();
        assert!(d.running("a", 1, "loser", 100));
        for tip in 100..=100 + 4 * g {
            d.to_read(tip);
        }
        assert!(d.running("a", 1, "", 100 + 4 * g - 1));
        assert!(d.over(AsRead, "a", 1, "loser", 100 + 4 * g));
        // an appeal that comes after its time has the archive read once a block before it is called late, and a
        // party that has it read at every block does not keep its appeal alive by that
        assert!(d.fresh("a", 100 + 6 * g) && !d.fresh("a", 100 + 6 * g) && d.fresh("a", 101 + 6 * g));
        assert!(d.over(AsRead, "a", 1, "loser", 101 + 6 * g));
    }
}
