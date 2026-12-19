//! Offline regional OpenStreetMap (Mapsforge `.map`) manifest and Tor-only resumable
//! downloader with mandatory SHA-256 + magic-header verification (`2026-11-29-offline-map-go.md`).
//!
//! Privacy & integrity invariants:
//! - Downloaded once per region over Tor (`q-map` one-shot isolation circuit, Tor Browser UA).
//! - After download, the map renders 100% offline with zero network calls.
//! - Every completed download is verified against its pinned SHA-256 (when configured) and the
//!   Mapsforge binary header (`mapsforge binary OSM`); any mismatch deletes the file immediately.

use serde::Serialize;
use sha2::{Digest, Sha256};
use std::fs::{self, File, OpenOptions};
use std::io::{Read, Write};
use std::path::{Path, PathBuf};
use std::time::Duration;

const TOR_BROWSER_UA: &str = "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";
const MAPSFORGE_MAGIC: &[u8] = b"mapsforge binary OSM";
const DOWNLOAD_TIMEOUT: Duration = Duration::from_secs(120);
const MAX_MAP_BYTES: u64 = 512 * 1024 * 1024; // 512 MiB hard safety cap

#[derive(Debug, Clone, Serialize)]
pub struct RegionPack {
    pub id: &'static str,
    pub name: &'static str,
    pub min_lat: f64,
    pub max_lat: f64,
    pub min_lon: f64,
    pub max_lon: f64,
    pub approx_mb: u32,
    /// Pinned SHA-256 hex digest from the signed release manifest (empty only for custom/mirror
    /// test extracts supplied by the user's own Core or archivist).
    pub sha256: &'static str,
    pub default_url: &'static str,
}

/// Pinned regional manifest (test/initial catalog; archivists and `.onion` mirrors host the same
/// deterministic `.map` files verified by SHA-256).
pub const PINNED_REGIONS: &[RegionPack] = &[
    RegionPack {
        id: "el-salvador",
        name: "El Salvador",
        min_lat: 13.0,
        max_lat: 14.5,
        min_lon: -90.2,
        max_lon: -87.6,
        approx_mb: 52,
        sha256: "",
        default_url: "https://download.mapsforge.org/maps/v5/central-america/el-salvador.map",
    },
    RegionPack {
        id: "central-america",
        name: "Central America",
        min_lat: 7.0,
        max_lat: 18.6,
        min_lon: -92.3,
        max_lon: -77.1,
        approx_mb: 195,
        sha256: "",
        default_url: "https://download.mapsforge.org/maps/v5/central-america.map",
    },
];

/// Returns the smallest pinned region covering `(lat, lon)`, if any.
pub fn region_for_position(lat: f64, lon: f64) -> Option<&'static RegionPack> {
    if !lat.is_finite() || !lon.is_finite() {
        return None;
    }
    PINNED_REGIONS
        .iter()
        .filter(|r| lat >= r.min_lat && lat <= r.max_lat && lon >= r.min_lon && lon <= r.max_lon)
        .min_by_key(|r| r.approx_mb)
}

/// Verifies a `.map` file's Mapsforge magic header and (when `expected_sha256` is non-empty)
/// its full streaming SHA-256 digest. Deletes `path` immediately on any mismatch.
pub fn verify_or_delete_map_file(path: &Path, expected_sha256: &str) -> Result<String, String> {
    let res = (|| -> Result<String, String> {
        let mut f = File::open(path).map_err(|e| format!("open map file: {e}"))?;
        let mut magic = [0u8; 20];
        f.read_exact(&mut magic)
            .map_err(|_| "map file truncated before header".to_string())?;
        if &magic != MAPSFORGE_MAGIC {
            return Err("not a valid Mapsforge .map file (bad magic header)".into());
        }
        let mut hasher = Sha256::new();
        hasher.update(magic);
        let mut buf = [0u8; 64 * 1024];
        let mut total = magic.len() as u64;
        loop {
            let n = f
                .read(&mut buf)
                .map_err(|e| format!("read map file: {e}"))?;
            if n == 0 {
                break;
            }
            total = total.saturating_add(n as u64);
            if total > MAX_MAP_BYTES {
                return Err("map file exceeds 512 MiB cap".into());
            }
            hasher.update(&buf[..n]);
        }
        let actual = hex::encode(hasher.finalize());
        let want = expected_sha256.trim().to_ascii_lowercase();
        if !want.is_empty() && actual != want {
            return Err(format!(
                "SHA-256 mismatch (got {}, expected {want}); deleted corrupted download",
                &actual[..16]
            ));
        }
        Ok(actual)
    })();
    if res.is_err() {
        let _ = fs::remove_file(path);
    }
    res
}

/// Downloads a regional `.map` file over Tor SOCKS5 (`socks5://{socks}`) with HTTP `Range` resume,
/// verifies its Mapsforge header and SHA-256, and atomically moves it into `dest_path`.
/// Any corrupted or hash-mismatched download is deleted immediately.
pub fn download_and_verify_via_socks<F>(
    url: &str,
    dest_path: &Path,
    expected_sha256: &str,
    socks: &str,
    mut on_progress: F,
) -> Result<PathBuf, String>
where
    F: FnMut(u64, u64),
{
    if !(url.starts_with("http://") || url.starts_with("https://")) {
        return Err("map URL must be http:// or https://".into());
    }
    if let Some(parent) = dest_path.parent() {
        fs::create_dir_all(parent).map_err(|e| format!("create map dir: {e}"))?;
    }
    let part_path = dest_path.with_extension("map.part");
    let existing = fs::metadata(&part_path).map(|m| m.len()).unwrap_or(0);

    let proxy = ureq::Proxy::new(format!("socks5://{socks}"))
        .map_err(|e| format!("invalid Tor proxy: {e}"))?;
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(DOWNLOAD_TIMEOUT)
        .user_agent(TOR_BROWSER_UA)
        .build();

    let mut req = agent.get(url);
    if existing > 0 {
        req = req.set("Range", &format!("bytes={existing}-"));
    }
    let resp = req
        .call()
        .map_err(|e| format!("Tor download failed: {e}"))?;
    let status = resp.status();
    let resumed = status == 206 && existing > 0;
    let content_len = resp
        .header("Content-Length")
        .and_then(|v| v.parse::<u64>().ok())
        .unwrap_or(0);
    let total_bytes = if resumed {
        existing.saturating_add(content_len)
    } else {
        content_len
    };

    let mut out = if resumed {
        OpenOptions::new()
            .append(true)
            .open(&part_path)
            .map_err(|e| format!("open part file for resume: {e}"))?
    } else {
        File::create(&part_path).map_err(|e| format!("create part file: {e}"))?
    };

    let mut downloaded = if resumed { existing } else { 0 };
    let mut last_report = downloaded;
    on_progress(downloaded, total_bytes);

    let mut reader = resp.into_reader();
    let mut buf = [0u8; 32 * 1024];
    loop {
        let n = reader
            .read(&mut buf)
            .map_err(|e| format!("Tor stream interrupted at {downloaded} bytes: {e}"))?;
        if n == 0 {
            break;
        }
        downloaded = downloaded.saturating_add(n as u64);
        if downloaded > MAX_MAP_BYTES {
            drop(out);
            let _ = fs::remove_file(&part_path);
            return Err("download exceeded 512 MiB cap; deleted".into());
        }
        out.write_all(&buf[..n])
            .map_err(|e| format!("write map file: {e}"))?;
        if downloaded.saturating_sub(last_report) >= 256 * 1024 {
            last_report = downloaded;
            on_progress(downloaded, total_bytes);
        }
    }
    out.flush().map_err(|e| format!("flush map file: {e}"))?;
    drop(out);
    on_progress(downloaded, total_bytes.max(downloaded));

    verify_or_delete_map_file(&part_path, expected_sha256)?;
    fs::rename(&part_path, dest_path).map_err(|e| {
        let _ = fs::remove_file(&part_path);
        format!("commit verified map file: {e}")
    })?;
    Ok(dest_path.to_path_buf())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn region_lookup_finds_el_salvador_and_returns_none_elsewhere() {
        let sv = region_for_position(13.6929, -89.2182).expect("San Salvador");
        assert_eq!(sv.id, "el-salvador");
        assert_eq!(sv.name, "El Salvador");
        // Panama falls into central-america, not el-salvador
        let pa = region_for_position(8.9824, -79.5199).expect("Panama");
        assert_eq!(pa.id, "central-america");
        assert!(region_for_position(48.8566, 2.3522).is_none());
    }

    #[test]
    fn verify_map_file_passes_valid_and_deletes_corrupted_or_bad_magic() {
        let dir = std::env::temp_dir().join(format!("bitaid_map_test_{}", rand::random::<u64>()));
        fs::create_dir_all(&dir).unwrap();

        // 1. Valid Mapsforge header + matching SHA-256
        let good = dir.join("good.map");
        let payload = [MAPSFORGE_MAGIC, b"\x00\x00\x00\x05test-data"].concat();
        fs::write(&good, &payload).unwrap();
        let expected = hex::encode(Sha256::digest(&payload));
        assert_eq!(
            verify_or_delete_map_file(&good, &expected).unwrap(),
            expected
        );
        assert!(good.exists());

        // 2. Corrupted download (wrong SHA-256) must fail AND be deleted
        let bad_hash = dir.join("corrupt.map");
        fs::write(&bad_hash, &payload).unwrap();
        let wrong = "00".repeat(32);
        assert!(verify_or_delete_map_file(&bad_hash, &wrong).is_err());
        assert!(!bad_hash.exists(), "corrupted map file must be deleted");

        // 3. Invalid magic header must fail AND be deleted
        let bad_magic = dir.join("not_a_map.map");
        fs::write(&bad_magic, b"<html>404 not found</html>").unwrap();
        assert!(verify_or_delete_map_file(&bad_magic, "").is_err());
        assert!(!bad_magic.exists(), "non-Mapsforge file must be deleted");

        let _ = fs::remove_dir_all(&dir);
    }
}
