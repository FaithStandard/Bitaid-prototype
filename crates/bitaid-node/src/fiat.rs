//! Display-only BTC/fiat price fetcher over Tor (M4 Step 4).
//!
//! Rules (`handoff/to-neon/2026-11-29-fiat-display.md`):
//! - Display only: a price never decides money, signing, the gate, or auto-accept minimums.
//! - Primary source: mempool.space `/api/v1/prices` over its v3 `.onion` (no exit node, no key).
//! - Secondary source: Kraken `/0/public/Ticker?pair=XBT<CUR>` over Tor exit (no key, no cookie).
//! - Each source uses its own fresh one-shot Tor isolation circuit (`q-price-m`, `q-price-k`).
//! - Median when both agree within 2%; both returned with `unsure = true` when >2% apart.

use serde::Serialize;
use std::time::Duration;

pub const MEMPOOL_ONION_PRICES_URL: &str =
    "http://mempoolhqx4isw62xs7abwphsq7ldayuidyx2v2oethdhhj6mlo2r6ad.onion/api/v1/prices";

const FETCH_TIMEOUT: Duration = Duration::from_secs(20);
const DISAGREE_THRESHOLD: f64 = 0.02;
/// Standard Tor Browser ESR User-Agent so price fetches are not linkable to Bitaid.
const TOR_BROWSER_UA: &str =
    "Mozilla/5.0 (Windows NT 10.0; rv:128.0) Gecko/20100101 Firefox/128.0";

#[derive(Debug, Clone, PartialEq, Serialize)]
pub struct FiatQuoteResult {
    pub currency: String,
    pub price: Option<f64>,
    pub mempool: Option<f64>,
    pub kraken: Option<f64>,
    pub unsure: bool,
    pub error: Option<String>,
}

/// Normalizes a currency code to one supported by both mempool.space and Kraken.
pub fn normalize_currency(raw: &str) -> &'static str {
    match raw.trim().to_ascii_uppercase().as_str() {
        "EUR" => "EUR",
        "GBP" => "GBP",
        "CAD" => "CAD",
        "CHF" => "CHF",
        "AUD" => "AUD",
        "JPY" => "JPY",
        _ => "USD",
    }
}

fn valid_price(v: f64) -> Option<f64> {
    if v.is_finite() && v > 0.0 {
        Some(v)
    } else {
        None
    }
}

/// Parses mempool.space `/api/v1/prices` JSON (e.g. `{"time":1700000000,"USD":95000,"EUR":88000}`).
pub fn parse_mempool_price(body: &str, currency: &str) -> Option<f64> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    let val = v.get(currency)?;
    val.as_f64()
        .or_else(|| val.as_u64().map(|u| u as f64))
        .or_else(|| val.as_str().and_then(|s| s.parse::<f64>().ok()))
        .and_then(valid_price)
}

/// Parses Kraken `/0/public/Ticker?pair=XBT<CUR>` JSON
/// (e.g. `{"error":[],"result":{"XXBTZUSD":{"c":["95123.40000","0.01"]}}}`).
pub fn parse_kraken_price(body: &str, _currency: &str) -> Option<f64> {
    let v: serde_json::Value = serde_json::from_str(body).ok()?;
    if let Some(errs) = v.get("error").and_then(|e| e.as_array()) {
        if !errs.is_empty() {
            return None;
        }
    }
    let result = v.get("result")?.as_object()?;
    let (_, pair_obj) = result.iter().next()?;
    let last_trade = pair_obj.get("c")?.as_array()?.first()?;
    last_trade
        .as_str()
        .and_then(|s| s.parse::<f64>().ok())
        .or_else(|| last_trade.as_f64())
        .and_then(valid_price)
}

/// Combines primary (mempool.space onion) and secondary (Kraken over Tor) quotes.
pub fn combine_prices(
    currency: &str,
    mempool: Option<f64>,
    kraken: Option<f64>,
) -> FiatQuoteResult {
    let m = mempool.and_then(valid_price);
    let k = kraken.and_then(valid_price);
    match (m, k) {
        (Some(a), Some(b)) => {
            let max_v = a.max(b);
            let diff = (a - b).abs() / max_v;
            let unsure = diff > DISAGREE_THRESHOLD;
            FiatQuoteResult {
                currency: currency.to_string(),
                price: Some((a + b) * 0.5),
                mempool: Some(a),
                kraken: Some(b),
                unsure,
                error: None,
            }
        }
        (Some(a), None) => FiatQuoteResult {
            currency: currency.to_string(),
            price: Some(a),
            mempool: Some(a),
            kraken: None,
            unsure: false,
            error: None,
        },
        (None, Some(b)) => FiatQuoteResult {
            currency: currency.to_string(),
            price: Some(b),
            mempool: None,
            kraken: Some(b),
            unsure: false,
            error: None,
        },
        (None, None) => FiatQuoteResult {
            currency: currency.to_string(),
            price: None,
            mempool: None,
            kraken: None,
            unsure: false,
            error: Some("no_price_source_answered".into()),
        },
    }
}

fn http_get_over_socks(url: &str, socks: &str) -> Option<String> {
    let proxy = ureq::Proxy::new(format!("socks5://{socks}")).ok()?;
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(FETCH_TIMEOUT)
        .user_agent(TOR_BROWSER_UA)
        .build();
    let resp = agent
        .get(url)
        .set("Accept", "application/json")
        .call()
        .ok()?;
    let mut reader = resp.into_reader();
    let mut buf = Vec::with_capacity(4096);
    use std::io::Read;
    // Cap response body at 64 KiB so a misbehaving endpoint cannot exhaust memory.
    reader.by_ref().take(64 * 1024).read_to_end(&mut buf).ok()?;
    String::from_utf8(buf).ok()
}

/// Fetches BTC price in `currency` from mempool.space (onion) and Kraken (Tor exit) in parallel.
/// Never sends cookies, API keys, or persistent identifiers.
pub fn fetch_via_socks(
    currency_raw: &str,
    socks_mempool: &str,
    socks_kraken: &str,
) -> FiatQuoteResult {
    let cur = normalize_currency(currency_raw);
    let sm = socks_mempool.to_string();
    let sk = socks_kraken.to_string();
    let kraken_url = format!("https://api.kraken.com/0/public/Ticker?pair=XBT{cur}");

    let t_mempool = std::thread::Builder::new()
        .name("fiat-mempool".into())
        .spawn(move || {
            let body = http_get_over_socks(MEMPOOL_ONION_PRICES_URL, &sm)?;
            parse_mempool_price(&body, cur)
        });
    let t_kraken = std::thread::Builder::new()
        .name("fiat-kraken".into())
        .spawn(move || {
            let body = http_get_over_socks(&kraken_url, &sk)?;
            parse_kraken_price(&body, cur)
        });

    let m = t_mempool.ok().and_then(|h| h.join().ok()).flatten();
    let k = t_kraken.ok().and_then(|h| h.join().ok()).flatten();
    combine_prices(cur, m, k)
}

/// Fetches one OpenStreetMap raster tile (`z/x/y.png`) over Tor SOCKS5 with a fresh isolation
/// circuit. Never sends cookies, keys, or raw GPS; validates `z/x/y` bounds and PNG magic header.
pub fn fetch_osm_tile_via_socks(z: u32, x: u32, y: u32, socks: &str) -> Option<Vec<u8>> {
    if z > 19 {
        return None;
    }
    let limit = 1u32 << z;
    if x >= limit || y >= limit {
        return None;
    }
    let url = format!("https://tile.openstreetmap.org/{z}/{x}/{y}.png");
    let proxy = ureq::Proxy::new(format!("socks5://{socks}")).ok()?;
    let agent = ureq::AgentBuilder::new()
        .proxy(proxy)
        .timeout(Duration::from_secs(15))
        .user_agent(TOR_BROWSER_UA)
        .build();
    let resp = agent.get(&url).set("Accept", "image/png").call().ok()?;
    let mut reader = resp.into_reader();
    let mut buf = Vec::with_capacity(16 * 1024);
    use std::io::Read;
    // Cap tile payload at 512 KiB.
    reader.by_ref().take(512 * 1024).read_to_end(&mut buf).ok()?;
    if buf.len() < 8 || &buf[..4] != b"\x89PNG" {
        return None;
    }
    Some(buf)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parse_mempool_and_kraken_quotes() {
        let m_json = r#"{"time":1700000000,"USD":95120,"EUR":88210,"GBP":75100}"#;
        assert_eq!(parse_mempool_price(m_json, "USD"), Some(95120.0));
        assert_eq!(parse_mempool_price(m_json, "EUR"), Some(88210.0));
        assert_eq!(parse_mempool_price(m_json, "JPY"), None);

        let k_json = r#"{"error":[],"result":{"XXBTZUSD":{"a":["95200.0","1","1"],"c":["95180.50000","0.002"]}}}"#;
        assert_eq!(parse_kraken_price(k_json, "USD"), Some(95180.5));

        let k_err = r#"{"error":["EQuery:Unknown asset pair"],"result":{}}"#;
        assert_eq!(parse_kraken_price(k_err, "USD"), None);
    }

    #[test]
    fn combine_within_2pct_uses_median_and_marks_sure() {
        let r = combine_prices("USD", Some(100_000.0), Some(101_000.0));
        assert_eq!(r.price, Some(100_500.0));
        assert!(!r.unsure);
        assert_eq!(r.error, None);
    }

    #[test]
    fn combine_over_2pct_keeps_both_and_marks_unsure() {
        let r = combine_prices("USD", Some(100_000.0), Some(103_500.0));
        assert!(r.unsure);
        assert_eq!(r.mempool, Some(100_000.0));
        assert_eq!(r.kraken, Some(103_500.0));
    }

    #[test]
    fn combine_handles_single_source_and_failures() {
        let only_m = combine_prices("EUR", Some(88_000.0), None);
        assert_eq!(only_m.price, Some(88_000.0));
        assert!(!only_m.unsure);

        let only_k = combine_prices("EUR", None, Some(88_500.0));
        assert_eq!(only_k.price, Some(88_500.0));
        assert!(!only_k.unsure);

        let none = combine_prices("USD", Some(-1.0), Some(f64::NAN));
        assert_eq!(none.price, None);
        assert!(none.error.is_some());
    }
}
