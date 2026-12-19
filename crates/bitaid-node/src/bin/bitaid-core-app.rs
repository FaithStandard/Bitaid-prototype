//! Bitaid Core app binary (`design/core_app.md`): background service + local browser dashboard.
//!
//! Usage:
//!   bitaid-core-app [--data-dir DIR] [--bind 127.0.0.1:7490] [--lan]
//!                   [--rpc http://user:pass@127.0.0.1:38332] [--wallet w]
//!                   [--onion xxxx.onion:7477] [--tip-sources a.onion:7477,b.onion:7477]
//!                   [--tier2-bind 127.0.0.1:7482] [--pool-key 64-hex]
//!                   [--profile pc|phone] [--include-test-wallet]

use bitaid_node::core_app::{self, CoreAppConfig, DeviceProfile};
use std::path::PathBuf;

fn main() {
    let args: Vec<String> = std::env::args().skip(1).collect();
    let mut data_dir = PathBuf::from(
        std::env::var("BITAID_CORE_DATA").unwrap_or_else(|_| "./bitaid-core-data".into()),
    );
    let mut http_bind =
        std::env::var("BITAID_CORE_BIND").unwrap_or_else(|_| "127.0.0.1:7490".into());
    let mut lan = false;
    let mut rpc_url = std::env::var("BITAID_RPC")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut wallet = std::env::var("BITAID_WALLET").unwrap_or_else(|_| "w".into());
    let mut onion_peer = std::env::var("BITAID_CORE_ONION").unwrap_or_default();
    let mut tip_sources = std::env::var("BITAID_TIP_SOURCES").unwrap_or_default();
    let mut tier2_bind = std::env::var("BITAID_TIER2_BIND")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut pinned_pool_key = std::env::var("BITAID_PINNED_POOL_KEY")
        .ok()
        .filter(|s| !s.trim().is_empty());
    let mut include_test_wallet = false;
    let mut profile = DeviceProfile::Pc;

    let mut i = 0;
    while i < args.len() {
        match args[i].as_str() {
            "--data-dir" if i + 1 < args.len() => {
                data_dir = PathBuf::from(&args[i + 1]);
                i += 2;
            }
            "--bind" if i + 1 < args.len() => {
                http_bind = args[i + 1].clone();
                i += 2;
            }
            "--lan" => {
                lan = true;
                if http_bind.starts_with("127.0.0.1:") {
                    http_bind = http_bind.replacen("127.0.0.1:", "0.0.0.0:", 1);
                }
                i += 1;
            }
            "--rpc" if i + 1 < args.len() => {
                rpc_url = Some(args[i + 1].clone());
                i += 2;
            }
            "--wallet" if i + 1 < args.len() => {
                wallet = args[i + 1].clone();
                i += 2;
            }
            "--onion" if i + 1 < args.len() => {
                onion_peer = args[i + 1].clone();
                i += 2;
            }
            "--tip-sources" if i + 1 < args.len() => {
                tip_sources = args[i + 1].clone();
                i += 2;
            }
            "--tier2-bind" if i + 1 < args.len() => {
                tier2_bind = Some(args[i + 1].clone());
                i += 2;
            }
            "--pool-key" if i + 1 < args.len() => {
                pinned_pool_key = Some(args[i + 1].clone());
                i += 2;
            }
            "--profile" if i + 1 < args.len() => {
                profile = if args[i + 1].eq_ignore_ascii_case("phone") {
                    DeviceProfile::RecycledPhone
                } else {
                    DeviceProfile::Pc
                };
                i += 2;
            }
            "--include-test-wallet" => {
                include_test_wallet = true;
                i += 1;
            }
            "--help" | "-h" => {
                eprintln!(
                    "bitaid-core-app [--data-dir DIR] [--bind 127.0.0.1:7490] [--lan]\n\
                     \x20               [--rpc URL] [--wallet w] [--onion ONION:PORT]\n\
                     \x20               [--tip-sources LIST] [--tier2-bind 127.0.0.1:7482]\n\
                     \x20               [--pool-key 64-HEX] [--profile pc|phone]\n\
                     \x20               [--include-test-wallet]"
                );
                return;
            }
            other => {
                eprintln!("unknown argument: {other}");
                std::process::exit(2);
            }
        }
    }

    let is_loopback = http_bind.starts_with("127.0.0.1:") || http_bind.starts_with("[::1]:");
    let lan_code = if lan || !is_loopback {
        Some(
            std::env::var("BITAID_CORE_LAN_CODE")
                .ok()
                .filter(|s| !s.trim().is_empty())
                .unwrap_or_else(core_app::generate_lan_code),
        )
    } else {
        None
    };

    let cfg = CoreAppConfig {
        data_dir,
        http_bind,
        lan_code,
        rpc_url,
        wallet,
        onion_peer,
        tip_sources,
        tier2_bind,
        pinned_pool_key,
        include_test_wallet_in_pairing: include_test_wallet,
        profile,
    };

    if let Err(e) = core_app::run(cfg) {
        eprintln!("bitaid-core-app error: {e}");
        std::process::exit(1);
    }
}
