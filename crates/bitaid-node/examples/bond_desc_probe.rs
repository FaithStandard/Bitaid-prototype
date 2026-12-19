//! Prints each test bond's address and its exported fallback descriptor (H=<height> overrides the
//! fallback height). Check with bitcoind: `deriveaddresses` on the descriptor must give the same address.
use bitaid_node::external_bond::ExternalBondDescriptor;
use bitcoin::secp256k1::{Keypair, Secp256k1, SecretKey};
fn xo(seed: u8) -> String {
    let secp = Secp256k1::new();
    Keypair::from_secret_key(&secp, &SecretKey::from_slice(&[seed; 32]).unwrap())
        .x_only_public_key()
        .0
        .to_string()
}
fn main() {
    for n in [1usize, 2] {
        let d = ExternalBondDescriptor {
            scoped_keys: (0..n).map(|i| xo(0x11 + i as u8)).collect(),
            scoped_threshold: n,
            cold_key: xo(0x33),
            oracle_key: xo(0x44),
            fallback_height: std::env::var("H")
                .ok()
                .and_then(|v| v.parse().ok())
                .unwrap_or(950_000),
            sats: 1_000_000,
            scoped_secret_hex: None,
            cold_origin: None,
        };
        println!(
            "{} {}",
            d.address(bitcoin::Network::Regtest).unwrap(),
            d.public_fallback_descriptor()
        );
    }
}
