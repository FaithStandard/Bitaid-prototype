//! Test harness: runs the phone side of one-time pairing against a Core (regtest only).
//!   pair_probe PEER CORE_PUBKEY_HEX PHONE_SECRET_HEX TOKEN_HEX
//! Prints `OK <detail>` or `ERR <detail>` and exits 0 / 1.
fn main() {
    let a: Vec<String> = std::env::args().skip(1).collect();
    if a.len() != 4 {
        eprintln!("usage: pair_probe PEER CORE_PUBKEY PHONE_SECRET TOKEN");
        std::process::exit(2);
    }
    match bitaid_node::light_client::pair_with_core(&a[0], &a[1], &a[2], &a[3], None) {
        Ok(d) => println!("OK {d}"),
        Err(e) => {
            println!("ERR {e}");
            std::process::exit(1);
        }
    }
}
