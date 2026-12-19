//! The script outputs of Specification Appendix B.1. None has a key path; every leaf that can
//! move funds before the fallback needs two keys, one of them the oracle pool's.
use crate::scripts::{after_height, after_relative, nums, policy_and, two_keys, KeyPolicy};
use crate::tree::ScriptTree;
use bitcoin::secp256k1::{Secp256k1, Verification};
use bitcoin::XOnlyPublicKey;

/// Leaf indices of the funding output.
pub mod funding_leaf {
    /// Caller's wallet key + oracle co-signature (withdrawal while no alert is open).
    pub const WITHDRAW: usize = 0;
    /// Caller's scoped key + oracle co-signature (the template's incident transaction).
    pub const ACCEPT: usize = 1;
    /// Wallet key alone after the fallback height.
    pub const FALLBACK: usize = 2;
    /// Output A only: the oracle with a majority of the stall committee (§3.6, [`crate::stall`]).
    pub const STALL: usize = 3;
}

/// Caller's funding output: deposit, bounty and reward before any incident.
pub fn funding<C: Verification>(
    secp: &Secp256k1<C>,
    wallet: &XOnlyPublicKey,
    scoped: &XOnlyPublicKey,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            two_keys(wallet, oracle),
            two_keys(scoped, oracle),
            after_height(fallback_height, wallet),
        ],
    )
}

/// Leaf indices of the bond output.
pub mod bond_leaf {
    /// Operator's scoped key + oracle co-signature: pre-signed forfeitures only.
    pub const FORFEIT: usize = 0;
    /// Operator's cold wallet key + oracle co-signature: withdrawal after the hold.
    pub const WITHDRAW: usize = 1;
    /// Cold key alone after the fallback height.
    pub const FALLBACK: usize = 2;
}

/// A bond: responder, arbitrator, archivist or delegate.
pub fn bond<C: Verification>(
    secp: &Secp256k1<C>,
    scoped: &XOnlyPublicKey,
    cold: &XOnlyPublicKey,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            two_keys(scoped, oracle),
            two_keys(cold, oracle),
            after_height(fallback_height, cold),
        ],
    )
}

/// Leaf indices of an insurer buffer.
pub mod buffer_leaf {
    /// Client's scoped key + oracle co-signature: draws into incidents and the client's forfeitures.
    pub const DRAW: usize = 0;
    /// Insurer's wallet key + oracle co-signature: withdrawal when the layer backs nothing open.
    pub const WITHDRAW: usize = 1;
    /// Insurer's key alone after the fallback height.
    pub const FALLBACK: usize = 2;
}

/// An insurer buffer layer behind a client.
pub fn buffer<C: Verification>(
    secp: &Secp256k1<C>,
    client_scoped: &XOnlyPublicKey,
    insurer: &XOnlyPublicKey,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            two_keys(client_scoped, oracle),
            two_keys(insurer, oracle),
            after_height(fallback_height, insurer),
        ],
    )
}

/// Funding output whose scoped key is held on several devices (e.g. any 2 of phone, node, delegate).
pub fn funding_with<C: Verification>(
    secp: &Secp256k1<C>,
    wallet: &XOnlyPublicKey,
    scoped: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            two_keys(wallet, oracle),
            policy_and(scoped, oracle),
            after_height(fallback_height, wallet),
        ],
    )
}

/// Bond whose scoped key is held on several devices (e.g. both of an arbitrator's node and phone).
pub fn bond_with<C: Verification>(
    secp: &Secp256k1<C>,
    scoped: &KeyPolicy,
    cold: &XOnlyPublicKey,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            policy_and(scoped, oracle),
            two_keys(cold, oracle),
            after_height(fallback_height, cold),
        ],
    )
}

/// Leaf indices of a case's seizure output.
pub mod seizure_leaf {
    /// k of the case's archivists + the oracle pool: the distribution of Specification §12.
    pub const DISTRIBUTE: usize = 0;
    /// The case's parties' key, the last resort: after the longest relative timelock a script can
    /// state (65,535 blocks, about fifteen months), and never before the pool's.
    pub const FALLBACK: usize = 1;
    /// The oracle pool with a majority of the case's parties, after the relative timelock (one
    /// year): if the case's archivists are gone, the pool pays out the seizure by its replay of the
    /// case, so no single party, the penalized one included, holds a veto over it; and the pool never
    /// spends alone, so even a captured majority of it cannot pay the seizure to itself.
    pub const POOL: usize = 2;
}

/// A case's seizure output (Specification §12, Appendix B.1): seized money that cannot be paid
/// directly when the forfeiture is pre-signed waits here. Spending it needs two independent groups —
/// a threshold of the case's archivists and the oracle pool — or, after `relative_lock`, the oracle
/// pool with a majority of the case's parties (`parties`), or, last, after twice that (at most
/// 65,535 blocks), the parties' (aggregate) key.
pub fn seizure<C: Verification>(
    secp: &Secp256k1<C>,
    archivists: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    harmed: &XOnlyPublicKey,
    parties: &KeyPolicy,
    relative_lock: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            policy_and(archivists, oracle),
            after_relative(relative_lock.saturating_mul(2).min(0xffff), harmed),
            crate::scripts::after_relative_script(relative_lock, &policy_and(parties, oracle)),
        ],
    )
}

/// Maximum BIP68 block-based relative recovery delay for protected outputs (Appendix B.1).
pub const PROTECTED_COLD_DELAY: u32 = 65_535;

/// Leaf indices of a protected distribution output (Appendix B.1 / §11.7.1).
pub mod protected_leaf {
    /// Threshold of the case's committed archivists + the oracle pool: signs the distribution child first.
    pub const DISTRIBUTE: usize = 0;
    /// Original source owner's cold key alone after `PROTECTED_COLD_DELAY` blocks relative to parent confirmation.
    pub const RECOVERY: usize = 1;
}

/// Protected distribution output (Appendix B.1): no key path (`NUMS`), ordinary spend needs the
/// oracle pool and a majority of committed archivists, and fallback returns to `source_cold` after
/// `PROTECTED_COLD_DELAY` blocks (`65,535`, about 15 months). No claimant-only branch exists.
pub fn protected<C: Verification>(
    secp: &Secp256k1<C>,
    archivists: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    source_cold: &XOnlyPublicKey,
) -> ScriptTree {
    protected_with_delay(secp, archivists, oracle, source_cold, PROTECTED_COLD_DELAY)
}

/// Same as [`protected`] with an explicit BIP68 block delay (`1..=65_535`) for boundary tests.
pub fn protected_with_delay<C: Verification>(
    secp: &Secp256k1<C>,
    archivists: &KeyPolicy,
    oracle: &XOnlyPublicKey,
    source_cold: &XOnlyPublicKey,
    cold_delay: u32,
) -> ScriptTree {
    assert!(
        (1..=0xffff).contains(&cold_delay),
        "invalid BIP68 block delay"
    );
    ScriptTree::new(
        secp,
        nums(),
        vec![
            policy_and(archivists, oracle),
            after_relative(cold_delay, source_cold),
        ],
    )
}

/// Insurer buffer whose client's scoped key is held on several devices.
pub fn buffer_with<C: Verification>(
    secp: &Secp256k1<C>,
    client_scoped: &KeyPolicy,
    insurer: &XOnlyPublicKey,
    oracle: &XOnlyPublicKey,
    fallback_height: u32,
) -> ScriptTree {
    ScriptTree::new(
        secp,
        nums(),
        vec![
            policy_and(client_scoped, oracle),
            two_keys(insurer, oracle),
            after_height(fallback_height, insurer),
        ],
    )
}
