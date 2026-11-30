//! TOK1B consensus hardening: the stricter signature and VRF rules that apply ONLY on a
//! TOK1B genesis.
//!
//! WHAT SWITCHES ON (from block 0 of a listed genesis; there is no height, because the
//! TOK1B genesis is a new chain and nothing before its block 0 is ever judged):
//!   * block signatures and the 0x0120 precompile use [`crate::crypto::verify_ed25519_strict`]
//!     (canonical key and signature encodings, no small-order or mixed-order key, canonical
//!     S, no small-order R);
//!   * the block VRF is RFC 9381 ECVRF-P256-SHA256-TAI checked against the VRF key bound
//!     to the proposer in the validator registry, never a key carried in the block.
//!
//! WHAT DOES NOT CHANGE: every genesis that exists today (r1005, r1006, r1007 and every
//! devnet profile) has no entry, so those rules stay exactly as they were. The table is
//! keyed by (chain id, block-0 hash) like [`crate::hardening::GENESIS_ACTIVATIONS`],
//! because r1005..r1007 and the TOK1B genesis all run chain id 40204. There is no env or
//! config override: a node that switched the rules on by itself would fork from its peers.
//!
//! The TOK1B genesis entry is added by GEN-S1 (the block-0 builder) together with its other
//! per-genesis tables. Until then [`TOK1B_HARDENED_GENESES`] is empty.
//!
//! One process-wide store, published once at start-up by [`init_for_genesis`] before any
//! component that reads it is built.

use std::sync::atomic::{AtomicBool, Ordering};

/// The geneses on which the TOK1B hardening applies, as (chain id, block-0 hash).
/// Empty until GEN-S1 adds the TOK1B genesis (owner merge).
pub const TOK1B_HARDENED_GENESES: &[(u64, [u8; 32])] = &[];

static ACTIVE: AtomicBool = AtomicBool::new(false);

/// Whether `(chain_id, genesis)` is a TOK1B genesis in `table`. No genesis known: `false`.
pub fn listed_in(table: &[(u64, [u8; 32])], chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    genesis.is_some_and(|g| table.iter().any(|(c, h)| *c == chain_id && h == g))
}

/// Whether the TOK1B hardening governs a node on `chain_id` with block 0 `genesis`.
pub fn is_tok1b_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    listed_in(TOK1B_HARDENED_GENESES, chain_id, genesis)
}

/// Resolve from the compiled table and publish process-wide. Returns the published value.
pub fn init_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    let on = is_tok1b_genesis(chain_id, genesis);
    ACTIVE.store(on, Ordering::SeqCst);
    on
}

/// The process-wide value: `true` only on a TOK1B genesis. Default `false`.
pub fn active() -> bool {
    ACTIVE.load(Ordering::SeqCst)
}

/// Whether this build feeds the registry-bound VRF keys into block admission
/// (`VrfProposerSelector::record_bound_vrf_keys`, from registry_sync's ValidatorRegistryV2
/// view: `keySetOf(tokenId)` at block 0 and at every snapshot). On a TOK1B genesis a block
/// whose proposer has no bound key is invalid, so without the feed every block would be
/// refused. The change that wires the feed sets this to `true`.
pub const BOUND_VRF_KEY_FEED_WIRED: bool = false;

/// Start-up precondition: a node refuses to start on a TOK1B genesis (`active`) unless the
/// bound VRF key feed is wired in this build. Named precondition of the GEN-S1 change that
/// lists the TOK1B genesis.
pub fn check_ready(active: bool, feed_wired: bool) -> Result<(), String> {
    if active && !feed_wired {
        return Err(
            "TOK1B consensus hardening is active for this genesis, but this build \
                    does not feed registry-bound VRF keys to block admission \
                    (registry_sync ValidatorRegistryV2 keySetOf -> record_bound_vrf_keys); \
                    refusing to start"
                .to_string(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_release_genesis_is_hardened() {
        for (chain_id, genesis) in crate::hardening::RELEASE_GENESIS {
            assert!(
                !is_tok1b_genesis(*chain_id, Some(genesis)),
                "release genesis 0x{} must keep its rules",
                hex::encode(genesis)
            );
        }
        assert!(!is_tok1b_genesis(
            40204,
            Some(&crate::hardening::R1007_GENESIS)
        ));
        assert!(!is_tok1b_genesis(40204, None));
    }

    #[test]
    fn start_up_refuses_a_tok1b_genesis_without_the_bound_key_feed() {
        assert!(check_ready(true, false).is_err());
        assert!(check_ready(true, true).is_ok());
        assert!(check_ready(false, false).is_ok());
        // Every genesis in this release: not active, so the precondition never blocks.
        assert!(check_ready(active(), BOUND_VRF_KEY_FEED_WIRED).is_ok());
    }

    #[test]
    fn a_listed_genesis_matches_on_chain_id_and_hash_only() {
        let table = [(40204u64, [7u8; 32])];
        assert!(listed_in(&table, 40204, Some(&[7u8; 32])));
        assert!(!listed_in(&table, 40205, Some(&[7u8; 32])));
        assert!(!listed_in(&table, 40204, Some(&[8u8; 32])));
        assert!(!listed_in(&table, 40204, None));
    }
}
