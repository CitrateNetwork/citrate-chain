// citrate/core/execution/src/tok1b_exec.rs
//
// TOK1B execution rule: plain transfers to code accounts run the EVM call path.
//
// A transaction with EMPTY calldata is parsed as a value transfer. Under this
// rule, when its recipient has code or is a precompile REVM registers, the
// executor runs it through the ordinary call path (`execute_call`: the Citrate
// call base, then REVM, which runs `receive()` / `fallback()` or the precompile
// and owns the value), as Ethereum does. A recipient without code stays the
// 21,000-gas transfer.
//
// The rule is keyed to a genesis, like the TOK1B emission profile: it applies
// ONLY on a (chain id, block-0 hash) listed in [`TOK1B_EXEC_GENESES`]. r1005,
// r1006 and r1007 all run chain id 40204 and have no entry, so they keep the
// legacy transfer rule exactly and replay unchanged. The TOK1B genesis entry is
// added by GEN-S1 (the block-0 builder, owner merge), which also binds the rule
// into that genesis's consensus fingerprint. Until then the table is empty and
// the rule is off on every node.
//
// Data source: the compiled table [`TOK1B_EXEC_GENESES`] in this file, resolved
// once at node start (`init_for_genesis`) against the genesis the node loaded.

use std::sync::atomic::{AtomicBool, Ordering};

/// Geneses (chain id, block-0 hash) that run the TOK1B execution rule: the network cut's
/// genesis (`citrate_consensus::tok1b_cut`).
pub const TOK1B_EXEC_GENESES: &[(u64, [u8; 32])] = &[(
    citrate_consensus::tok1b_cut::CHAIN_ID,
    citrate_consensus::tok1b_cut::GENESIS,
)];

static CODE_ACCOUNT_TRANSFERS: AtomicBool = AtomicBool::new(false);

/// Whether the rule applies to a node on `chain_id` whose block 0 is `genesis` (pure).
/// No genesis loaded, or a genesis without an entry: `false`.
/// A rehearsal TOK1B genesis this process registered (N1-4,
/// `citrate_consensus::tok1b_hardening::register_rehearsal_genesis`) runs the rule too.
pub fn rule_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    rule_for_genesis_with(
        citrate_consensus::tok1b_hardening::registered_rehearsal().as_ref(),
        chain_id,
        genesis,
    )
}

/// [`rule_for_genesis`] against the rehearsal `rehearsal` (pure).
pub fn rule_for_genesis_with(
    rehearsal: Option<&citrate_consensus::tok1b_hardening::RehearsalGenesis>,
    chain_id: u64,
    genesis: Option<&[u8; 32]>,
) -> bool {
    genesis.is_some_and(|g| {
        TOK1B_EXEC_GENESES
            .iter()
            .any(|(c, h)| *c == chain_id && h == g)
    }) || citrate_consensus::tok1b_hardening::rehearsal_in(rehearsal, chain_id, genesis).is_some()
}

/// Publish the rule for the genesis this node loaded, before any execution
/// component is built. Returns whether it is on.
pub fn init_for_genesis(chain_id: u64, genesis: Option<&[u8; 32]>) -> bool {
    let on = rule_for_genesis(chain_id, genesis);
    set_code_account_transfers(on);
    on
}

/// Publish the rule process-wide (node start-up and tests).
pub fn set_code_account_transfers(on: bool) {
    CODE_ACCOUNT_TRANSFERS.store(on, Ordering::SeqCst);
}

/// Whether empty-calldata transactions to code accounts and precompiles take the
/// EVM call path on this node.
pub fn code_account_transfers_active() -> bool {
    CODE_ACCOUNT_TRANSFERS.load(Ordering::SeqCst)
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS};

    #[test]
    fn no_release_genesis_runs_the_rule() {
        assert!(!rule_for_genesis(40204, Some(&R1006_GENESIS)));
        assert!(!rule_for_genesis(40204, Some(&R1007_GENESIS)));
        assert!(!rule_for_genesis(40204, None));
        assert!(!rule_for_genesis(40204, Some(&[0u8; 32])));
    }

    #[test]
    fn table_holds_no_release_genesis() {
        for (_, g) in TOK1B_EXEC_GENESES {
            assert_ne!(*g, R1006_GENESIS);
            assert_ne!(*g, R1007_GENESIS);
        }
    }

    /// N1-4 (GENESIS-NODE): the TOK1B execution rule is on for a registered rehearsal TOK1B
    /// genesis, for its own (chain id, hash) only.
    #[test]
    fn a_rehearsal_tok1b_genesis_runs_the_execution_rule() {
        let r = citrate_consensus::tok1b_hardening::RehearsalGenesis {
            chain_id: 40204,
            genesis_hash: [0x5a; 32],
            genesis_hash_recorder: [0x42; 20],
            pq_account_factory: [0x43; 20],
            entry_point: [0x44; 20],
            membership_mint: [0x45; 20],
        };
        assert!(rule_for_genesis_with(Some(&r), 40204, Some(&[0x5a; 32])));
        assert!(!rule_for_genesis_with(Some(&r), 40204, Some(&[0x5b; 32])));
        assert!(!rule_for_genesis_with(Some(&r), 1337, Some(&[0x5a; 32])));
        assert!(!rule_for_genesis_with(Some(&r), 40204, None));
        assert!(!rule_for_genesis_with(None, 40204, Some(&[0x5a; 32])));
    }
}
