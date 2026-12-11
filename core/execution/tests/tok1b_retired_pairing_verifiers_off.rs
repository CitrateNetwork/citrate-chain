// citrate/core/execution/tests/tok1b_retired_pairing_verifiers_off.rs
//
// B21 G4/G5, the other side: on every genesis that is not TOK1B (r1007 replay, devnets) the
// TOK1B retirement of 0x0108 / 0x0130 does not apply, so their behaviour is exactly what it
// was. The TOK1B flag is process-wide and never published in this binary (default false).

use citrate_execution::precompiles::{
    execute_pure_at, retired_on_this_genesis, TOK1B_RETIRED_PRECOMPILE_ADDRESSES,
};
use citrate_execution::types::Address;

#[test]
fn nothing_is_retired_off_tok1b() {
    assert!(!citrate_consensus::tok1b_hardening::active());
    for a in TOK1B_RETIRED_PRECOMPILE_ADDRESSES {
        assert!(!retired_on_this_genesis(&a));
        for hardened in [false, true] {
            // Whatever the pre-existing result is (a feature-absent error, a decode error or
            // a verdict), it is never the TOK1B retirement.
            if let Err(e) = execute_pure_at(&Address(a), &[0u8; 64], 10_000_000, hardened) {
                assert!(!e.to_string().contains("TOK1B"), "{e}");
            }
        }
    }
}
