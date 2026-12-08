//! Mutation-harness sanity (feature `mutation`): for every constraint id k, the AIR with
//! constraint k deleted ACCEPTS forge(k), while the full AIR rejects it. This proves each
//! forgery isolates exactly one constraint, so the per-mutant CI loop
//! (scripts/ci/stark_mutation.sh) is meaningful.

mod common;

use citrate_stark::membership::*;
use common::*;

#[test]
fn each_forgery_is_accepted_only_by_its_mutant() {
    let (w, st) = fixture(42);
    let full = MembershipAir::new();
    let mut bad = vec![];
    for k in 0..NUM_CONSTRAINTS {
        let (rows, pv) = forge(k, &w, &st);
        let mutant = MembershipAir::without_constraint(k);
        if air_ok(&full, &rows, &pv) || !air_ok(&mutant, &rows, &pv) {
            bad.push(k);
        }
    }
    assert!(
        bad.is_empty(),
        "forgeries that do not isolate their constraint: {bad:?}"
    );
}

#[test]
fn honest_trace_satisfies_every_mutant() {
    let (w, st) = fixture(3);
    let rows = honest_rows(&w, &st.scope);
    for k in [
        0,
        95,
        96,
        118,
        119,
        214,
        C2_DIR_BOOL,
        C3_S_CONST,
        C4_LEAF,
        C5_NODE_A,
        C6_NODE_ABSORB,
        C7_CHAIN,
        C8_ROOT,
        C9_NULL_A,
        C10_NULL_ABSORB,
        C11_NULL_OUT,
        NUM_CONSTRAINTS - 1,
    ] {
        assert!(
            air_ok(
                &MembershipAir::without_constraint(k),
                &rows,
                &st.public_values()
            ),
            "mutant {k}"
        );
    }
}
