//! Shared fixtures and forgeries for the membership AIR tests (AIR_MEMBERSHIP_V2).
//!
//! `forge(k, ..)` builds, for every constraint id `k`, a trace and public values that
//! violate exactly constraint `k` and nothing else. So the original AIR must reject it
//! (`tests/membership_air.rs::every_constraint_has_a_rejected_forgery`), and the AIR with
//! constraint `k` deleted accepts it (`tests/mutation_sanity.rs`). Under the mutation
//! harness (scripts/ci/stark_mutation.sh) deleting any single constraint therefore makes
//! at least one test fail.

#![allow(dead_code, clippy::needless_range_loop)]

use citrate_stark::membership::*;
use citrate_stark::poseidon2::{F, P2_CONSTRAINTS};
use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::StdRng;

pub const SCOPE: [u32; SCOPE_LIMBS] = [11, 22, 33, 44, 55, 66, 77, 88, 99, 110, 121];

pub fn fixture(seed: u64) -> (Witness, Statement) {
    let mut rng = StdRng::seed_from_u64(seed);
    let w = random_witness(&mut rng);
    let st = Statement::for_witness(&w, felts(SCOPE), felts([1, 2, 3, 4, 5, 6, 7, 8]));
    (w, st)
}

pub fn other_secret(seed: u64) -> Digest {
    random_witness(&mut StdRng::seed_from_u64(seed)).s
}

pub fn air_ok(air: &MembershipAir, rows: &[RowSpec], pv: &[F]) -> bool {
    check_all_constraints(air, &build_trace(rows), pv, Some(1)).is_ok()
}

/// Recomputes the rows after `from` honestly (see `membership::rechain`) and writes the
/// resulting root and nullifier into `pv`.
pub fn rechain_into(rows: &mut [RowSpec], from: usize, pv: &mut Statement) {
    let (root, null) = rechain(rows, from, &pv.scope.clone());
    pv.root = root;
    pv.nullifier = null;
}

/// Sets a NODE_A row's input from its own cur/sib/dir (the left child and IV_NODE).
pub fn reset_node_a(rows: &mut [RowSpec], r: usize) {
    let (left, _) = mux(&rows[r].cur, &rows[r].sib, rows[r].dir);
    rows[r].input = node_input_a(&left);
}

/// A padding row: its Poseidon2 output feeds nothing.
pub const PAD_ROW: usize = 60;
/// Rows used by the forgeries.
const NODE_A_ROW: usize = row_node_a(2);
const NODE_B_ROW: usize = row_node_b(3);
const CHAIN_ROW: usize = row_node_a(4);
const DIR_ROW: usize = row_node_a(5);

/// A trace + public values violating exactly constraint `k` of the original AIR.
pub fn forge(k: usize, w: &Witness, st: &Statement) -> (Vec<RowSpec>, Vec<F>) {
    let mut rows = honest_rows(w, &st.scope);
    let mut pv = st.clone();
    if k < P2_CONSTRAINTS {
        // C1: one round equation off by one, carried through the rest of the permutation.
        rows[PAD_ROW].fault = Some((k, F::ONE));
    } else if k == C2_DIR_BOOL {
        // dir = 2 extrapolates both mux outputs off the {cur, sib} pair.
        rows[DIR_ROW].dir = F::TWO;
        reset_node_a(&mut rows, DIR_ROW);
        rechain_into(&mut rows, DIR_ROW, &mut pv);
    } else if (C3_S_CONST..C4_LEAF).contains(&k) {
        // s changes between the root row and the nullifier rows: fresh nullifier.
        let i = k - C3_S_CONST;
        for r in rows.iter_mut().skip(ROW_NULL_A) {
            r.s[i] += F::ONE;
        }
        rechain_into(&mut rows, ROW_ROOT, &mut pv);
    } else if (C4_LEAF..C5_NODE_A).contains(&k) {
        rows[ROW_LEAF].input[k - C4_LEAF] += F::ONE;
        rechain_into(&mut rows, ROW_LEAF, &mut pv);
    } else if (C5_NODE_A..C6_NODE_ABSORB).contains(&k) {
        rows[NODE_A_ROW].input[k - C5_NODE_A] += F::ONE;
        rechain_into(&mut rows, NODE_A_ROW, &mut pv);
    } else if (C6_NODE_ABSORB..C7_CHAIN).contains(&k) {
        rows[NODE_B_ROW].input[k - C6_NODE_ABSORB] += F::ONE;
        rechain_into(&mut rows, NODE_B_ROW, &mut pv);
    } else if (C7_CHAIN..C8_ROOT).contains(&k) {
        rows[CHAIN_ROW].cur[k - C7_CHAIN] += F::ONE;
        reset_node_a(&mut rows, CHAIN_ROW);
        rechain_into(&mut rows, CHAIN_ROW, &mut pv);
    } else if (C8_ROOT..C9_NULL_A).contains(&k) {
        pv.root[k - C8_ROOT] += F::ONE;
    } else if (C9_NULL_A..C10_NULL_ABSORB).contains(&k) {
        rows[ROW_NULL_A].input[k - C9_NULL_A] += F::ONE;
        rechain_into(&mut rows, ROW_NULL_A, &mut pv);
    } else if (C10_NULL_ABSORB..C11_NULL_OUT).contains(&k) {
        rows[ROW_NULL_B].input[k - C10_NULL_ABSORB] += F::ONE;
        rechain_into(&mut rows, ROW_NULL_B, &mut pv);
    } else if (C11_NULL_OUT..NUM_CONSTRAINTS).contains(&k) {
        pv.nullifier[k - C11_NULL_OUT] += F::ONE;
    } else {
        panic!("no constraint {k}");
    }
    (rows, pv.public_values())
}
