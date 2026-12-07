//! Shared fixtures and forgeries for the membership AIR tests.
//!
//! `forge(k, ..)` builds, for every constraint id `k`, a trace and public values that
//! violate exactly constraint `k` and nothing else. So the original AIR must reject it
//! (`tests/membership_air.rs::every_constraint_has_a_rejected_forgery`), and the AIR with
//! constraint `k` deleted accepts it (`tests/mutation_sanity.rs`). Under the mutation
//! harness (scripts/ci/stark_mutation.sh) deleting any single constraint therefore makes
//! at least one test fail.

#![allow(dead_code, clippy::needless_range_loop)]

use citrate_stark::membership::*;
use citrate_stark::poseidon2::{self, F, P2_CONSTRAINTS, WIDTH};
use p3_air::check_all_constraints;
use p3_field::PrimeCharacteristicRing;
use rand::SeedableRng;
use rand::rngs::StdRng;

pub fn fixture(seed: u64) -> (Witness, Statement) {
    let mut rng = StdRng::seed_from_u64(seed);
    let w = random_witness(&mut rng);
    let st = Statement::for_witness(
        &w,
        felts([11, 22, 33, 44, 55, 66, 77]),
        felts([1, 2, 3, 4, 5, 6, 7, 8]),
    );
    (w, st)
}

pub fn other_secret(seed: u64) -> Digest {
    random_witness(&mut StdRng::seed_from_u64(seed)).s
}

pub fn air_ok(air: &MembershipAir, rows: &[RowSpec], pv: &[F]) -> bool {
    check_all_constraints(air, &build_trace(rows), pv, Some(1)).is_ok()
}

/// Recomputes the path above row `from` (whose input is already set) honestly and
/// returns the resulting root (the truncated output of row DEPTH).
pub fn rechain(rows: &mut [RowSpec], from: usize) -> Digest {
    let mut cur = trunc(poseidon2::permute(rows[from].input));
    for r in from + 1..=DEPTH {
        rows[r].cur = cur;
        rows[r].input = node_input(&cur, &rows[r].sib, rows[r].dir == F::ONE);
        cur = trunc(poseidon2::permute(rows[r].input));
    }
    cur
}

/// A padding row: its Poseidon2 output feeds nothing.
pub const PAD_ROW: usize = 30;
/// Node rows used by the forgeries (level = row - 1).
const NODE_ROW: usize = 4;
const CHAIN_ROW: usize = 5;
const DIR_ROW: usize = 6;

/// A trace + public values violating exactly constraint `k` of the original AIR.
pub fn forge(k: usize, w: &Witness, st: &Statement) -> (Vec<RowSpec>, Vec<F>) {
    let mut rows = honest_rows(w, &st.scope);
    let mut pv = st.clone();
    if k < P2_CONSTRAINTS {
        // C1: one round equation off by one, carried through the rest of the permutation.
        rows[PAD_ROW].fault = Some((k, F::ONE));
    } else if k == C2_DIR_BOOL {
        // dir = 2 extrapolates the mux off the {cur, sib} pair.
        let r = &mut rows[DIR_ROW];
        r.dir = F::TWO;
        for i in 0..DIGEST {
            r.input[i] = r.cur[i] + F::TWO * (r.sib[i] - r.cur[i]);
            r.input[DIGEST + i] = r.sib[i] + F::TWO * (r.cur[i] - r.sib[i]);
        }
        pv.root = rechain(&mut rows, DIR_ROW);
    } else if (C3_S_CONST..C4_LEAF).contains(&k) {
        // s changes between the root row and the nullifier row: fresh nullifier.
        let i = k - C3_S_CONST;
        for r in rows.iter_mut().skip(ROW_NULL) {
            r.s[i] += F::ONE;
        }
        let s2 = rows[ROW_NULL].s;
        rows[ROW_NULL].input = null_input(&s2, &st.scope);
        pv.nullifier = nullifier(&s2, &st.scope);
    } else if (C4_LEAF..C5_NODE).contains(&k) {
        rows[0].input[k - C4_LEAF] += F::ONE;
        pv.root = rechain(&mut rows, 0);
    } else if (C5_NODE..C6_CHAIN).contains(&k) {
        let j = k - C5_NODE;
        let cell = if j.is_multiple_of(2) {
            j / 2
        } else {
            DIGEST + j / 2
        };
        rows[NODE_ROW].input[cell] += F::ONE;
        pv.root = rechain(&mut rows, NODE_ROW);
    } else if (C6_CHAIN..C7_ROOT).contains(&k) {
        let r = &mut rows[CHAIN_ROW];
        r.cur[k - C6_CHAIN] += F::ONE;
        r.input = node_input(&r.cur, &r.sib, r.dir == F::ONE);
        pv.root = rechain(&mut rows, CHAIN_ROW);
    } else if (C7_ROOT..C8_NULL).contains(&k) {
        pv.root[k - C7_ROOT] += F::ONE;
    } else if (C8_NULL..C8_NULL + WIDTH).contains(&k) {
        rows[ROW_NULL].input[k - C8_NULL] += F::ONE;
        pv.nullifier = trunc(poseidon2::permute(rows[ROW_NULL].input));
    } else if (C8_NULL + WIDTH..NUM_CONSTRAINTS).contains(&k) {
        pv.nullifier[k - C8_NULL - WIDTH] += F::ONE;
    } else {
        panic!("no constraint {k}");
    }
    (rows, pv.public_values())
}
