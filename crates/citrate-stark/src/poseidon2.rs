//! Poseidon2-24 over KoalaBear as AIR constraints, one permutation per trace row.
//!
//! Owned copy of the constraint and trace code of Plonky3's `p3-poseidon2-air`
//! (deprecated upstream since v0.9.0-dev, evaluator `pub(crate)`), specialised to the
//! KoalaBear parameters: width 24, S-box x^3 with no intermediate registers, 4 + 4 full
//! rounds, 23 partial rounds, canonical KoalaBear round constants. Original code:
//! Copyright (c) 2022 The Plonky3 Authors, MIT OR Apache-2.0 (third_party/plonky3).
//!
//! Column layout of the 239 Poseidon2 columns of a row (same order as upstream's
//! `Poseidon2Cols` with zero S-box registers):
//!
//! | Offset | Count | Content |
//! |---|---|---|
//! | 0 | 24 | permutation input |
//! | 24 + 24 r | 24 | post-state of beginning full round r (r < 4) |
//! | 120 + r | 1 | S-box output of partial round r (r < 23) |
//! | 143 + 24 r | 24 | post-state of ending full round r (r < 4); r = 3 is the output |
//!
//! Constraint numbering (used by the mutation harness; 215 in total): beginning full
//! round r lane j is `24 r + j`, partial round r is `96 + r`, ending full round r lane j
//! is `119 + 24 r + j`.

use p3_field::PrimeCharacteristicRing;
use p3_koala_bear::{
    GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS,
    KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL, KoalaBear,
};
use p3_poseidon2::GenericPoseidon2LinearLayers;

pub type F = KoalaBear;
type Ll = GenericPoseidon2LinearLayersKoalaBear;

pub const WIDTH: usize = 24;
pub const HALF_FULL_ROUNDS: usize = KOALABEAR_POSEIDON2_HALF_FULL_ROUNDS;
pub const PARTIAL_ROUNDS: usize = KOALABEAR_POSEIDON2_PARTIAL_ROUNDS_24;

pub const OFF_INPUT: usize = 0;
pub const OFF_BEGIN: usize = WIDTH;
pub const OFF_PARTIAL: usize = OFF_BEGIN + HALF_FULL_ROUNDS * WIDTH;
pub const OFF_END: usize = OFF_PARTIAL + PARTIAL_ROUNDS;
/// Number of Poseidon2 columns in a row.
pub const P2_COLS: usize = OFF_END + HALF_FULL_ROUNDS * WIDTH;
/// Offset of the permutation output (post-state of the last ending full round).
pub const OFF_OUTPUT: usize = OFF_END + (HALF_FULL_ROUNDS - 1) * WIDTH;
/// Number of Poseidon2 round constraints per row.
pub const P2_CONSTRAINTS: usize = 2 * HALF_FULL_ROUNDS * WIDTH + PARTIAL_ROUNDS;

const _: () = assert!(HALF_FULL_ROUNDS == 4 && PARTIAL_ROUNDS == 23);
const _: () = assert!(P2_COLS == 239 && P2_CONSTRAINTS == 215);

fn begin_rc(r: usize) -> &'static [F; WIDTH] {
    &KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL[r]
}
fn end_rc(r: usize) -> &'static [F; WIDTH] {
    &KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL[r]
}
fn partial_rc(r: usize) -> F {
    KOALABEAR_POSEIDON2_RC_24_INTERNAL[r]
}

/// Generic round evaluation shared by the trace generator and the constraint evaluator.
/// `sink(k, computed, column)` is called once per round equation `k` with the value the
/// round function computes and the column offset that must equal it; it returns the
/// value to continue with (the column's value in the AIR, the computed value plus any
/// injected fault when generating a trace).
pub(crate) fn rounds<R, S>(input: [R; WIDTH], mut sink: S)
where
    R: PrimeCharacteristicRing + Clone + From<F>,
    S: FnMut(usize, R, usize) -> R,
{
    let mut state = input;
    Ll::external_linear_layer(&mut state);
    for r in 0..HALF_FULL_ROUNDS {
        for (j, s) in state.iter_mut().enumerate() {
            *s += R::from(begin_rc(r)[j]);
            *s = s.cube();
        }
        Ll::external_linear_layer(&mut state);
        for (j, s) in state.iter_mut().enumerate() {
            *s = sink(r * WIDTH + j, s.clone(), OFF_BEGIN + r * WIDTH + j);
        }
    }
    for r in 0..PARTIAL_ROUNDS {
        state[0] += R::from(partial_rc(r));
        let v = state[0].cube();
        state[0] = sink(HALF_FULL_ROUNDS * WIDTH + r, v, OFF_PARTIAL + r);
        Ll::internal_linear_layer(&mut state);
    }
    for r in 0..HALF_FULL_ROUNDS {
        for (j, s) in state.iter_mut().enumerate() {
            *s += R::from(end_rc(r)[j]);
            *s = s.cube();
        }
        Ll::external_linear_layer(&mut state);
        for (j, s) in state.iter_mut().enumerate() {
            let k = HALF_FULL_ROUNDS * WIDTH + PARTIAL_ROUNDS + r * WIDTH + j;
            *s = sink(k, s.clone(), OFF_END + r * WIDTH + j);
        }
    }
}

/// The 239 Poseidon2 columns of one row for `input`. `fault = Some((k, d))` adds `d` to
/// the value of round equation `k` and carries the faulty value through the remaining
/// rounds (test and mutation-harness use only; production passes `None`).
pub fn fill_row(input: [F; WIDTH], fault: Option<(usize, F)>) -> [F; P2_COLS] {
    let mut row = [F::ZERO; P2_COLS];
    row[OFF_INPUT..OFF_INPUT + WIDTH].copy_from_slice(&input);
    rounds(input, |k, v, col| {
        let v = match fault {
            Some((fk, d)) if fk == k => v + d,
            _ => v,
        };
        row[col] = v;
        v
    });
    row
}

/// Native permutation computed through the row generator (equals the reference
/// `default_koalabear_poseidon2_24().permute`, checked in tests).
pub fn permute(input: [F; WIDTH]) -> [F; WIDTH] {
    let row = fill_row(input, None);
    core::array::from_fn(|i| row[OFF_OUTPUT + i])
}
