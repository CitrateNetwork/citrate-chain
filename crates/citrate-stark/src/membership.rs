//! `AIR_MEMBERSHIP_V2`: anonymous membership with a nullifier, as a STARK.
//!
//! Statement. The prover knows a secret `s` (12 KoalaBear limbs, about 372 bits) and a
//! depth-20 Merkle path such that
//!
//! ```text
//! leaf      = H_LEAF(s)                      (one 12-limb block)
//! node      = H_NODE(left, right)            (two blocks; 20 levels, one direction bit each)
//! root      = public root
//! nullifier = H_NULL(s, scope(11) || 0)      (two blocks) = public nullifier
//! ```
//!
//! and the proof is bound by Fiat-Shamir to a public 8-limb `message` (the consumer puts
//! chain id, contract and recipient there). Public values: root (12), nullifier (12),
//! scope (11), message (8): 43 limbs, each canonical (< p).
//!
//! # The hash: a capacity-tagged Poseidon2-24 sponge
//!
//! `H_t` is a sponge over the Poseidon2-24 permutation `P` with rate 12 (lanes 0..12) and
//! capacity 12 (lanes 12..24). Its initial state is zero in the rate and
//! `IV_t = (DOM_t, LEN_t, 0^10)` in the capacity, where `DOM_t` names the hash type and
//! `LEN_t` the fixed number of input limbs of that type. Each 12-limb block is added into
//! the rate and the state permuted; the digest is the rate after the last permutation:
//!
//! ```text
//! st_0 = (0^12 || IV_t);  st_k = P(st_{k-1} + (m_k || 0^12));  H_t(m) = st_last[0..12]
//! ```
//!
//! Domain separation (lead decision 2, REVIEWER-3 #617): a 12-limb node input (24 limbs of
//! data) leaves no spare lane in one width-24 permutation, so the tag cannot share a
//! permutation input with the data. The sponge keeps every tag in the capacity, which data
//! never writes: input data enters the rate only, and capacity lanes after the first
//! permutation are permutation outputs, never prover-chosen values. Distinct `IV_t` give
//! independent sponges (each type's input length is fixed by its tag, so no padding is
//! needed). Generic security is bounded by the 12-limb (about 372-bit) capacity and digest:
//! about 186 bits classical and 124 bits quantum (BHT) for collisions, which covers the
//! double-mint path (two secrets with one leaf).
//!
//! # Trace
//!
//! One Poseidon2-24 permutation per row, height 512 (the hiding budget of the pinned
//! parameter set needs it):
//!
//! | Rows | Kind | Permutation input |
//! |---|---|---|
//! | 0 | LEAF | `s || IV_LEAF` |
//! | 1 + 2i (i < 20) | NODE_A, level i | `left_i || IV_NODE` |
//! | 2 + 2i (i < 20) | NODE_B, level i | `out_{A,i} + (right_i || 0^12)` |
//! | 41 | NULL_A | `s || IV_NULL` |
//! | 42 | NULL_B | `out_{41} + (scope || 0 || 0^12)` |
//! | 43..511 | padding | honest permutations of zero (feed nothing) |
//!
//! with `left = cur + dir (sib - cur)`, `right = sib + dir (cur - sib)` on the NODE_A row.
//! Six periodic selector columns (public, recomputed by the verifier) fix the schedule.
//! Width 276 = 239 Poseidon2 + s (12) + sib (12) + cur (12) + dir (1).
//!
//! Constraints (384, max degree 3; numbering used by the mutation harness):
//!
//! | Ids | Group | Rows | Constraint |
//! |---|---|---|---|
//! | 0..215 | C1 | all | Poseidon2-24 round equations (see `poseidon2`) |
//! | 215 | C2 | all | dir is boolean |
//! | 216..228 | C3 | transitions | s_next[i] = s[i] |
//! | 228..252 | C4 | LEAF | input = s, IV_LEAF |
//! | 252..276 | C5 | NODE_A | input = left (12), IV_NODE (12) |
//! | 276..300 | C6 | NODE_A | next.input = out + (right, 0^12) (absorb the right child) |
//! | 300..312 | C7 | LEAF, NODE_B of levels 0..18, transitions | next.cur = out[0..12] |
//! | 312..324 | C8 | NODE_B of level 19 | out[0..12] = root |
//! | 324..348 | C9 | NULL_A | input = s, IV_NULL |
//! | 348..372 | C10 | NULL_A | next.input = out + (scope, 0, 0^12) |
//! | 372..384 | C11 | NULL_B | out[0..12] = nullifier |
//!
//! C6 and C10 read the next row without `when_transition` (it would raise their degree to
//! four): their selectors are zero on the last row, so the wrap-around read is multiplied
//! by zero. The message has no constraint: uni-stark absorbs every public value into the
//! transcript before drawing the constraint-combination and out-of-domain challenges.
//! The wrapper (`verify`) pins the trace height, the parameter set and the domain tag and
//! rejects non-canonical public limbs and oversize or malformed proof bytes.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use crate::params::{self, AirId, PARAMS_B_PROVEN, Proof};
use crate::poseidon2::{self, F, OFF_INPUT, OFF_OUTPUT, P2_COLS, P2_CONSTRAINTS, WIDTH};

pub const DEPTH: usize = 20;
/// Digest, secret and sponge-rate width in limbs.
pub const DIGEST: usize = 12;
/// Sponge rate (lanes 0..RATE) and capacity (lanes RATE..WIDTH).
pub const RATE: usize = 12;
pub const CAPACITY: usize = WIDTH - RATE;
pub const SCOPE_LIMBS: usize = 11;
pub const MSG_LIMBS: usize = 8;
const _: () = assert!(RATE == DIGEST && CAPACITY == 12 && SCOPE_LIMBS < RATE);

/// Domain tags, ASCII "LEAF", "NODE", "NULL" (all below p). Capacity lane `RATE`.
pub const DOM_LEAF: u32 = 0x4C45_4146;
pub const DOM_NODE: u32 = 0x4E4F_4445;
pub const DOM_NULL: u32 = 0x4E55_4C4C;
/// Fixed input length (limbs) of each hash type. Capacity lane `RATE + 1`.
pub const LEN_LEAF: u32 = DIGEST as u32;
pub const LEN_NODE: u32 = 2 * DIGEST as u32;
pub const LEN_NULL: u32 = (DIGEST + SCOPE_LIMBS) as u32;

pub const COL_S: usize = P2_COLS;
pub const COL_SIB: usize = COL_S + DIGEST;
pub const COL_CUR: usize = COL_SIB + DIGEST;
pub const COL_DIR: usize = COL_CUR + DIGEST;
pub const NUM_COLS: usize = COL_DIR + 1;

pub const PV_ROOT: usize = 0;
pub const PV_NULL: usize = PV_ROOT + DIGEST;
pub const PV_SCOPE: usize = PV_NULL + DIGEST;
pub const PV_MSG: usize = PV_SCOPE + SCOPE_LIMBS;
/// Number of public values (u32 limbs on the wire).
pub const NUM_PV: usize = PV_MSG + MSG_LIMBS;

const PER_LEAF: usize = 0;
const PER_NODE_A: usize = 1;
const PER_CHAIN: usize = 2;
const PER_ROOT: usize = 3;
const PER_NULL_A: usize = 4;
const PER_NULL_B: usize = 5;
const NUM_PER: usize = 6;

pub const ROW_LEAF: usize = 0;
/// First (A) and second (B) permutation rows of tree level `i` (bottom-up).
pub const fn row_node_a(i: usize) -> usize {
    1 + 2 * i
}
pub const fn row_node_b(i: usize) -> usize {
    2 + 2 * i
}
/// The NODE_B row of the top level: its output is the root.
pub const ROW_ROOT: usize = row_node_b(DEPTH - 1);
pub const ROW_NULL_A: usize = ROW_ROOT + 1;
pub const ROW_NULL_B: usize = ROW_NULL_A + 1;
/// Rows carrying the statement; the rest are padding.
pub const USED_ROWS: usize = ROW_NULL_B + 1;
/// Pinned trace height.
pub const HEIGHT: usize = 1 << AirId::MembershipV2.log_trace_height();
const _: () = assert!(ROW_ROOT == 40 && USED_ROWS == 43 && USED_ROWS < HEIGHT);

/// Constraint id ranges (see the module table).
pub const C2_DIR_BOOL: usize = P2_CONSTRAINTS;
pub const C3_S_CONST: usize = C2_DIR_BOOL + 1;
pub const C4_LEAF: usize = C3_S_CONST + DIGEST;
pub const C5_NODE_A: usize = C4_LEAF + WIDTH;
pub const C6_NODE_ABSORB: usize = C5_NODE_A + WIDTH;
pub const C7_CHAIN: usize = C6_NODE_ABSORB + WIDTH;
pub const C8_ROOT: usize = C7_CHAIN + DIGEST;
pub const C9_NULL_A: usize = C8_ROOT + DIGEST;
pub const C10_NULL_ABSORB: usize = C9_NULL_A + WIDTH;
pub const C11_NULL_OUT: usize = C10_NULL_ABSORB + WIDTH;
/// Total number of constraints.
pub const NUM_CONSTRAINTS: usize = C11_NULL_OUT + DIGEST;
const _: () = assert!(NUM_CONSTRAINTS == 384 && NUM_COLS == 276 && NUM_PV == 43);

/// Largest proof the verifier will decode (bytes).
pub const MAX_PROOF_BYTES: usize = 1 << 20;

pub type Digest = [F; DIGEST];
pub type Scope = [F; SCOPE_LIMBS];
pub type State = [F; WIDTH];

// ---------------------------------------------------------------- native hashing

/// The initial sponge state of hash type (`dom`, `len`): zero rate, capacity
/// `(dom, len, 0^10)`.
pub fn iv(dom: u32, len: u32) -> State {
    let mut x = [F::ZERO; WIDTH];
    x[RATE] = F::from_u32(dom);
    x[RATE + 1] = F::from_u32(len);
    x
}

/// `state + (block || 0^12)`: one block added into the rate, the capacity untouched.
pub fn absorb(state: &State, block: &[F; RATE]) -> State {
    let mut x = *state;
    for i in 0..RATE {
        x[i] += block[i];
    }
    x
}

pub fn squeeze(x: &State) -> Digest {
    core::array::from_fn(|i| x[i])
}

/// First permutation input of the leaf hash: `s || IV_LEAF`.
pub fn leaf_input(s: &Digest) -> State {
    absorb(&iv(DOM_LEAF, LEN_LEAF), s)
}

/// First permutation input of a node hash: `left || IV_NODE`.
pub fn node_input_a(left: &Digest) -> State {
    absorb(&iv(DOM_NODE, LEN_NODE), left)
}

/// First permutation input of the nullifier hash: `s || IV_NULL`.
pub fn null_input_a(s: &Digest) -> State {
    absorb(&iv(DOM_NULL, LEN_NULL), s)
}

/// The nullifier's second block: `scope || 0`.
pub fn scope_block(scope: &Scope) -> [F; RATE] {
    let mut b = [F::ZERO; RATE];
    b[..SCOPE_LIMBS].copy_from_slice(scope);
    b
}

/// The mux of a node level over field values (`dir` in {0, 1} for an honest path):
/// `(left, right) = (cur + dir (sib - cur), sib + dir (cur - sib))`.
pub fn mux(cur: &Digest, sib: &Digest, dir: F) -> (Digest, Digest) {
    (
        core::array::from_fn(|i| cur[i] + dir * (sib[i] - cur[i])),
        core::array::from_fn(|i| sib[i] + dir * (cur[i] - sib[i])),
    )
}

pub fn leaf_hash(s: &Digest) -> Digest {
    squeeze(&poseidon2::permute(leaf_input(s)))
}

pub fn node_hash(l: &Digest, r: &Digest) -> Digest {
    let a = poseidon2::permute(node_input_a(l));
    squeeze(&poseidon2::permute(absorb(&a, r)))
}

pub fn nullifier(s: &Digest, scope: &Scope) -> Digest {
    let a = poseidon2::permute(null_input_a(s));
    squeeze(&poseidon2::permute(absorb(&a, &scope_block(scope))))
}

/// Root from a leaf and a path (siblings and direction bits, bottom-up).
pub fn root_from_path(leaf: &Digest, sibs: &[Digest; DEPTH], dirs: &[bool; DEPTH]) -> Digest {
    let mut cur = *leaf;
    for i in 0..DEPTH {
        let (l, r) = mux(&cur, &sibs[i], F::from_bool(dirs[i]));
        cur = node_hash(&l, &r);
    }
    cur
}

// ---------------------------------------------------------------- statement / witness

/// Private witness: the member secret and the Merkle path (which reveals the leaf
/// position). Not `Clone`, and `Debug` prints no limb. On drop the secret, siblings and
/// direction bits are overwritten; the writes go through `black_box` so the optimizer
/// keeps them, which is best effort (no `unsafe` volatile writes in this crate). Copies
/// the prover makes (the trace matrix) are the caller's to bound; see `prove`.
pub struct Witness {
    pub s: Digest,
    pub sibs: [Digest; DEPTH],
    pub dirs: [bool; DEPTH],
}

impl core::fmt::Debug for Witness {
    fn fmt(&self, f: &mut core::fmt::Formatter<'_>) -> core::fmt::Result {
        f.write_str("Witness { s: <redacted>, sibs: <redacted>, dirs: <redacted> }")
    }
}

impl Drop for Witness {
    fn drop(&mut self) {
        self.s = [F::ZERO; DIGEST];
        self.sibs = [[F::ZERO; DIGEST]; DEPTH];
        self.dirs = [false; DEPTH];
        core::hint::black_box(&mut self.s);
        core::hint::black_box(&mut self.sibs);
        core::hint::black_box(&mut self.dirs);
    }
}

/// Public statement.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Statement {
    pub root: Digest,
    pub nullifier: Digest,
    pub scope: Scope,
    pub message: [F; MSG_LIMBS],
}

impl Statement {
    pub fn for_witness(w: &Witness, scope: Scope, message: [F; MSG_LIMBS]) -> Self {
        Self {
            root: root_from_path(&leaf_hash(&w.s), &w.sibs, &w.dirs),
            nullifier: nullifier(&w.s, &scope),
            scope,
            message,
        }
    }

    pub fn public_values(&self) -> Vec<F> {
        let mut v = Vec::with_capacity(NUM_PV);
        v.extend_from_slice(&self.root);
        v.extend_from_slice(&self.nullifier);
        v.extend_from_slice(&self.scope);
        v.extend_from_slice(&self.message);
        v
    }

    /// Canonical limbs, for the wire.
    pub fn to_u32s(&self) -> [u32; NUM_PV] {
        let pv = self.public_values();
        core::array::from_fn(|i| pv[i].as_canonical_u32())
    }

    /// Decodes 43 canonical u32 limbs. Rejects a wrong count and any limb >= p (a limb
    /// p + x would alias x and give two encodings of one statement).
    pub fn from_u32s(v: &[u32]) -> Option<Self> {
        if v.len() != NUM_PV || v.iter().any(|&x| x >= F::ORDER_U32) {
            return None;
        }
        let f = |i: usize| F::from_u32(v[i]);
        Some(Self {
            root: core::array::from_fn(|i| f(PV_ROOT + i)),
            nullifier: core::array::from_fn(|i| f(PV_NULL + i)),
            scope: core::array::from_fn(|i| f(PV_SCOPE + i)),
            message: core::array::from_fn(|i| f(PV_MSG + i)),
        })
    }
}

// ---------------------------------------------------------------- trace

/// One trace row as the prover chooses it. The Poseidon2 columns are generated from
/// `input` (honestly unless `fault` is set); the glue columns are taken as given.
/// No `Debug`: a row carries the member secret (`s`, and on the leaf and nullifier rows
/// `input`) and path values.
#[derive(Clone, Copy)]
pub struct RowSpec {
    pub input: State,
    pub s: Digest,
    pub sib: Digest,
    pub cur: Digest,
    pub dir: F,
    /// Test/mutation use: inject a fault into one Poseidon2 round equation of this row.
    pub fault: Option<(usize, F)>,
}

impl RowSpec {
    /// The permutation output of this row as the trace generator writes it (honest unless
    /// `fault` is set).
    pub fn output(&self) -> State {
        let row = poseidon2::fill_row(self.input, self.fault);
        core::array::from_fn(|i| row[OFF_OUTPUT + i])
    }
}

/// Recomputes every statement row after `from` from the row specs as they stand (their
/// `sib`, `dir` and `s`, and the input of row `from`), following the schedule and the
/// constraints, and returns the public root and nullifier that result. Honest proving
/// uses it from row 0; tests use it after editing one row to build a trace that differs
/// from an honest one only where intended.
pub fn rechain(rows: &mut [RowSpec], from: usize, scope: &Scope) -> (Digest, Digest) {
    let mut out = rows[from].output();
    for r in from + 1..USED_ROWS {
        if r == ROW_NULL_A {
            rows[r].input = null_input_a(&rows[r].s);
        } else if r == ROW_NULL_B {
            rows[r].input = absorb(&out, &scope_block(scope));
        } else if r % 2 == 1 {
            // NODE_A of level (r - 1) / 2: cur is the previous digest.
            rows[r].cur = squeeze(&out);
            let (left, _) = mux(&rows[r].cur, &rows[r].sib, rows[r].dir);
            rows[r].input = node_input_a(&left);
        } else {
            // NODE_B: absorb the right child of the NODE_A row above.
            let a = &rows[r - 1];
            let (_, right) = mux(&a.cur, &a.sib, a.dir);
            rows[r].input = absorb(&out, &right);
        }
        out = rows[r].output();
    }
    let root = squeeze(&rows[ROW_ROOT].output());
    let null = squeeze(&rows[ROW_NULL_B].output());
    (root, null)
}

/// The honest row schedule for a witness.
pub fn honest_rows(w: &Witness, scope: &Scope) -> Vec<RowSpec> {
    let zero = [F::ZERO; DIGEST];
    let row = |s, sib, dir| RowSpec {
        input: [F::ZERO; WIDTH],
        s,
        sib,
        cur: zero,
        dir,
        fault: None,
    };
    let mut rows = Vec::with_capacity(HEIGHT);
    rows.push(row(w.s, zero, F::ZERO));
    rows[ROW_LEAF].input = leaf_input(&w.s);
    for i in 0..DEPTH {
        rows.push(row(w.s, w.sibs[i], F::from_bool(w.dirs[i]))); // NODE_A
        rows.push(row(w.s, zero, F::ZERO)); // NODE_B (sib/cur/dir free)
    }
    rows.push(row(w.s, zero, F::ZERO)); // NULL_A
    rows.push(row(w.s, zero, F::ZERO)); // NULL_B
    debug_assert_eq!(rows.len(), USED_ROWS);
    let (_root, _nullifier) = rechain(&mut rows, ROW_LEAF, scope);
    while rows.len() < HEIGHT {
        rows.push(row(w.s, zero, F::ZERO));
    }
    rows
}

pub fn build_trace(rows: &[RowSpec]) -> RowMajorMatrix<F> {
    let mut values = Vec::with_capacity(rows.len() * NUM_COLS);
    for r in rows {
        values.extend_from_slice(&poseidon2::fill_row(r.input, r.fault));
        values.extend_from_slice(&r.s);
        values.extend_from_slice(&r.sib);
        values.extend_from_slice(&r.cur);
        values.push(r.dir);
    }
    RowMajorMatrix::new(values, NUM_COLS)
}

// ---------------------------------------------------------------- AIR

#[derive(Clone, Debug)]
pub struct MembershipAir {
    height: usize,
    periodic: Vec<Vec<F>>,
    /// Mutation harness only: the id of one constraint to leave out.
    #[cfg(feature = "mutation")]
    skip: Option<usize>,
}

impl Default for MembershipAir {
    fn default() -> Self {
        Self::with_height(HEIGHT)
    }
}

impl MembershipAir {
    /// The production AIR (height 512).
    pub fn new() -> Self {
        Self::default()
    }

    /// An AIR with a different trace height, for tests that a proof at one height does
    /// not verify at another. Production code uses `new`.
    #[doc(hidden)]
    pub fn with_height(height: usize) -> Self {
        assert!(height.is_power_of_two() && height > USED_ROWS);
        let mut periodic = vec![vec![F::ZERO; height]; NUM_PER];
        periodic[PER_LEAF][ROW_LEAF] = F::ONE;
        periodic[PER_CHAIN][ROW_LEAF] = F::ONE;
        for i in 0..DEPTH {
            periodic[PER_NODE_A][row_node_a(i)] = F::ONE;
            if i + 1 < DEPTH {
                periodic[PER_CHAIN][row_node_b(i)] = F::ONE;
            }
        }
        periodic[PER_ROOT][ROW_ROOT] = F::ONE;
        periodic[PER_NULL_A][ROW_NULL_A] = F::ONE;
        periodic[PER_NULL_B][ROW_NULL_B] = F::ONE;
        Self {
            height,
            periodic,
            #[cfg(feature = "mutation")]
            skip: std::env::var("CITRATE_STARK_MUTANT")
                .ok()
                .and_then(|v| v.parse().ok()),
        }
    }

    /// Mutation harness: this AIR without constraint `k`.
    #[cfg(feature = "mutation")]
    pub fn without_constraint(k: usize) -> Self {
        Self {
            skip: Some(k),
            ..Self::with_height(HEIGHT)
        }
    }

    pub const fn height(&self) -> usize {
        self.height
    }

    #[inline]
    fn keep(&self, _k: usize) -> bool {
        #[cfg(feature = "mutation")]
        if self.skip == Some(_k) {
            return false;
        }
        true
    }
}

impl BaseAir<F> for MembershipAir {
    fn width(&self) -> usize {
        NUM_COLS
    }
    fn num_public_values(&self) -> usize {
        NUM_PV
    }
    fn num_periodic_columns(&self) -> usize {
        NUM_PER
    }
    fn periodic_columns(&self) -> Cow<'_, [Vec<F>]> {
        Cow::Borrowed(&self.periodic)
    }
    fn main_next_row_columns(&self) -> Vec<usize> {
        (OFF_INPUT..OFF_INPUT + WIDTH)
            .chain(COL_S..COL_S + DIGEST)
            .chain(COL_CUR..COL_CUR + DIGEST)
            .collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
    }
}

/// The capacity-lane value of an IV: `dom` in lane RATE, `len` in RATE + 1, zero after.
fn iv_lane<E: PrimeCharacteristicRing>(dom: u32, len: u32, lane: usize) -> E {
    match lane - RATE {
        0 => E::from_u32(dom),
        1 => E::from_u32(len),
        _ => E::ZERO,
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for MembershipAir {
    // Index loops keep each constraint next to its id (see the module table).
    #[allow(clippy::needless_range_loop)]
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let local = main.current_slice();
        let next = main.next_slice();
        let per: Vec<AB::Expr> = builder
            .periodic_values()
            .iter()
            .map(|&v| v.into())
            .collect();
        let pv: Vec<AB::Expr> = builder.public_values().iter().map(|&v| v.into()).collect();
        let col = |c: usize| -> AB::Expr { local[c].into() };
        let col_next = |c: usize| -> AB::Expr { next[c].into() };

        // (C1) Poseidon2 round equations, every row.
        let input: [AB::Expr; WIDTH] = core::array::from_fn(|i| col(OFF_INPUT + i));
        poseidon2::rounds(input.clone(), |k, computed, c| {
            if self.keep(k) {
                builder.assert_zero(computed - col(c));
            }
            col(c)
        });
        let out: [AB::Expr; WIDTH] = core::array::from_fn(|i| col(OFF_OUTPUT + i));
        let s = |i| col(COL_S + i);
        let sib = |i| col(COL_SIB + i);
        let cur = |i| col(COL_CUR + i);
        let dir = col(COL_DIR);
        let (leaf, node_a, chain, root, null_a, null_b) = (
            per[PER_LEAF].clone(),
            per[PER_NODE_A].clone(),
            per[PER_CHAIN].clone(),
            per[PER_ROOT].clone(),
            per[PER_NULL_A].clone(),
            per[PER_NULL_B].clone(),
        );

        // (C2) direction bit is boolean on every row.
        if self.keep(C2_DIR_BOOL) {
            builder.assert_bool(dir.clone());
        }
        // (C3) s is constant down the trace.
        for i in 0..DIGEST {
            if self.keep(C3_S_CONST + i) {
                builder
                    .when_transition()
                    .assert_zero(col_next(COL_S + i) - s(i));
            }
        }
        // (C4) leaf row: input = s || IV_LEAF.
        for i in 0..WIDTH {
            let want = if i < RATE {
                s(i)
            } else {
                iv_lane(DOM_LEAF, LEN_LEAF, i)
            };
            if self.keep(C4_LEAF + i) {
                builder.assert_zero(leaf.clone() * (input[i].clone() - want));
            }
        }
        // (C5) NODE_A rows: input = left || IV_NODE, left = cur + dir (sib - cur).
        for i in 0..WIDTH {
            let want = if i < RATE {
                cur(i) + dir.clone() * (sib(i) - cur(i))
            } else {
                iv_lane(DOM_NODE, LEN_NODE, i)
            };
            if self.keep(C5_NODE_A + i) {
                builder.assert_zero(node_a.clone() * (input[i].clone() - want));
            }
        }
        // (C6) NODE_A -> NODE_B: next.input = out + (right || 0^12),
        // right = sib + dir (cur - sib). Not transition-gated: NODE_A is never the last row.
        for i in 0..WIDTH {
            let want = if i < RATE {
                out[i].clone() + sib(i) + dir.clone() * (cur(i) - sib(i))
            } else {
                out[i].clone()
            };
            if self.keep(C6_NODE_ABSORB + i) {
                builder.assert_zero(node_a.clone() * (col_next(OFF_INPUT + i) - want));
            }
        }
        // (C7) chaining from the leaf row and every NODE_B row below the top: next.cur = out.
        for i in 0..DIGEST {
            if self.keep(C7_CHAIN + i) {
                builder
                    .when_transition()
                    .assert_zero(chain.clone() * (col_next(COL_CUR + i) - out[i].clone()));
            }
        }
        // (C8) root row: out = root.
        for i in 0..DIGEST {
            if self.keep(C8_ROOT + i) {
                builder.assert_zero(root.clone() * (out[i].clone() - pv[PV_ROOT + i].clone()));
            }
        }
        // (C9) NULL_A row: input = s || IV_NULL.
        for i in 0..WIDTH {
            let want = if i < RATE {
                s(i)
            } else {
                iv_lane(DOM_NULL, LEN_NULL, i)
            };
            if self.keep(C9_NULL_A + i) {
                builder.assert_zero(null_a.clone() * (input[i].clone() - want));
            }
        }
        // (C10) NULL_A -> NULL_B: next.input = out + (scope || 0 || 0^12).
        // Not transition-gated: NULL_A is never the last row.
        for i in 0..WIDTH {
            let want = if i < SCOPE_LIMBS {
                out[i].clone() + pv[PV_SCOPE + i].clone()
            } else {
                out[i].clone()
            };
            if self.keep(C10_NULL_ABSORB + i) {
                builder.assert_zero(null_a.clone() * (col_next(OFF_INPUT + i) - want));
            }
        }
        // (C11) NULL_B row: out = nullifier.
        for i in 0..DIGEST {
            if self.keep(C11_NULL_OUT + i) {
                builder.assert_zero(null_b.clone() * (out[i].clone() - pv[PV_NULL + i].clone()));
            }
        }
    }
}

// ---------------------------------------------------------------- prove / verify

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ProveError {
    /// The witness does not satisfy the statement (checked natively before proving).
    WitnessMismatch,
    Prover(String),
    Encode,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum VerifyError {
    /// Proof bytes over `MAX_PROOF_BYTES`.
    TooLarge,
    /// Proof bytes do not decode, or have trailing bytes.
    Malformed,
    /// Decoded proof is not for the pinned trace height.
    WrongHeight,
    /// The STARK verifier rejected the proof.
    Rejected,
    /// The verifier panicked on a malformed proof (treated as a rejection).
    Panicked,
}

fn domain_tag() -> Vec<u8> {
    AirId::MembershipV2.domain_tag(&PARAMS_B_PROVEN)
}

/// Proves a statement at the pinned parameters with OS randomness for the hiding masks.
pub fn prove(w: &Witness, st: &Statement) -> Result<Vec<u8>, ProveError> {
    prove_with(
        w,
        st,
        &params::prover_config(&PARAMS_B_PROVEN, &domain_tag()),
    )
}

/// Proves under a given config. Tests and fixtures use it with a seeded or a weaker
/// config; production uses `prove`.
#[doc(hidden)]
pub fn prove_with(
    w: &Witness,
    st: &Statement,
    cfg: &params::Config,
) -> Result<Vec<u8>, ProveError> {
    if Statement::for_witness(w, st.scope, st.message) != *st {
        return Err(ProveError::WitnessMismatch);
    }
    let air = MembershipAir::new();
    let mut rows = honest_rows(w, &st.scope);
    let trace = build_trace(&rows);
    wipe_rows(&mut rows);
    // The trace matrix (and its low-degree extension) is consumed and freed inside the
    // vendored prover without a wipe; callers that need more than best effort run the
    // prover in a process they can discard (citrate-core does).
    let proof = p3_uni_stark::prove(cfg, &air, trace, &st.public_values())
        .map_err(|e| ProveError::Prover(format!("{e:?}")))?;
    postcard::to_allocvec(&proof).map_err(|_| ProveError::Encode)
}

/// Overwrites every secret-bearing cell of the prover's row specs (best effort, as
/// `Witness::drop`).
fn wipe_rows(rows: &mut [RowSpec]) {
    for r in rows.iter_mut() {
        r.input = [F::ZERO; WIDTH];
        r.s = [F::ZERO; DIGEST];
        r.sib = [F::ZERO; DIGEST];
        r.cur = [F::ZERO; DIGEST];
        r.dir = F::ZERO;
    }
    core::hint::black_box(rows);
}

/// Expected `degree_bits` of a proof at the pinned height (the hiding PCS doubles the
/// trace domain).
pub const PROOF_DEGREE_BITS: usize = AirId::MembershipV2.log_trace_height() + 1;

/// Verifies `proof` for `st` at the pinned parameters. Fails closed: any decode error,
/// trailing byte, wrong height, verifier error or verifier panic is a rejection.
pub fn verify(st: &Statement, proof: &[u8]) -> Result<(), VerifyError> {
    verify_with(
        st,
        proof,
        &params::verifier_config(&PARAMS_B_PROVEN, &domain_tag()),
        &MembershipAir::new(),
    )
}

/// Verifies with a given config and AIR (the precompile caches both). Not for callers
/// that could pass anything but the pinned ones.
#[doc(hidden)]
pub fn verify_with(
    st: &Statement,
    proof: &[u8],
    cfg: &params::Config,
    air: &MembershipAir,
) -> Result<(), VerifyError> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(VerifyError::TooLarge);
    }
    let pv = st.public_values();
    let run = || -> Result<(), VerifyError> {
        let p = decode_proof(proof)?;
        if p.degree_bits != air.height().trailing_zeros() as usize + 1 {
            return Err(VerifyError::WrongHeight);
        }
        p3_uni_stark::verify(cfg, air, &p, &pv).map_err(|_| VerifyError::Rejected)
    };
    match std::panic::catch_unwind(std::panic::AssertUnwindSafe(run)) {
        Ok(r) => r,
        Err(_) => Err(VerifyError::Panicked),
    }
}

/// Decodes proof bytes exactly as the verifier does: postcard, at most `MAX_PROOF_BYTES`, no
/// trailing bytes. Decoding alone checks nothing about the proof. Postcard accepts
/// over-long varints, so two byte strings can decode to one proof (the encoding is not
/// unique; nothing on chain keys on proof bytes, and nullifiers stop a replayed mint).
pub fn decode_proof(proof: &[u8]) -> Result<Proof, VerifyError> {
    if proof.len() > MAX_PROOF_BYTES {
        return Err(VerifyError::TooLarge);
    }
    let (p, rest): (Proof, &[u8]) =
        postcard::take_from_bytes(proof).map_err(|_| VerifyError::Malformed)?;
    if !rest.is_empty() {
        return Err(VerifyError::Malformed);
    }
    Ok(p)
}

/// The canonical (shortest-varint) encoding of a proof, as `prove` emits it.
pub fn encode_proof(p: &Proof) -> Option<Vec<u8>> {
    postcard::to_allocvec(p).ok()
}

/// A witness with uniformly random secret and path (tests, benches, fixtures).
pub fn random_witness<R: rand::Rng>(rng: &mut R) -> Witness {
    use rand::RngExt;
    let mut fe = || F::from_u32(rng.random_range(0..F::ORDER_U32));
    let s: Digest = core::array::from_fn(|_| fe());
    let sibs: [Digest; DEPTH] = core::array::from_fn(|_| core::array::from_fn(|_| fe()));
    let mut dirs = [false; DEPTH];
    for d in &mut dirs {
        *d = rng.random_range(0..2u32) == 1;
    }
    Witness { s, sibs, dirs }
}

pub fn felts<const N: usize>(xs: [u32; N]) -> [F; N] {
    xs.map(F::from_u32)
}
