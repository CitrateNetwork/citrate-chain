//! `AIR_MEMBERSHIP_V1`: anonymous membership with a nullifier, as a STARK.
//!
//! Statement. The prover knows a secret `s` (8 KoalaBear limbs, about 248 bits) and a
//! depth-20 Merkle path such that, with `P2` the Poseidon2-16 permutation truncated to
//! its first 8 output limbs:
//!
//! ```text
//! leaf      = P2(s || 0^7 || DOM_LEAF)
//! node      = P2(left || right)                    (20 levels, one direction bit each)
//! root      = public root
//! nullifier = P2(s || scope(7) || DOM_NULL)        = public nullifier
//! ```
//!
//! and the proof is bound by Fiat-Shamir to a public 8-limb `message` (the consumer puts
//! chain id, contract and recipient there). Public values: root (8), nullifier (8),
//! scope (7), message (8): 31 limbs, each canonical (< p).
//!
//! Trace. One Poseidon2 permutation per row, height 512 (the hiding budget of the pinned
//! parameter set needs it): row 0 leaf, rows 1..=20 nodes, row 21 nullifier, rows 22..511
//! padding. Five periodic selector columns (public, recomputed by the verifier) fix the
//! row schedule. Width 189 = 164 Poseidon2 + s (8) + sib (8) + cur (8) + dir (1).
//!
//! Constraints (229, max degree 3; numbering used by the mutation harness):
//!
//! | Ids | Group | Rows | Constraint |
//! |---|---|---|---|
//! | 0..148 | C1 | all | Poseidon2 round equations (see `poseidon2`) |
//! | 148 | C2 | all | dir is boolean |
//! | 149..157 | C3 | transitions | s_next[i] = s[i] |
//! | 157..173 | C4 | LEAF | input = s, 0^7, DOM_LEAF |
//! | 173..189 | C5 | NODE | input[i] = cur + dir (sib - cur) (even ids), input[8+i] = sib + dir (cur - sib) (odd ids) |
//! | 189..197 | C6 | CHAIN, transitions | cur_next[i] = out[i] |
//! | 197..205 | C7 | ROOT | out[i] = root[i] |
//! | 205..229 | C8 | NULL | input = s (8), scope (7), DOM_NULL (1); out = nullifier (8) |
//!
//! The message has no constraint: uni-stark absorbs every public value into the
//! transcript before drawing the constraint-combination and out-of-domain challenges.
//! The wrapper (`verify`) pins the trace height, the parameter set and the domain tag and
//! rejects non-canonical public limbs and oversize or malformed proof bytes.

use std::borrow::Cow;

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_matrix::dense::RowMajorMatrix;

use crate::params::{self, AirId, PARAMS_B_PROVEN, Proof};
use crate::poseidon2::{self, F, OFF_OUTPUT, P2_COLS, P2_CONSTRAINTS, WIDTH};

pub const DEPTH: usize = 20;
pub const DIGEST: usize = 8;
pub const SCOPE_LIMBS: usize = 7;
pub const MSG_LIMBS: usize = 8;

/// ASCII "LEAF" and "NULL" (both below p).
pub const DOM_LEAF: u32 = 0x4C45_4146;
pub const DOM_NULL: u32 = 0x4E55_4C4C;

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
const PER_NODE: usize = 1;
const PER_NULL: usize = 2;
const PER_CHAIN: usize = 3;
const PER_ROOT: usize = 4;
const NUM_PER: usize = 5;

pub const ROW_NULL: usize = DEPTH + 1;
/// Pinned trace height.
pub const HEIGHT: usize = 1 << AirId::MembershipV1.log_trace_height();

/// Constraint id ranges (see the module table).
pub const C2_DIR_BOOL: usize = P2_CONSTRAINTS;
pub const C3_S_CONST: usize = C2_DIR_BOOL + 1;
pub const C4_LEAF: usize = C3_S_CONST + DIGEST;
pub const C5_NODE: usize = C4_LEAF + WIDTH;
pub const C6_CHAIN: usize = C5_NODE + 2 * DIGEST;
pub const C7_ROOT: usize = C6_CHAIN + DIGEST;
pub const C8_NULL: usize = C7_ROOT + DIGEST;
/// Total number of constraints.
pub const NUM_CONSTRAINTS: usize = C8_NULL + WIDTH + DIGEST;
const _: () = assert!(NUM_CONSTRAINTS == 229 && NUM_COLS == 189 && NUM_PV == 31);

/// Largest proof the verifier will decode (bytes).
pub const MAX_PROOF_BYTES: usize = 1 << 20;

pub type Digest = [F; DIGEST];

// ---------------------------------------------------------------- native hashing

pub fn trunc(x: [F; WIDTH]) -> Digest {
    core::array::from_fn(|i| x[i])
}

pub fn leaf_input(s: &Digest) -> [F; WIDTH] {
    let mut x = [F::ZERO; WIDTH];
    x[..DIGEST].copy_from_slice(s);
    x[WIDTH - 1] = F::from_u32(DOM_LEAF);
    x
}

pub fn null_input(s: &Digest, scope: &[F; SCOPE_LIMBS]) -> [F; WIDTH] {
    let mut x = [F::ZERO; WIDTH];
    x[..DIGEST].copy_from_slice(s);
    x[DIGEST..DIGEST + SCOPE_LIMBS].copy_from_slice(scope);
    x[WIDTH - 1] = F::from_u32(DOM_NULL);
    x
}

/// `dir = false`: the current node is the left child; `true`: the right child.
pub fn node_input(cur: &Digest, sib: &Digest, dir: bool) -> [F; WIDTH] {
    let (l, r) = if dir { (sib, cur) } else { (cur, sib) };
    let mut x = [F::ZERO; WIDTH];
    x[..DIGEST].copy_from_slice(l);
    x[DIGEST..].copy_from_slice(r);
    x
}

pub fn leaf_hash(s: &Digest) -> Digest {
    trunc(poseidon2::permute(leaf_input(s)))
}

pub fn node_hash(l: &Digest, r: &Digest) -> Digest {
    trunc(poseidon2::permute(node_input(l, r, false)))
}

pub fn nullifier(s: &Digest, scope: &[F; SCOPE_LIMBS]) -> Digest {
    trunc(poseidon2::permute(null_input(s, scope)))
}

/// Root from a leaf and a path (siblings and direction bits, bottom-up).
pub fn root_from_path(leaf: &Digest, sibs: &[Digest; DEPTH], dirs: &[bool; DEPTH]) -> Digest {
    let mut cur = *leaf;
    for i in 0..DEPTH {
        cur = trunc(poseidon2::permute(node_input(&cur, &sibs[i], dirs[i])));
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
    pub scope: [F; SCOPE_LIMBS],
    pub message: [F; MSG_LIMBS],
}

impl Statement {
    pub fn for_witness(w: &Witness, scope: [F; SCOPE_LIMBS], message: [F; MSG_LIMBS]) -> Self {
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

    /// Decodes 31 canonical u32 limbs. Rejects a wrong count and any limb >= p (a limb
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
    pub input: [F; WIDTH],
    pub s: Digest,
    pub sib: Digest,
    pub cur: Digest,
    pub dir: F,
    /// Test/mutation use: inject a fault into one Poseidon2 round equation of this row.
    pub fault: Option<(usize, F)>,
}

/// The honest row schedule for a witness.
pub fn honest_rows(w: &Witness, scope: &[F; SCOPE_LIMBS]) -> Vec<RowSpec> {
    let zero = [F::ZERO; DIGEST];
    let row = |input, s, sib, cur, dir| RowSpec {
        input,
        s,
        sib,
        cur,
        dir,
        fault: None,
    };
    let mut rows = Vec::with_capacity(HEIGHT);
    rows.push(row(leaf_input(&w.s), w.s, zero, zero, F::ZERO));
    let mut cur = leaf_hash(&w.s);
    for i in 0..DEPTH {
        let input = node_input(&cur, &w.sibs[i], w.dirs[i]);
        rows.push(row(input, w.s, w.sibs[i], cur, F::from_bool(w.dirs[i])));
        cur = trunc(poseidon2::permute(input));
    }
    rows.push(row(null_input(&w.s, scope), w.s, zero, zero, F::ZERO));
    while rows.len() < HEIGHT {
        rows.push(row([F::ZERO; WIDTH], w.s, zero, zero, F::ZERO));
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
    #[allow(clippy::needless_range_loop)] // row indices are the schedule
    pub fn with_height(height: usize) -> Self {
        assert!(height.is_power_of_two() && height > ROW_NULL + 1);
        let mut periodic = vec![vec![F::ZERO; height]; NUM_PER];
        periodic[PER_LEAF][0] = F::ONE;
        for r in 1..=DEPTH {
            periodic[PER_NODE][r] = F::ONE;
        }
        periodic[PER_NULL][ROW_NULL] = F::ONE;
        for r in 0..DEPTH {
            periodic[PER_CHAIN][r] = F::ONE;
        }
        periodic[PER_ROOT][DEPTH] = F::ONE;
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
        (COL_S..COL_S + DIGEST)
            .chain(COL_CUR..COL_CUR + DIGEST)
            .collect()
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(3)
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
        let input: [AB::Expr; WIDTH] = core::array::from_fn(&col);
        poseidon2::rounds(input.clone(), |k, computed, c| {
            if self.keep(k) {
                builder.assert_zero(computed - col(c));
            }
            col(c)
        });
        let out: [AB::Expr; DIGEST] = core::array::from_fn(|i| col(OFF_OUTPUT + i));
        let s = |i| col(COL_S + i);
        let sib = |i| col(COL_SIB + i);
        let cur = |i| col(COL_CUR + i);
        let dir = col(COL_DIR);
        let (leaf, node, null, chain, root) = (
            per[PER_LEAF].clone(),
            per[PER_NODE].clone(),
            per[PER_NULL].clone(),
            per[PER_CHAIN].clone(),
            per[PER_ROOT].clone(),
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
        // (C4) leaf row: input = s || 0^7 || DOM_LEAF.
        for i in 0..WIDTH {
            let want = if i < DIGEST {
                s(i)
            } else if i < WIDTH - 1 {
                AB::Expr::ZERO
            } else {
                AB::Expr::from_u32(DOM_LEAF)
            };
            if self.keep(C4_LEAF + i) {
                builder.assert_zero(leaf.clone() * (input[i].clone() - want));
            }
        }
        // (C5) node rows: input = dir ? (sib || cur) : (cur || sib).
        for i in 0..DIGEST {
            let left = cur(i) + dir.clone() * (sib(i) - cur(i));
            let right = sib(i) + dir.clone() * (cur(i) - sib(i));
            if self.keep(C5_NODE + 2 * i) {
                builder.assert_zero(node.clone() * (input[i].clone() - left));
            }
            if self.keep(C5_NODE + 2 * i + 1) {
                builder.assert_zero(node.clone() * (input[DIGEST + i].clone() - right));
            }
        }
        // (C6) chaining on rows 0..DEPTH-1: next.cur = out.
        for i in 0..DIGEST {
            if self.keep(C6_CHAIN + i) {
                builder
                    .when_transition()
                    .assert_zero(chain.clone() * (col_next(COL_CUR + i) - out[i].clone()));
            }
        }
        // (C7) root row: out = root.
        for i in 0..DIGEST {
            if self.keep(C7_ROOT + i) {
                builder.assert_zero(root.clone() * (out[i].clone() - pv[PV_ROOT + i].clone()));
            }
        }
        // (C8) nullifier row: input = s || scope || DOM_NULL and out = nullifier.
        for i in 0..WIDTH {
            let want = if i < DIGEST {
                s(i)
            } else if i < WIDTH - 1 {
                pv[PV_SCOPE + i - DIGEST].clone()
            } else {
                AB::Expr::from_u32(DOM_NULL)
            };
            if self.keep(C8_NULL + i) {
                builder.assert_zero(null.clone() * (input[i].clone() - want));
            }
        }
        for i in 0..DIGEST {
            if self.keep(C8_NULL + WIDTH + i) {
                builder.assert_zero(null.clone() * (out[i].clone() - pv[PV_NULL + i].clone()));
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
    AirId::MembershipV1.domain_tag(&PARAMS_B_PROVEN)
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
pub const PROOF_DEGREE_BITS: usize = AirId::MembershipV1.log_trace_height() + 1;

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
        let (p, rest): (Proof, &[u8]) =
            postcard::take_from_bytes(proof).map_err(|_| VerifyError::Malformed)?;
        if !rest.is_empty() {
            return Err(VerifyError::Malformed);
        }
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
