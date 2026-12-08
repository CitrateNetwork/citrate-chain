//! AIR-level tests for AIR_MEMBERSHIP_V2 (no proving; fast in any profile). These are
//! the tests the mutation harness runs once per deleted constraint.

mod common;

use citrate_stark::membership::*;
use citrate_stark::poseidon2::{self, F, OFF_OUTPUT, P2_COLS, WIDTH};
use common::*;
use p3_air::check_all_constraints;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use p3_symmetric::Permutation;

#[test]
fn owned_poseidon2_matches_reference_permutation() {
    let reference = p3_koala_bear::default_koalabear_poseidon2_24();
    for seed in 0..32u32 {
        let x: [F; WIDTH] = core::array::from_fn(|i| {
            F::from_u32(seed.wrapping_mul(2_654_435_761).wrapping_add(i as u32 * 97) % F::ORDER_U32)
        });
        assert_eq!(
            poseidon2::permute(x),
            reference.permute(x),
            "input seed {seed}"
        );
    }
}

#[test]
#[allow(deprecated)]
fn owned_poseidon2_columns_match_upstream_trace_generator() {
    use p3_koala_bear::{
        GenericPoseidon2LinearLayersKoalaBear, KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL, KOALABEAR_POSEIDON2_RC_24_INTERNAL,
    };
    use p3_poseidon2_air::{RoundConstants, generate_trace_rows};
    let consts = RoundConstants::<F, 24, 4, 23>::new(
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_INITIAL,
        KOALABEAR_POSEIDON2_RC_24_INTERNAL,
        KOALABEAR_POSEIDON2_RC_24_EXTERNAL_FINAL,
    );
    let inputs: Vec<[F; WIDTH]> = (0..8u32)
        .map(|s| core::array::from_fn(|i| F::from_u32(s * 1000 + i as u32)))
        .collect();
    let up = generate_trace_rows::<F, GenericPoseidon2LinearLayersKoalaBear, 24, 3, 0, 4, 23>(
        inputs.clone(),
        &consts,
        0,
    );
    for (r, x) in inputs.iter().enumerate() {
        assert_eq!(
            &up.values[r * P2_COLS..(r + 1) * P2_COLS],
            &poseidon2::fill_row(*x, None)[..],
            "row {r}"
        );
    }
}

#[test]
fn honest_trace_satisfies_air() {
    let air = MembershipAir::new();
    for seed in 0..5 {
        let (w, st) = fixture(seed);
        let rows = honest_rows(&w, &st.scope);
        assert_eq!(rows.len(), HEIGHT);
        assert!(air_ok(&air, &rows, &st.public_values()), "seed {seed}");
        // Output column block is the permutation output.
        let t = build_trace(&rows);
        for (i, r) in rows.iter().enumerate().take(USED_ROWS) {
            let got = &t.values[i * NUM_COLS + OFF_OUTPUT..i * NUM_COLS + OFF_OUTPUT + WIDTH];
            assert_eq!(got, &poseidon2::permute(r.input)[..]);
        }
    }
}

/// Mutation killer: each of the 384 constraints has a forgery that only it stops.
#[test]
fn every_constraint_has_a_rejected_forgery() {
    let air = MembershipAir::new();
    let (w, st) = fixture(42);
    let mut accepted = vec![];
    for k in 0..NUM_CONSTRAINTS {
        let (rows, pv) = forge(k, &w, &st);
        if air_ok(&air, &rows, &pv) {
            accepted.push(k);
        }
    }
    assert!(
        accepted.is_empty(),
        "AIR accepted forgeries for constraints {accepted:?}"
    );
}

#[test]
fn every_glue_cell_on_active_rows_is_constrained() {
    // Bumping any single non-Poseidon2 cell on the statement rows (or a Poseidon2 input
    // cell) violates some constraint. sib/cur/dir are free by design off the NODE_A rows
    // (they feed nothing there).
    let (w, st) = fixture(16);
    let rows = honest_rows(&w, &st.scope);
    let air = MembershipAir::new();
    let honest = build_trace(&rows);
    let pv = st.public_values();
    let mut free = vec![];
    for r in 0..USED_ROWS {
        let mut cols: Vec<usize> = (0..WIDTH).collect();
        cols.extend(COL_S..COL_S + DIGEST);
        if (0..DEPTH).any(|i| row_node_a(i) == r) {
            cols.extend(COL_SIB..COL_SIB + DIGEST);
            cols.extend(COL_CUR..COL_CUR + DIGEST);
            cols.push(COL_DIR);
        }
        for c in cols {
            let mut t = honest.clone();
            t.values[r * NUM_COLS + c] += F::ONE;
            if check_all_constraints(&air, &t, &pv, Some(1)).is_ok() {
                free.push((r, c));
            }
        }
    }
    assert!(free.is_empty(), "unconstrained cells: {free:?}");
}

#[test]
fn every_poseidon2_cell_on_every_row_kind_is_constrained() {
    // A single Poseidon2 cell bump (no carry) breaks the AIR on leaf, node, null and padding rows.
    let (w, st) = fixture(17);
    let rows = honest_rows(&w, &st.scope);
    let air = MembershipAir::new();
    let honest = build_trace(&rows);
    let pv = st.public_values();
    for r in [
        ROW_LEAF,
        row_node_a(0),
        row_node_b(0),
        ROW_ROOT,
        ROW_NULL_A,
        ROW_NULL_B,
        PAD_ROW,
        HEIGHT - 1,
    ] {
        for c in WIDTH..P2_COLS {
            let mut t = honest.clone();
            t.values[r * NUM_COLS + c] += F::ONE;
            assert!(
                !check_all_constraints(&air, &t, &pv, Some(1)).is_ok(),
                "row {r} col {c} free"
            );
        }
    }
}

#[test]
fn statement_decode_is_canonical() {
    let (_, st) = fixture(7);
    let mut v = st.to_u32s().to_vec();
    assert_eq!(Statement::from_u32s(&v), Some(st.clone()));
    v[0] = F::ORDER_U32; // == p, aliases 0
    assert!(Statement::from_u32s(&v).is_none());
    v[0] = u32::MAX;
    assert!(Statement::from_u32s(&v).is_none());
    assert!(Statement::from_u32s(&v[..NUM_PV - 1]).is_none());
    let mut long = st.to_u32s().to_vec();
    long.push(0);
    assert!(Statement::from_u32s(&long).is_none());
}

#[test]
fn domain_separation_of_leaf_node_and_nullifier() {
    let s = felts([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let zero_scope = [F::ZERO; SCOPE_LIMBS];
    let zero = [F::ZERO; DIGEST];
    // Same data under the three domains differ.
    assert_ne!(leaf_hash(&s), nullifier(&s, &zero_scope));
    assert_ne!(node_hash(&s, &zero), leaf_hash(&s));
    assert_ne!(node_hash(&s, &zero), nullifier(&s, &zero_scope));
    // The IVs differ in the capacity only; the rate of every first block is pure data.
    let ivs = [
        iv(DOM_LEAF, LEN_LEAF),
        iv(DOM_NODE, LEN_NODE),
        iv(DOM_NULL, LEN_NULL),
    ];
    for x in &ivs {
        assert!(x[..RATE].iter().all(|v| *v == F::ZERO));
    }
    assert!(ivs[0][RATE..] != ivs[1][RATE..] && ivs[1][RATE..] != ivs[2][RATE..]);
    assert!(ivs[0][RATE..] != ivs[2][RATE..]);
    // No data limb ever lands in a capacity lane: first-block inputs keep the IV there.
    assert_eq!(leaf_input(&s)[RATE..], ivs[0][RATE..]);
    assert_eq!(node_input_a(&s)[RATE..], ivs[1][RATE..]);
    assert_eq!(null_input_a(&s)[RATE..], ivs[2][RATE..]);
    // A second block changes the rate only.
    let st = poseidon2::permute(node_input_a(&s));
    assert_eq!(absorb(&st, &s)[RATE..], st[RATE..]);
    // The empty-slot digest (zero) is not the image of any small secret here.
    assert_ne!(leaf_hash(&zero), zero);
}

/// The sponge, recomputed from Plonky3's own Poseidon2-24 permutation (not the owned
/// round code), gives the same leaf, node and nullifier.
#[test]
fn sponge_matches_reference_permutation() {
    let p = p3_koala_bear::default_koalabear_poseidon2_24();
    let sponge = |dom: u32, len: u32, blocks: &[&[F]]| -> Digest {
        let mut st = [F::ZERO; WIDTH];
        st[RATE] = F::from_u32(dom);
        st[RATE + 1] = F::from_u32(len);
        for b in blocks {
            for (i, x) in b.iter().enumerate() {
                st[i] += *x;
            }
            st = p.permute(st);
        }
        core::array::from_fn(|i| st[i])
    };
    let s = felts([5, 4, 3, 2, 1, 0, 9, 8, 7, 6, 5, 4]);
    let r = felts([1000; DIGEST]);
    let scope = felts(SCOPE);
    assert_eq!(leaf_hash(&s), sponge(DOM_LEAF, LEN_LEAF, &[&s]));
    assert_eq!(node_hash(&s, &r), sponge(DOM_NODE, LEN_NODE, &[&s, &r]));
    assert_eq!(
        nullifier(&s, &scope),
        sponge(DOM_NULL, LEN_NULL, &[&s, &scope])
    );
}

/// Frozen hash vectors (for the identity service's tree and the in-app prover, B21 M4/M5).
/// A change here is a new AIR id, never an edit.
#[test]
fn golden_hash_vectors_v2() {
    let s = felts([1, 2, 3, 4, 5, 6, 7, 8, 9, 10, 11, 12]);
    let scope = felts(SCOPE);
    let leaf = leaf_hash(&s);
    let node = node_hash(
        &leaf,
        &felts([13, 14, 15, 16, 17, 18, 19, 20, 21, 22, 23, 24]),
    );
    let null = nullifier(&s, &scope);
    let mut sibs = [[F::ZERO; DIGEST]; DEPTH];
    for (i, sib) in sibs.iter_mut().enumerate() {
        *sib = core::array::from_fn(|j| F::from_u32((i * DIGEST + j) as u32 + 100));
    }
    let dirs: [bool; DEPTH] = core::array::from_fn(|i| i % 3 == 1);
    let root = root_from_path(&leaf, &sibs, &dirs);
    let u = |d: Digest| d.map(|x| x.as_canonical_u32());
    let got = format!(
        "leaf={:?}\nnode={:?}\nnullifier={:?}\nroot={:?}\n",
        u(leaf),
        u(node),
        u(null),
        u(root)
    );
    let want = include_str!("vectors/membership_v2_hashes.txt");
    assert_eq!(got, want, "golden vectors moved:\n{got}");
}

#[test]
fn witness_debug_prints_no_secret_or_path_limb() {
    let (w, _) = fixture(31);
    let text = format!("{w:?} {w:#?}");
    assert!(text.contains("redacted"));
    for limb in w.s.iter().chain(w.sibs.iter().flatten()) {
        let v = limb.as_canonical_u32();
        assert!(!text.contains(&v.to_string()), "Debug printed limb {v}");
        assert!(
            !text.contains(&format!("{v:x}")),
            "Debug printed limb {v:x}"
        );
    }
}
