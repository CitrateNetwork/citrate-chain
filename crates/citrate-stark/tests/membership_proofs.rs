//! Proof-level tests for AIR_MEMBERSHIP_V1: every forgery must fail BOTH the AIR check and
//! a real prove + verify. Most use a fast test parameter set (60 queries, no grinding;
//! soundness of the AIR does not depend on it); the production path is exercised by
//! `production_prove_verify` and the wrapper tests. Run in release for speed.

#![allow(clippy::needless_range_loop)]

mod common;

use std::collections::HashSet;
use std::panic::{AssertUnwindSafe, catch_unwind};

use citrate_stark::AirId;
use citrate_stark::membership::*;
use citrate_stark::params::{self, PARAMS_B_PROVEN, ParamSet};
use citrate_stark::poseidon2::{F, WIDTH};
use common::*;
use p3_field::{PrimeCharacteristicRing, PrimeField32};
use rand::rngs::StdRng;
use rand::{RngExt, SeedableRng};

const FAST: ParamSet = ParamSet {
    name: "TEST-FAST-Q60",
    log_blowup: 3,
    num_queries: 60,
    query_pow_bits: 0,
    commit_pow_bits: 0,
    batch_pow_bits: 0,
    ood_pow_bits: 0,
    log_final_poly_len: 0,
    max_log_arity: 1,
    cap_height: 0,
};
const TAG: &[u8] = b"CITRATE/0x0131/TEST/AIR_MEMBERSHIP_V1";

fn fast_prove(rows: &[RowSpec], pv: &[F]) -> Option<Vec<u8>> {
    let air = MembershipAir::with_height(rows.len());
    catch_unwind(AssertUnwindSafe(|| {
        let cfg = params::prover_config(&FAST, TAG);
        let proof = p3_uni_stark::prove(&cfg, &air, build_trace(rows), pv).ok()?;
        postcard::to_allocvec(&proof).ok()
    }))
    .ok()
    .flatten()
}

fn fast_verify(st_pv: &[F], proof: &[u8]) -> Result<(), VerifyError> {
    let u: Vec<u32> = st_pv.iter().map(|f| f.as_canonical_u32()).collect();
    let st = Statement::from_u32s(&u).expect("canonical");
    verify_with(
        &st,
        proof,
        &params::verifier_config(&FAST, TAG),
        &MembershipAir::new(),
    )
}

/// Proves `rows` against `pv_prove`, verifies against `pv_verify`.
fn accepted(rows: &[RowSpec], pv_prove: &[F], pv_verify: &[F]) -> bool {
    fast_prove(rows, pv_prove).is_some_and(|p| fast_verify(pv_verify, &p).is_ok())
}

fn assert_rejected(name: &str, rows: &[RowSpec], pv: &[F]) {
    assert!(
        !air_ok(&MembershipAir::new(), rows, pv),
        "{name}: AIR accepted a forged trace"
    );
    assert!(
        !accepted(rows, pv, pv),
        "{name}: verifier accepted a forged proof"
    );
}

// ---------------------------------------------------------------- positive

#[test]
fn production_prove_verify() {
    let (w, st) = fixture(2);
    let proof = prove(&w, &st).unwrap();
    assert!(
        proof.len() <= MAX_PROOF_BYTES,
        "proof {} bytes",
        proof.len()
    );
    verify(&st, &proof).unwrap();
    // The decoded proof carries the pinned height (+1 for the hiding domain doubling).
    let p: params::Proof = postcard::from_bytes(&proof).unwrap();
    assert_eq!(p.degree_bits, PROOF_DEGREE_BITS);
}

#[test]
fn prover_refuses_a_witness_that_does_not_match() {
    let (w, mut st) = fixture(3);
    st.root[0] += F::ONE;
    assert_eq!(prove(&w, &st), Err(ProveError::WitnessMismatch));
}

#[test]
fn fast_honest_proof_verifies() {
    let (w, st) = fixture(4);
    let pv = st.public_values();
    assert!(accepted(&honest_rows(&w, &st.scope), &pv, &pv));
}

// ---------------------------------------------------------------- statement binding

#[test]
fn proof_for_one_statement_fails_for_another() {
    let (w, st) = fixture(5);
    let rows = honest_rows(&w, &st.scope);
    let proof = fast_prove(&rows, &st.public_values()).unwrap();
    for (name, f) in [
        ("root", PV_ROOT),
        ("nullifier", PV_NULL + 7),
        ("scope", PV_SCOPE),
        ("message", PV_MSG + 3),
    ] {
        let mut pv = st.public_values();
        pv[f] += F::ONE;
        assert!(
            fast_verify(&pv, &proof).is_err(),
            "{name} rebinding accepted"
        );
    }
}

#[test]
fn message_is_free_at_proving_time_but_bound_after() {
    let (w, st) = fixture(6);
    let rows = honest_rows(&w, &st.scope);
    let mut other = st.clone();
    other.message[3] += F::ONE;
    assert!(accepted(
        &rows,
        &other.public_values(),
        &other.public_values()
    ));
    assert!(!accepted(
        &rows,
        &st.public_values(),
        &other.public_values()
    ));
}

#[test]
fn wrong_statement_values_rejected_at_both_layers() {
    let (w, st) = fixture(8);
    let rows = honest_rows(&w, &st.scope);
    for i in [PV_ROOT, PV_NULL, PV_SCOPE + 6] {
        let mut pv = st.public_values();
        pv[i] += F::ONE;
        assert_rejected("statement value", &rows, &pv);
    }
}

// ---------------------------------------------------------------- path forgeries

#[test]
fn wrong_sibling_rejected() {
    let (mut w, st) = fixture(9);
    w.sibs[7][2] += F::ONE;
    assert_rejected(
        "wrong sibling",
        &honest_rows(&w, &st.scope),
        &st.public_values(),
    );
}

#[test]
fn flipped_direction_bit_rejected() {
    let (mut w, st) = fixture(10);
    w.dirs[3] = !w.dirs[3];
    assert_rejected(
        "flipped direction",
        &honest_rows(&w, &st.scope),
        &st.public_values(),
    );
}

#[test]
fn non_boolean_direction_rejected() {
    let (w, st) = fixture(11);
    let (rows, pv) = forge(C2_DIR_BOOL, &w, &st);
    assert_rejected("dir = 2", &rows, &pv);
}

#[test]
fn unchained_cur_rejected() {
    let (w, st) = fixture(12);
    let mut rows = honest_rows(&w, &st.scope);
    let fake = other_secret(99);
    rows[12].cur = fake;
    rows[12].input = node_input(&fake, &rows[12].sib, rows[12].dir == F::ONE);
    let mut forged = st.clone();
    forged.root = rechain(&mut rows, 12);
    assert_rejected("unchained cur", &rows, &forged.public_values());
}

#[test]
fn short_path_rejected() {
    let (w, st) = fixture(13);
    let mut rows = honest_rows(&w, &st.scope);
    rows[0].input = [F::ZERO; WIDTH];
    rows[1].input = leaf_input(&w.s);
    rows[1].cur = [F::ZERO; DIGEST];
    let mut forged = st.clone();
    forged.root = rechain(&mut rows, 1);
    assert_rejected("short path", &rows, &forged.public_values());
}

#[test]
fn leaf_without_preimage_rejected() {
    // Prove an existing public leaf without its secret, starting the path at the leaf.
    let (w, st) = fixture(14);
    let mut rows = honest_rows(&w, &st.scope);
    let leaf = leaf_hash(&w.s);
    let s2 = other_secret(1234);
    for r in rows.iter_mut() {
        r.s = s2;
    }
    rows[0].input = [F::ZERO; WIDTH];
    rows[0].input[..DIGEST].copy_from_slice(&leaf);
    rows[1].cur = leaf;
    rows[1].input = node_input(&leaf, &rows[1].sib, rows[1].dir == F::ONE);
    rows[ROW_NULL].input = null_input(&s2, &st.scope);
    let mut forged = st.clone();
    forged.nullifier = nullifier(&s2, &st.scope);
    assert_rejected("leaf without preimage", &rows, &forged.public_values());
}

#[test]
fn secret_switch_between_leaf_and_nullifier_rejected() {
    let (w, st) = fixture(15);
    let s2 = other_secret(4321);
    let mut forged = st.clone();
    forged.nullifier = nullifier(&s2, &st.scope);
    // s column switches at the nullifier row.
    let mut rows = honest_rows(&w, &st.scope);
    for r in rows.iter_mut().skip(ROW_NULL) {
        r.s = s2;
    }
    rows[ROW_NULL].input = null_input(&s2, &st.scope);
    assert_rejected("s switch", &rows, &forged.public_values());
    // s column is s2 throughout but the leaf input still uses s1.
    let mut rows = honest_rows(&w, &st.scope);
    for r in rows.iter_mut() {
        r.s = s2;
    }
    rows[ROW_NULL].input = null_input(&s2, &st.scope);
    assert_rejected("s column vs leaf input", &rows, &forged.public_values());
}

#[test]
fn nullifier_from_other_secret_rejected() {
    // Double mint: honest membership for s1, fresh nullifier from s2 in the same scope.
    let (w, st) = fixture(24);
    let mut rows = honest_rows(&w, &st.scope);
    let s2 = other_secret(777);
    rows[ROW_NULL].input = null_input(&s2, &st.scope);
    let mut forged = st.clone();
    forged.nullifier = nullifier(&s2, &st.scope);
    assert_rejected(
        "nullifier from another secret",
        &rows,
        &forged.public_values(),
    );
}

#[test]
fn wrong_domain_tag_on_leaf_rejected() {
    let (w, st) = fixture(16);
    let mut rows = honest_rows(&w, &st.scope);
    rows[0].input[WIDTH - 1] = F::from_u32(DOM_NULL);
    let mut forged = st.clone();
    forged.root = rechain(&mut rows, 0);
    assert_rejected("leaf domain tag", &rows, &forged.public_values());
}

#[test]
fn poseidon2_fault_on_an_active_row_rejected() {
    // A wrong permutation output on a node row, carried honestly up the path.
    let (w, st) = fixture(18);
    let mut rows = honest_rows(&w, &st.scope);
    rows[7].fault = Some((100, F::ONE));
    let out = trunc(
        citrate_stark::poseidon2::fill_row(rows[7].input, rows[7].fault)
            [citrate_stark::poseidon2::OFF_OUTPUT..][..WIDTH]
            .try_into()
            .unwrap(),
    );
    let mut cur = out;
    for r in 8..=DEPTH {
        rows[r].cur = cur;
        rows[r].input = node_input(&cur, &rows[r].sib, rows[r].dir == F::ONE);
        cur = trunc(citrate_stark::poseidon2::permute(rows[r].input));
    }
    let mut forged = st.clone();
    forged.root = cur;
    assert_rejected(
        "poseidon2 fault on node row",
        &rows,
        &forged.public_values(),
    );
}

// ---------------------------------------------------------------- wrapper pins

#[test]
fn proof_at_another_height_rejected() {
    let (w, st) = fixture(17);
    let mut rows = honest_rows(&w, &st.scope);
    rows.extend(rows.clone()); // height 1024, same schedule in the first 512 rows
    let pv = st.public_values();
    let proof = fast_prove(&rows, &pv).unwrap();
    assert_eq!(fast_verify(&pv, &proof), Err(VerifyError::WrongHeight));
}

#[test]
fn proof_under_another_air_tag_or_parameter_set_rejected() {
    let (w, st) = fixture(19);
    let pv = st.public_values();
    let proof = fast_prove(&honest_rows(&w, &st.scope), &pv).unwrap();
    let other = params::verifier_config(&FAST, b"CITRATE/0x0131/TEST/AIR_OTHER");
    assert!(verify_with(&st, &proof, &other, &MembershipAir::new()).is_err());
    // A FAST-parameter proof never verifies under the production entry point.
    assert!(verify(&st, &proof).is_err());
    // And the production tag differs from the test tag.
    assert_ne!(
        AirId::MembershipV1.domain_tag(&PARAMS_B_PROVEN),
        TAG.to_vec()
    );
}

#[test]
fn malformed_bytes_fail_closed() {
    let (w, st) = fixture(20);
    let pv = st.public_values();
    let proof = fast_prove(&honest_rows(&w, &st.scope), &pv).unwrap();
    assert_eq!(fast_verify(&pv, &[]), Err(VerifyError::Malformed));
    assert_eq!(
        fast_verify(&pv, &proof[..proof.len() / 2]),
        Err(VerifyError::Malformed)
    );
    let mut trailing = proof.clone();
    trailing.push(0);
    assert_eq!(fast_verify(&pv, &trailing), Err(VerifyError::Malformed));
    assert_eq!(
        fast_verify(&pv, &vec![0u8; MAX_PROOF_BYTES + 1]),
        Err(VerifyError::TooLarge)
    );
    assert!(fast_verify(&pv, &vec![0xffu8; 4096]).is_err());
}

#[test]
fn tampered_proof_bytes_rejected() {
    let (w, st) = fixture(21);
    let pv = st.public_values();
    let proof = fast_prove(&honest_rows(&w, &st.scope), &pv).unwrap();
    let mut rng = StdRng::seed_from_u64(5);
    let mut ok = 0;
    for _ in 0..200 {
        let mut b = proof.clone();
        let i = rng.random_range(0..b.len());
        b[i] ^= 1u8 << rng.random_range(0..8u32);
        if fast_verify(&pv, &b).is_ok() {
            ok += 1;
        }
    }
    assert_eq!(ok, 0, "{ok} single-bit tampered proofs verified");
}

// ---------------------------------------------------------------- nullifier semantics

#[test]
fn nullifier_depends_only_on_secret_and_scope() {
    let (w, st) = fixture(22);
    let rows = honest_rows(&w, &st.scope);
    let mut used: HashSet<Vec<u32>> = HashSet::new();
    let mut mint = |s: &Statement| -> bool {
        accepted(&rows, &s.public_values(), &s.public_values())
            && used.insert(s.to_u32s()[PV_NULL..PV_SCOPE].to_vec())
    };
    assert!(mint(&st), "first mint");
    let mut st2 = st.clone();
    st2.message = felts([42; 8]);
    assert_eq!(st2.nullifier, nullifier(&w.s, &st.scope));
    assert!(
        !mint(&st2),
        "second mint in the same scope must hit the used-nullifier set"
    );
    let scope3 = felts([9, 9, 9, 9, 9, 9, 9]);
    let st3 = Statement::for_witness(&w, scope3, st.message);
    assert_ne!(st3.nullifier, st.nullifier);
    let pv3 = st3.public_values();
    assert!(accepted(&honest_rows(&w, &scope3), &pv3, &pv3));
}

// ---------------------------------------------------------------- zero knowledge (sanity, not a proof)

#[test]
fn zk_proofs_are_randomized() {
    let (w, st) = fixture(23);
    let pv = st.public_values();
    let air = MembershipAir::new();
    let mut commits = HashSet::new();
    let mut s0 = HashSet::new();
    for _ in 0..8 {
        let cfg = params::prover_config(&FAST, TAG);
        let p =
            p3_uni_stark::prove(&cfg, &air, build_trace(&honest_rows(&w, &st.scope)), &pv).unwrap();
        commits.insert(postcard::to_allocvec(&p.commitments).unwrap());
        s0.insert(postcard::to_allocvec(&p.opened_values.trace_local[COL_S]).unwrap());
    }
    assert_eq!(
        commits.len(),
        8,
        "trace commitments repeat for a fixed witness"
    );
    assert_eq!(
        s0.len(),
        8,
        "out-of-domain openings of the secret column repeat"
    );
}

#[test]
fn zk_hiding_budget_is_enforced() {
    // HidingFriPcs refuses to commit when N < 2 * (queries + D * points): height 32.
    let (w, st) = fixture(25);
    let rows: Vec<RowSpec> = honest_rows(&w, &st.scope).into_iter().take(32).collect();
    assert!(fast_prove(&rows, &st.public_values()).is_none());
}

#[test]
fn zk_secret_and_path_limbs_never_opened() {
    let (w, st) = fixture(26);
    let pv = st.public_values();
    let cfg = params::prover_config(&FAST, TAG);
    let p = p3_uni_stark::prove(
        &cfg,
        &MembershipAir::new(),
        build_trace(&honest_rows(&w, &st.scope)),
        &pv,
    )
    .unwrap();
    let mut secrets: HashSet<u32> = w.s.iter().map(|f| f.as_canonical_u32()).collect();
    for sib in &w.sibs {
        secrets.extend(sib.iter().map(|f| f.as_canonical_u32()));
    }
    let hits = p
        .opening_proof
        .1
        .input_openings
        .iter()
        .flat_map(|b| {
            b.opened_values
                .iter()
                .flatten()
                .flatten()
                .map(|f| f.as_canonical_u32())
        })
        .filter(|v| secrets.contains(v))
        .count();
    assert_eq!(
        hits, 0,
        "{hits} opened LDE values equal a secret or path limb"
    );
}
