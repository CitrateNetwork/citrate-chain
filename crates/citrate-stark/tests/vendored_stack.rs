//! End-to-end check that the vendored Plonky3 stack proves and verifies under the pinned
//! B-proven parameter set, and that the wrapper pins (domain tag, public values, rev)
//! bite. The membership AIR and its negative suite are B21 M1 (separate PR).
//!
//! Run in release (`cargo test --release -p citrate-stark`): the 20-bit query grinding is
//! slow in a debug build.

use p3_air::{Air, AirBuilder, BaseAir, WindowAccess};
use p3_field::PrimeCharacteristicRing;
use p3_matrix::dense::RowMajorMatrix;
use p3_symmetric::CryptographicHasher;

use citrate_stark::params::{
    F, PARAMS_B_PROVEN, Proof, prover_config, seeded_prover_config_for_tests, verifier_config,
};
use citrate_stark::transcript::Sha3_384Hash;
use citrate_stark::{AirId, PLONKY3_REV};

/// Two-column Fibonacci: public (a, b, x); x is the right cell of the last row.
struct Fib;

impl BaseAir<F> for Fib {
    fn width(&self) -> usize {
        2
    }
    fn num_public_values(&self) -> usize {
        3
    }
    fn max_constraint_degree(&self) -> Option<usize> {
        Some(2)
    }
}

impl<AB: AirBuilder<F = F>> Air<AB> for Fib {
    fn eval(&self, builder: &mut AB) {
        let main = builder.main();
        let pis = builder.public_values();
        let (a, b, x) = (pis[0], pis[1], pis[2]);
        let local = main.current_slice();
        let next = main.next_slice();
        let (l, r) = (local[0], local[1]);
        let (nl, nr) = (next[0], next[1]);
        builder.when_first_row().assert_eq(l, a);
        builder.when_first_row().assert_eq(r, b);
        builder.when_transition().assert_eq(r, nl);
        builder.when_transition().assert_eq(l + r, nr);
        builder.when_last_row().assert_eq(r, x);
    }
}

const H: usize = 512;

fn trace(a: u32, b: u32) -> (RowMajorMatrix<F>, Vec<F>) {
    let mut v = Vec::with_capacity(2 * H);
    let (mut l, mut r) = (F::from_u32(a), F::from_u32(b));
    for _ in 0..H {
        v.push(l);
        v.push(r);
        let n = l + r;
        l = r;
        r = n;
    }
    let x = v[2 * H - 1];
    (
        RowMajorMatrix::new(v, 2),
        vec![F::from_u32(a), F::from_u32(b), x],
    )
}

fn tag() -> Vec<u8> {
    // A test-only tag; real AIRs take theirs from AirId::domain_tag.
    b"CITRATE/0x0131/TEST/FIB".to_vec()
}

#[test]
fn production_parameters_prove_and_verify_through_postcard() {
    let (t, pv) = trace(1, 1);
    let proof =
        p3_uni_stark::prove(&prover_config(&PARAMS_B_PROVEN, &tag()), &Fib, t, &pv).unwrap();
    let bytes = postcard::to_allocvec(&proof).unwrap();
    let back: Proof = postcard::from_bytes(&bytes).unwrap();
    p3_uni_stark::verify(&verifier_config(&PARAMS_B_PROVEN, &tag()), &Fib, &back, &pv).unwrap();
}

#[test]
fn wrong_public_value_rejected() {
    let (t, pv) = trace(2, 3);
    let proof =
        p3_uni_stark::prove(&prover_config(&PARAMS_B_PROVEN, &tag()), &Fib, t, &pv).unwrap();
    let mut bad = pv.clone();
    bad[2] += F::ONE;
    assert!(
        p3_uni_stark::verify(
            &verifier_config(&PARAMS_B_PROVEN, &tag()),
            &Fib,
            &proof,
            &bad
        )
        .is_err()
    );
}

#[test]
fn other_domain_tag_rejected() {
    let (t, pv) = trace(5, 8);
    let proof =
        p3_uni_stark::prove(&prover_config(&PARAMS_B_PROVEN, &tag()), &Fib, t, &pv).unwrap();
    let other = b"CITRATE/0x0131/TEST/FIB2".to_vec();
    assert!(
        p3_uni_stark::verify(
            &verifier_config(&PARAMS_B_PROVEN, &other),
            &Fib,
            &proof,
            &pv
        )
        .is_err()
    );
}

#[test]
fn weaker_parameter_set_rejected() {
    // A proof made with fewer queries must not verify under the pinned set.
    let weak = citrate_stark::ParamSet {
        num_queries: 40,
        ..PARAMS_B_PROVEN
    };
    let (t, pv) = trace(13, 21);
    let proof = p3_uni_stark::prove(&prover_config(&weak, &tag()), &Fib, t, &pv).unwrap();
    let r = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
        p3_uni_stark::verify(
            &verifier_config(&PARAMS_B_PROVEN, &tag()),
            &Fib,
            &proof,
            &pv,
        )
        .is_ok()
    }));
    assert!(
        !r.unwrap_or(false),
        "a 40-query proof verified under the 140-query set"
    );
}

#[test]
fn hiding_proofs_are_randomized() {
    let mut commits = std::collections::HashSet::new();
    for _ in 0..4 {
        let (t, pv) = trace(1, 2);
        let proof =
            p3_uni_stark::prove(&prover_config(&PARAMS_B_PROVEN, &tag()), &Fib, t, &pv).unwrap();
        commits.insert(postcard::to_allocvec(&proof.commitments).unwrap());
    }
    assert_eq!(
        commits.len(),
        4,
        "trace commitments repeat for a fixed witness"
    );
}

#[test]
fn seeded_test_config_is_deterministic() {
    let (t1, pv) = trace(1, 2);
    let (t2, _) = trace(1, 2);
    let p1 = p3_uni_stark::prove(
        &seeded_prover_config_for_tests(&PARAMS_B_PROVEN, &tag(), 7),
        &Fib,
        t1,
        &pv,
    )
    .unwrap();
    let p2 = p3_uni_stark::prove(
        &seeded_prover_config_for_tests(&PARAMS_B_PROVEN, &tag(), 7),
        &Fib,
        t2,
        &pv,
    )
    .unwrap();
    assert_eq!(
        postcard::to_allocvec(&p1).unwrap(),
        postcard::to_allocvec(&p2).unwrap()
    );
}

#[test]
fn sha3_384_known_answer() {
    // FIPS 202 SHA3-384("abc").
    let want = "ec01498288516fc926459f58e2c6ad8df9b473cb0fc08c2596da7cf0e49be4b298d88cea927ac7f539f1edf228376d25";
    let got = Sha3_384Hash.hash_iter(*b"abc");
    let hex: String = got.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(hex, want);
    // Byte-at-a-time and slice paths agree across the internal buffer boundary.
    let long: Vec<u8> = (0..1000u32).map(|i| (i * 7) as u8).collect();
    assert_eq!(
        Sha3_384Hash.hash_iter(long.iter().copied()),
        Sha3_384Hash.hash_iter_slices([&long[..300], &long[300..]])
    );
}

#[test]
fn pinned_parameter_set_is_the_spike_recommendation() {
    let p = PARAMS_B_PROVEN;
    assert_eq!(
        (
            p.log_blowup,
            p.num_queries,
            p.query_pow_bits,
            p.batch_pow_bits
        ),
        (3, 140, 20, 10)
    );
    assert_eq!(
        (
            p.commit_pow_bits,
            p.ood_pow_bits,
            p.log_final_poly_len,
            p.max_log_arity,
            p.cap_height
        ),
        (0, 0, 0, 1, 0)
    );
    assert_eq!(citrate_stark::params::EXT_DEGREE, 8);
    assert_eq!(citrate_stark::params::DIGEST_U64 * 64, 384);
}

#[test]
fn air_ids_and_domain_tags() {
    // Id 1 (AIR_MEMBERSHIP_V1) was retired before genesis and is never reused.
    assert_eq!(citrate_stark::params::RETIRED_AIR_IDS, &[1]);
    assert_eq!(AirId::from_u32(1), None);
    assert_eq!(AirId::from_u32(0), None);
    assert_eq!(AirId::from_u32(2), Some(AirId::MembershipV2));
    assert_eq!(AirId::from_u32(3), None);
    assert_eq!(AirId::MembershipV2.log_trace_height(), 9);
    let t = AirId::MembershipV2.domain_tag(&PARAMS_B_PROVEN);
    assert_eq!(
        std::str::from_utf8(&t).unwrap(),
        "CITRATE/0x0131/2/AIR_MEMBERSHIP_V2/KB8-K384-SHA3_384-R8-Q140-QP20-BP10-A2-IB/H512"
    );
    let weak = citrate_stark::ParamSet {
        name: "OTHER",
        ..PARAMS_B_PROVEN
    };
    assert_ne!(AirId::MembershipV2.domain_tag(&weak), t);
}

/// The domain tag binds the parameter set by its name, so the name must be a function of
/// the values: editing a value without renaming the set fails here (REVIEWER-3 #615 note 1).
#[test]
fn parameter_set_name_is_derived_from_its_values() {
    let p = PARAMS_B_PROVEN;
    assert_eq!(
        (
            p.commit_pow_bits,
            p.ood_pow_bits,
            p.log_final_poly_len,
            p.cap_height
        ),
        (0, 0, 0, 0)
    );
    let derived = format!(
        "KB{}-K{}-SHA3_384-R{}-Q{}-QP{}-BP{}-A{}-IB",
        citrate_stark::params::EXT_DEGREE,
        citrate_stark::params::DIGEST_U64 * 64,
        1usize << p.log_blowup,
        p.num_queries,
        p.query_pow_bits,
        p.batch_pow_bits,
        1usize << p.max_log_arity,
    );
    assert_eq!(p.name, derived);
}

#[test]
fn rev_pin_matches_vendor_toml() {
    let p = concat!(
        env!("CARGO_MANIFEST_DIR"),
        "/../../third_party/plonky3/VENDOR.toml"
    );
    let s = std::fs::read_to_string(p).unwrap();
    assert!(
        s.contains(&format!("rev = \"{PLONKY3_REV}\"")),
        "VENDOR.toml rev != PLONKY3_REV"
    );
}

/// CITRATE PATCH 0001 (third_party/plonky3/patches): the PCS batches its claimed openings
/// with one independent coefficient per claimed evaluation, drawn as one fixed-length step
/// after the claims and the batch grind, and never with the powers of a single `alpha`.
/// The soundness test charges the batch-combination term as `BatchCoefficients::Independent`
/// (PATCH 0002), which is only sound while this holds.
#[test]
fn fri_batches_openings_with_independent_coefficients() {
    use citrate_stark::params::Challenge;
    use p3_challenger::fs::{Kind, Length};
    use p3_fri::PcsShape;

    // Two commitments: a matrix of width 3 opened at two points, and one of width 5 at one.
    let shape = PcsShape {
        claimed_evaluation_counts: vec![vec![vec![3, 3]], vec![vec![5]]],
        batch_pow_bits: PARAMS_B_PROVEN.batch_pow_bits,
    };
    assert_eq!(shape.num_batch_coefficients(), 11);
    assert_eq!(shape.num_drawn_coefficients(), 10);
    let pattern = shape.pattern::<F, Challenge>();
    let steps = pattern.interactions();
    assert!(
        steps.iter().all(|s| s.label() != "alpha"),
        "the PCS must not draw a single batching challenge"
    );
    let draws: Vec<_> = steps
        .iter()
        .filter(|s| s.label() == "batch_coefficients")
        .collect();
    assert_eq!(draws.len(), 1, "one fixed-length coefficient step");
    assert_eq!(draws[0].kind(), Kind::Challenge);
    assert_eq!(draws[0].length(), Length::Fixed(10));
    // The draw comes after every claimed evaluation and after the batch grind.
    let pos = |label: &str| {
        steps
            .iter()
            .rposition(|s| s.label() == label)
            .unwrap_or_else(|| panic!("no {label} step"))
    };
    assert!(pos("claimed_evaluations") < pos("batch_coefficients"));
    assert!(pos("batch_pow") < pos("batch_coefficients"));

    // A single claimed evaluation needs no draw: its coefficient is one.
    let single = PcsShape {
        claimed_evaluation_counts: vec![vec![vec![1]]],
        batch_pow_bits: 0,
    };
    assert_eq!(single.num_drawn_coefficients(), 0);
    assert!(
        single
            .pattern::<F, Challenge>()
            .interactions()
            .iter()
            .all(|s| s.label() != "batch_coefficients")
    );
}
