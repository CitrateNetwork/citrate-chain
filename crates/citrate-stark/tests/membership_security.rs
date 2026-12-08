//! Soundness of the pinned parameter set for AIR_MEMBERSHIP_V2, from Plonky3's own
//! calculator (p3-security, with Citrate patch 0002 for the independent batching
//! coefficients of patch 0001; docs/precompiles/STARK_SOUNDNESS.md).
//!
//! Grinding is NOT counted (lead decision 1, 2026-12-08): every grinding site is passed as
//! zero, so the numbers below hold even if all proof-of-work were removed. Floors:
//! - classical, proven (best of the unique-decoding and Johnson-bound regimes): >= 128 bits;
//! - quantum, conservative: each round-by-round term halved, the commitment-collision term
//!   charged at digest_bits / 3 (BHT): >= 100 bits.
//!
//! `CITRATE_STARK_COUNT_GRIND=1` additionally prints the terms with the grinding sites
//! counted, for comparison only; the assertions never use them.

use citrate_stark::AirId;
use citrate_stark::membership::MembershipAir;
use citrate_stark::params::{
    Challenge, EXT_DEGREE, F, PARAMS_B_PROVEN, fri_parameters_for_analysis,
};
use p3_air::symbolic::AirLayout;
use p3_field::PrimeCharacteristicRing;
use p3_field::coset::TwoAdicMultiplicativeCoset;
use p3_security::fri::FriRegime;
use p3_security::grinding::GrindingSites;
use p3_security::shape::{InstanceShape, StarkAirParams};
use p3_security::stark::{
    BatchCoefficients, conjectured_security_report_with_batching,
    proven_security_report_with_batching,
};
use p3_security::{RegimeReport, SecurityReport};
use p3_uni_stark::{OpeningShape, StarkSecurityParams};

const MODULUS_BITS: usize = 247; // floor(log2 |KoalaBear^8|)
const COLLISION_BITS: usize = 192; // 384-bit digests
const DIGEST_BITS: f64 = 384.0;

struct Measured {
    proven: SecurityReport,
    conjectured: RegimeReport,
    num_batched_functions: usize,
}

fn measure(grinding_counted: bool) -> Measured {
    let air = MembershipAir::new();
    let log_h = AirId::MembershipV2.log_trace_height();
    let fp = fri_parameters_for_analysis(&PARAMS_B_PROVEN);
    let grinding = if grinding_counted {
        GrindingSites {
            out_of_domain: PARAMS_B_PROVEN.ood_pow_bits,
            ..fp.grinding_sites()
        }
    } else {
        GrindingSites::default()
    };
    let params = StarkSecurityParams::from_air::<F, Challenge, MembershipAir>(
        fp.security_regime(),
        &air,
        AirLayout::from_air::<F>(&air),
        TwoAdicMultiplicativeCoset::new(F::ONE, log_h).unwrap(),
        MODULUS_BITS,
        COLLISION_BITS,
        2,
        OpeningShape::hiding(EXT_DEGREE),
        grinding,
    );
    let (commit_pow_bits, query_pow_bits) = if grinding_counted {
        (
            params.fri_commit_proof_of_work_bits,
            params.fri_query_proof_of_work_bits,
        )
    } else {
        (0, 0)
    };
    let regime = FriRegime {
        log_blowup: params.fri_log_blowup,
        num_queries: params.fri_num_queries,
        log_final_poly_len: params.fri_log_final_poly_len,
        max_log_arity: params.fri_max_log_arity,
        commit_pow_bits,
        query_pow_bits,
    };
    let airp = StarkAirParams {
        num_constraints: params.num_constraints,
        max_constraint_degree: params.air_max_constraint_degree,
        num_quotient_chunks: params.num_quotient_chunks,
        max_combo: params.max_combo,
    };
    assert_eq!(
        airp.num_constraints,
        citrate_stark::membership::NUM_CONSTRAINTS
    );
    let shape = InstanceShape {
        log_trace_length: log_h + 1, // hiding doubles the committed trace
        modulus_bits: params.num_modulus_bits,
        collision_resistance: params.collision_resistance,
        num_batched_functions: params.num_batched_functions,
    };
    // Patch 0001: the PCS batches with independent coefficients (asserted structurally in
    // vendored_stack.rs::fri_batches_openings_with_independent_coefficients).
    let batching = BatchCoefficients::Independent;
    Measured {
        proven: proven_security_report_with_batching(
            &regime,
            &airp,
            &shape,
            &[],
            &params.grinding,
            batching,
        ),
        conjectured: conjectured_security_report_with_batching(
            &regime,
            &airp,
            &shape,
            &[],
            &params.grinding,
            batching,
        ),
        num_batched_functions: params.num_batched_functions,
    }
}

/// Conservative quantum bits of one regime: round-by-round terms halved, the collision
/// term charged at digest_bits / 3.
fn quantum(r: &RegimeReport) -> f64 {
    r.terms()
        .iter()
        .map(|t| {
            if t.label.to_lowercase().contains("collision") {
                DIGEST_BITS / 3.0
            } else {
                t.bits.bits() / 2.0
            }
        })
        .fold(f64::INFINITY, f64::min)
}

fn print_regime(name: &str, r: &RegimeReport) {
    println!(
        "  {name}: classical {:.1}, quantum {:.1}",
        r.security_bits(),
        quantum(r)
    );
    for t in r.terms() {
        println!("    term {:<40} {:.1}", t.label, t.bits.bits());
    }
}

fn best_proven(m: &Measured) -> RegimeReport {
    match &m.proven.ldr {
        Some(l) if l.security_bits() > m.proven.udr.security_bits() => l.clone(),
        _ => m.proven.udr.clone(),
    }
}

#[test]
fn pinned_parameters_meet_the_security_floor_without_grinding() {
    let m = measure(false);
    println!(
        "AIR_MEMBERSHIP_V2, grinding NOT counted, batched functions {}",
        m.num_batched_functions
    );
    print_regime("proven UDR", &m.proven.udr);
    if let Some(l) = &m.proven.ldr {
        print_regime("proven LDR (Johnson)", l);
    }
    print_regime("conjectured", &m.conjectured);
    if std::env::var("CITRATE_STARK_COUNT_GRIND").is_ok() {
        let g = measure(true);
        println!("for comparison only, grinding counted:");
        print_regime("proven best", &best_proven(&g));
    }

    let best = best_proven(&m);
    let (p, c, q) = (
        m.proven.security_bits(),
        m.conjectured.security_bits(),
        quantum(&best),
    );
    assert!(p >= 128.0, "proven classical {p} (grinding not counted)");
    assert!(c >= p, "conjectured {c} < proven {p}");
    assert!(
        q >= 100.0,
        "quantum (proven, conservative) {q} (grinding not counted)"
    );
}
