//! Soundness of the pinned parameter set for AIR_MEMBERSHIP_V1, from Plonky3's own
//! calculator (p3-security). Grinding is NOT counted (lead decision 1, 2026-12-08): every
//! grinding site is zero by default. Classical bits in the proven regime must stay at or
//! above 128. Quantum: each round-by-round term halved, collision charged at
//! digest_bits / 3 (the spike's conservative accounting); must stay at or above 100.
//! `CITRATE_STARK_COUNT_GRIND=1` counts grinding, for comparison only.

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
use p3_security::stark::{conjectured_security_report, proven_security_report};
use p3_uni_stark::{OpeningShape, StarkSecurityParams};

const MODULUS_BITS: usize = 247; // floor(log2 |KoalaBear^8|)
const COLLISION_BITS: usize = 192; // 384-bit digests
const DIGEST_BITS: f64 = 384.0;

#[test]
fn pinned_parameters_meet_the_security_floor() {
    let air = MembershipAir::new();
    let log_h = AirId::MembershipV1.log_trace_height();
    let fp = fri_parameters_for_analysis(&PARAMS_B_PROVEN);
    let no_grind = std::env::var("CITRATE_STARK_COUNT_GRIND").is_err();
    let grinding = if no_grind {
        GrindingSites::default()
    } else {
        GrindingSites {
            out_of_domain: PARAMS_B_PROVEN.ood_pow_bits,
            ..fp.grinding_sites()
        }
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
    let regime = FriRegime {
        log_blowup: params.fri_log_blowup,
        num_queries: params.fri_num_queries,
        log_final_poly_len: params.fri_log_final_poly_len,
        max_log_arity: params.fri_max_log_arity,
        commit_pow_bits: if no_grind { 0 } else { params.fri_commit_proof_of_work_bits },
        query_pow_bits: if no_grind { 0 } else { params.fri_query_proof_of_work_bits },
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
        log_trace_length: log_h + 1,
        modulus_bits: params.num_modulus_bits,
        collision_resistance: params.collision_resistance,
        num_batched_functions: params.num_batched_functions,
    };
    let proven = proven_security_report(&regime, &airp, &shape, &[], &params.grinding);
    let conj = conjectured_security_report(&regime, &airp, &shape, &[], &params.grinding);
    let best = match &proven.ldr {
        Some(l) if l.security_bits() > proven.udr.security_bits() => l.clone(),
        _ => proven.udr.clone(),
    };
    let quantum = best
        .terms()
        .iter()
        .map(|t| {
            if t.label.to_lowercase().contains("collision") {
                DIGEST_BITS / 3.0
            } else {
                t.bits.bits() / 2.0
            }
        })
        .fold(f64::INFINITY, f64::min);
    let (p, c) = (proven.security_bits(), conj.security_bits());
    println!("no_grind={no_grind} proven {p:.1} conjectured {c:.1} quantum(proven) {quantum:.1}");
    for t in best.terms() {
        println!("  term {:<40} {:.1}", t.label, t.bits.bits());
    }
    assert!(p >= 128.0, "proven classical {p}");
    assert!(c >= p, "conjectured {c} < proven {p}");
    assert!(quantum >= 100.0, "quantum (proven, conservative) {quantum}");
}
