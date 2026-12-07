// citrate/core/execution/benches/mldsa65_bench.rs
//
// ADR_PQ_ACCOUNTS_2026-12-07 (3.1): wall-clock cost of the 0x0123 ML-DSA-65
// verify precompile next to ECRECOVER (0x01, 3,000 gas), the Ethereum gas
// reference. The schedule is safe when 0x0123 buys no more wall-clock time per
// gas than ECRECOVER does; compare the ns-per-gas figures printed below.
//
//   cargo bench -p citrate-execution --bench mldsa65_bench
//
// Inputs are deterministic (keys from a fixed small seed built at run time).

use citrate_execution::precompiles::{mldsa65, standard, PrecompileExecutor};
use criterion::{black_box, criterion_group, criterion_main, Criterion};
use k256::ecdsa::SigningKey;
use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign};

fn mldsa_input(msg_len: usize) -> Vec<u8> {
    let kp = generate_key_pair([7u8; 32]);
    let msg = vec![0x42u8; msg_len];
    let ctx = b"citrate-pq-account/v1/userop";
    let sig = sign(&kp.signing_key, &msg, ctx, [8u8; 32]).unwrap_or_else(|_| std::process::abort());
    mldsa65::encode_input(kp.verification_key.as_ref(), sig.as_ref(), ctx, &msg).unwrap_or_default()
}

fn ecrecover_input() -> Vec<u8> {
    let mut k = [0u8; 32];
    k[31] = 9;
    let sk = SigningKey::from_slice(&k).unwrap_or_else(|_| std::process::abort());
    let hash = [0x24u8; 32];
    let (sig, recid) = sk
        .sign_prehash_recoverable(&hash)
        .unwrap_or_else(|_| std::process::abort());
    let mut input = vec![0u8; 128];
    input[..32].copy_from_slice(&hash);
    input[63] = 27 + recid.to_byte();
    input[64..128].copy_from_slice(&sig.to_bytes());
    input
}

fn bench(c: &mut Criterion) {
    let cases = [
        ("mldsa65_verify_digest32", mldsa_input(32)),
        (
            "mldsa65_verify_msg8k",
            mldsa_input(mldsa65::MAX_MESSAGE_LEN),
        ),
        ("mldsa65_verify_malformed", vec![0u8; 64]),
    ];
    for (name, input) in &cases {
        let gas = mldsa65::gas_for_len(input.len());
        eprintln!("{name}: gas {gas}, input {} bytes", input.len());
        c.bench_function(name, |b| {
            b.iter(|| mldsa65::execute(black_box(input), u64::MAX))
        });
    }
    let input = ecrecover_input();
    eprintln!("ecrecover_reference: gas 3000");
    c.bench_function("ecrecover_reference", |b| {
        let mut ex = PrecompileExecutor::new();
        b.iter(|| ex.execute(&standard::ECRECOVER, black_box(&input), 3_000))
    });
}

criterion_group!(benches, bench);
criterion_main!(benches);
