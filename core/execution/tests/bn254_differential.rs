// citrate/core/execution/tests/bn254_differential.rs
//
// TOK1B C2-7 (board #10, CONS-S2): BN254 differential between the two BN254
// implementations in citrate-execution, for the EVM precompiles 0x06 ecAdd,
// 0x07 ecMul and 0x08 ecPairing (EIP-196, EIP-197, Istanbul gas EIP-1108).
//
//   live  = REVM's precompiles exactly as the Citrate EVM registers them:
//           `EvmHandler::mainnet_with_spec(SpecId::CANCUN)` plus
//           `revm_adapter::register_citrate_precompiles` (revm-precompile 8,
//           backed by substrate-bn 0.6). Every contract CALL/STATICCALL, every
//           transaction and every `eth_call` to these addresses runs this.
//   node  = `PrecompileExecutor::execute` (arkworks ark-bn254 0.4), the
//           second implementation in `precompiles/mod.rs`.
//   tx    = the production executor entry point (`Executor::simulate_transaction`,
//           the `eth_call` path) with a top-level call to the precompile, which
//           routes to REVM once the hardening activation is on (40204 pins it at
//           genesis on the reroll). Checks routing, output and the gas charged.
//
// Any difference between live and node on any input is a disagreement: the
// output bytes, whether the call fails, a panic, or the gas used. All failures
// are one class: inside the EVM every precompile error (out of gas or invalid
// input) halts the frame and consumes all gas forwarded to it, so a contract
// cannot tell the error kinds apart.
//
// Inputs: (a) the go-ethereum bn256 vectors (v1.14.12,
// core/vm/testdata/precompiles, the EIP-196/197 reference set) under
// tests/fixtures/bn254/; (b) a fixed invalid-input corpus (points not on the
// curve, G2 points outside the subgroup, coordinates >= p, wrong lengths,
// infinity encodings, scalars >= r, gas boundaries); (c) a seeded proptest
// differential over structured and raw inputs (`BN254_DIFF_CASES` cases per
// operation, default 32; `BN254_DIFF_SEED` hex, default fixed).
//
// The live path is also checked against the EIP semantics on (a) and (b).
//
// Scope (owner decision 2026-12-11): this differential is the NON-TOK1B path (r1007 replay,
// devnets). On a TOK1B genesis 0x06 / 0x07 / 0x08 (and 0x0a) are retired, reserved
// always-failing addresses from block 0 (`precompiles::TOK1B_RETIRED_PRECOMPILE_ADDRESSES`;
// tests/tok1b_retired_pairing_verifiers.rs), so no TOK1B node runs either implementation;
// `the_differential_runs_off_tok1b` pins that this binary never takes the TOK1B path.
//
// Result file: `consensus/bn254-differential.result` at the workspace root.
// `BN254_DIFF_WRITE=1 BN254_DIFF_COMMIT=<sha>` writes it from a run;
// `result_file_is_current` fails when the tested sources changed since.

use ark_bn254::{Fq, Fq2, Fr, G1Affine, G1Projective, G2Affine, G2Projective};
use ark_ec::{AffineRepr, CurveGroup};
use ark_ff::{BigInteger, Field, PrimeField};
use citrate_consensus::types::{
    Block, BlockBuilder, Hash, PublicKey, Signature, Transaction as ConsensusTransaction, VrfProof,
};
use citrate_execution::activation::set_pba_hardening_height;
use citrate_execution::precompiles::PrecompileExecutor;
use citrate_execution::revm_adapter::register_citrate_precompiles;
use citrate_execution::{address_utils, types::Address, Executor, StateDB};
use num_bigint::BigUint;
use primitive_types::U256;
use proptest::prelude::*;
use proptest::test_runner::{Config, RngAlgorithm, TestRng, TestRunner};
use revm::db::EmptyDB;
use revm::handler::register::EvmHandler;
use revm::precompile::Precompile;
use revm::primitives::{Address as RevmAddress, Bytes, Env, SpecId};
use revm::ContextPrecompile;
use sha2::{Digest, Sha256};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::{Path, PathBuf};
use std::sync::Arc;

// ---------------------------------------------------------------------------
// Constants
// ---------------------------------------------------------------------------

/// BN254 base field modulus p.
const P_HEX: &str = "30644e72e131a029b85045b68181585d97816a916871ca8d3c208c16d87cfd47";
/// BN254 group order r.
const R_HEX: &str = "30644e72e131a029b85045b68181585d2833e84879b9709143e1f593f0000001";
/// EIP-197 encoding of the G2 generator: x_im | x_re | y_im | y_re.
const G2_GEN_HEX: &str = concat!(
    "198e9393920d483a7260bfb731fb5d25f1aa493335a9e71297e485b7aef312c2",
    "1800deef121f1e76426a00665e5c4479674322d4f75edadd46debd5cd992f6ed",
    "090689d0585ff075ec9e99ad690c3395bc4b313370b38ef355acdadcd122975b",
    "12c85ea5db8c6deb4aab71808dcb408fe3d1e7690c43d37b4ce6cc0166fa7daa",
);

const VECTOR_DIR: &str = "tests/fixtures/bn254/geth-v1.14.12";
const VECTOR_FILES: [(&str, Op); 3] = [
    ("bn256Add.json", Op::Add),
    ("bn256ScalarMul.json", Op::Mul),
    ("bn256Pairing.json", Op::Pair),
];
const RESULT_PATH: &str = "consensus/bn254-differential.result";
const DEFAULT_SEED: &str = "c27b0254c27b0254c27b0254c27b0254c27b0254c27b0254c27b0254c27b0254";
/// Minimum total fuzz iterations a committed result must record.
const MIN_RECORDED_FUZZ_ITERATIONS: u64 = 10_000;
const BIG_GAS: u64 = 10_000_000;

// ---------------------------------------------------------------------------
// The two implementations
// ---------------------------------------------------------------------------

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
enum Op {
    Add,
    Mul,
    Pair,
}

impl Op {
    fn byte(self) -> u8 {
        match self {
            Op::Add => 0x06,
            Op::Mul => 0x07,
            Op::Pair => 0x08,
        }
    }

    /// Istanbul (EIP-1108) gas for an input of `len` bytes.
    fn gas(self, len: usize) -> u64 {
        match self {
            Op::Add => 150,
            Op::Mul => 6_000,
            Op::Pair => 45_000 + 34_000 * (len / 192) as u64,
        }
    }

    fn address(self) -> Address {
        let mut a = [0u8; 20];
        a[19] = self.byte();
        Address(a)
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
enum Outcome {
    Ok { output: Vec<u8>, gas: u64 },
    Halt,
    Panic,
}

impl Outcome {
    fn short(&self) -> String {
        match self {
            Outcome::Ok { output, gas } => {
                format!("ok(gas {gas}, out {})", hex::encode(output))
            }
            Outcome::Halt => "halt".to_string(),
            Outcome::Panic => "PANIC".to_string(),
        }
    }
}

/// REVM's 0x06-0x08 as the Citrate EVM registers them.
struct Live {
    add: Precompile,
    mul: Precompile,
    pair: Precompile,
    env: Env,
}

impl Live {
    fn new(hardened: bool, agent_fork: bool) -> Self {
        let mut handler = EvmHandler::<'_, (), EmptyDB>::mainnet_with_spec(SpecId::CANCUN);
        register_citrate_precompiles(&mut handler, hardened, agent_fork);
        let mut set = handler.pre_execution.load_precompiles();
        let map = set.to_mut();
        let take = |b: u8| -> Precompile {
            match map.get(&RevmAddress::with_last_byte(b)) {
                Some(ContextPrecompile::Ordinary(p)) => p.clone(),
                Some(_) => panic!("0x{b:02x} is registered as a context precompile"),
                None => panic!("0x{b:02x} is not registered in the Citrate EVM"),
            }
        };
        Self {
            add: take(0x06),
            mul: take(0x07),
            pair: take(0x08),
            env: Env::default(),
        }
    }

    fn run(&self, op: Op, input: &[u8], gas: u64) -> Outcome {
        let p = match op {
            Op::Add => &self.add,
            Op::Mul => &self.mul,
            Op::Pair => &self.pair,
        };
        let bytes = Bytes::copy_from_slice(input);
        match catch_unwind(AssertUnwindSafe(|| p.call_ref(&bytes, gas, &self.env))) {
            Ok(Ok(out)) => Outcome::Ok {
                output: out.bytes.to_vec(),
                gas: out.gas_used,
            },
            Ok(Err(_)) => Outcome::Halt,
            Err(_) => Outcome::Panic,
        }
    }
}

/// The arkworks `PrecompileExecutor` path.
fn node_run(op: Op, input: &[u8], gas: u64) -> Outcome {
    let mut ex = PrecompileExecutor::new();
    match catch_unwind(AssertUnwindSafe(|| ex.execute(&op.address(), input, gas))) {
        Ok(Ok(r)) if r.success => Outcome::Ok {
            output: r.output,
            gas: r.gas_used,
        },
        Ok(_) => Outcome::Halt,
        Err(_) => Outcome::Panic,
    }
}

/// What EIP-196/197 require of an input.
#[derive(Clone, Debug)]
enum Spec {
    /// Any differential result is accepted (the EIP leaves the case to the
    /// generic rules; the differential still applies).
    Any,
    Halt,
    OkAny,
    Ok(Vec<u8>),
}

#[derive(Default)]
struct Tally {
    compared: u64,
    disagreements: u64,
    spec_violations: u64,
    notes: Vec<String>,
}

impl Tally {
    fn note(&mut self, s: String) {
        let kind = s.split_whitespace().next().unwrap_or_default().to_string();
        let same = self.notes.iter().filter(|n| n.starts_with(&kind)).count();
        if same < 40 {
            self.notes.push(s);
        }
    }

    fn compare(&mut self, live: &Live, label: &str, op: Op, input: &[u8], gas: u64) -> Outcome {
        let l = live.run(op, input, gas);
        let n = node_run(op, input, gas);
        self.compared += 1;
        if l != n {
            self.disagreements += 1;
            self.note(format!(
                "DISAGREE {label} {op:?} len={} gas={gas}: live {} | node {}",
                input.len(),
                l.short(),
                n.short()
            ));
        }
        l
    }

    fn spec(&mut self, label: &str, op: Op, input_len: usize, got: &Outcome, spec: &Spec) {
        let ok = match (spec, got) {
            (Spec::Any, _) => true,
            (Spec::Halt, Outcome::Halt) => true,
            (Spec::OkAny, Outcome::Ok { gas, .. }) => *gas == op.gas(input_len),
            (Spec::Ok(want), Outcome::Ok { output, gas }) => {
                output == want && *gas == op.gas(input_len)
            }
            _ => false,
        };
        if !ok {
            self.spec_violations += 1;
            self.note(format!(
                "SPEC {label} {op:?}: live {} vs required {spec:?}",
                got.short()
            ));
        }
    }
}

// ---------------------------------------------------------------------------
// Encoding helpers
// ---------------------------------------------------------------------------

fn big(hex_str: &str) -> BigUint {
    BigUint::parse_bytes(hex_str.as_bytes(), 16).expect("valid hex constant")
}

/// 32-byte big-endian word; None if the value does not fit.
fn word(v: &BigUint) -> Option<[u8; 32]> {
    let b = v.to_bytes_be();
    if b.len() > 32 {
        return None;
    }
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(&b);
    Some(out)
}

fn fq_word(f: &Fq) -> [u8; 32] {
    let b = f.into_bigint().to_bytes_be();
    let mut out = [0u8; 32];
    out[32 - b.len()..].copy_from_slice(&b);
    out
}

fn g1_bytes(p: &G1Affine) -> [u8; 64] {
    let mut out = [0u8; 64];
    if let Some((x, y)) = p.xy() {
        out[..32].copy_from_slice(&fq_word(x));
        out[32..].copy_from_slice(&fq_word(y));
    }
    out
}

fn g2_bytes(q: &G2Affine) -> [u8; 128] {
    let mut out = [0u8; 128];
    if let Some((x, y)) = q.xy() {
        out[..32].copy_from_slice(&fq_word(&x.c1));
        out[32..64].copy_from_slice(&fq_word(&x.c0));
        out[64..96].copy_from_slice(&fq_word(&y.c1));
        out[96..].copy_from_slice(&fq_word(&y.c0));
    }
    out
}

/// `words[i] + p` written back in place; false if it overflows 256 bits.
fn plus_p(buf: &mut [u8], word_index: usize) -> bool {
    let start = word_index * 32;
    let v = BigUint::from_bytes_be(&buf[start..start + 32]) + big(P_HEX);
    match word(&v) {
        Some(w) => {
            buf[start..start + 32].copy_from_slice(&w);
            true
        }
        None => false,
    }
}

fn g1_gen() -> G1Affine {
    G1Affine::generator()
}

fn g2_gen() -> G2Affine {
    G2Affine::generator()
}

fn g1_mul(k: u64) -> G1Affine {
    (G1Projective::from(g1_gen()) * Fr::from(k)).into_affine()
}

fn g2_mul(k: u64) -> G2Affine {
    (G2Projective::from(g2_gen()) * Fr::from(k)).into_affine()
}

/// An on-curve G2 point outside the order-r subgroup, from a seed.
fn g2_not_in_subgroup(seed: u64) -> G2Affine {
    let mut i = seed;
    loop {
        let x = Fq2::new(Fq::from(i), Fq::from(i.wrapping_mul(7).wrapping_add(3)));
        if let Some(q) = G2Affine::get_point_from_x_unchecked(x, i.is_multiple_of(2)) {
            if q.is_on_curve() && !q.is_in_correct_subgroup_assuming_on_curve() {
                return q;
            }
        }
        i = i.wrapping_add(1);
    }
}

fn bool_word(v: bool) -> Vec<u8> {
    let mut out = vec![0u8; 32];
    out[31] = u8::from(v);
    out
}

fn cat(parts: &[&[u8]]) -> Vec<u8> {
    parts.iter().flat_map(|p| p.iter().copied()).collect()
}

// ---------------------------------------------------------------------------
// (a) EIP vectors
// ---------------------------------------------------------------------------

struct Vector {
    name: String,
    op: Op,
    input: Vec<u8>,
    expected: Vec<u8>,
    gas: u64,
}

fn manifest_dir() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR"))
}

fn workspace_root() -> PathBuf {
    manifest_dir()
        .parent()
        .and_then(Path::parent)
        .expect("core/execution sits two levels below the workspace root")
        .to_path_buf()
}

fn load_vectors() -> Vec<Vector> {
    let mut out = Vec::new();
    for (file, op) in VECTOR_FILES {
        let path = manifest_dir().join(VECTOR_DIR).join(file);
        let text = std::fs::read_to_string(&path).expect("vector file readable");
        let rows: serde_json::Value = serde_json::from_str(&text).expect("vector file is JSON");
        for row in rows.as_array().expect("vector file is a JSON array") {
            let field = |k: &str| row.get(k).expect("vector field present");
            out.push(Vector {
                name: field("Name").as_str().expect("Name string").to_string(),
                op,
                input: hex::decode(field("Input").as_str().expect("Input string"))
                    .expect("Input hex"),
                expected: hex::decode(field("Expected").as_str().expect("Expected string"))
                    .expect("Expected hex"),
                gas: field("Gas").as_u64().expect("Gas number"),
            });
        }
    }
    out
}

// ---------------------------------------------------------------------------
// (b) invalid-input corpus
// ---------------------------------------------------------------------------

struct Case {
    label: String,
    op: Op,
    input: Vec<u8>,
    gas: u64,
    spec: Spec,
}

fn case(label: impl Into<String>, op: Op, input: Vec<u8>, gas: u64, spec: Spec) -> Case {
    Case {
        label: label.into(),
        op,
        input,
        gas,
        spec,
    }
}

/// G1 encodings: (label, bytes, valid per EIP-196).
fn g1_variants() -> Vec<(String, Vec<u8>, bool)> {
    let p = big(P_HEX);
    let g = g1_bytes(&g1_gen()).to_vec();
    let mut v: Vec<(String, Vec<u8>, bool)> = vec![
        ("g1.infinity".into(), vec![0u8; 64], true),
        ("g1.generator".into(), g.clone(), true),
        ("g1.3G".into(), g1_bytes(&g1_mul(3)).to_vec(), true),
        (
            "g1.neg_generator".into(),
            g1_bytes(&(-g1_gen())).to_vec(),
            true,
        ),
    ];
    let mut off = g.clone();
    off[63] = 3; // (1, 3): y^2 != x^3 + 3
    v.push(("g1.not_on_curve(1,3)".into(), off, false));
    let mut off0 = vec![0u8; 64];
    off0[63] = 1; // (0, 1)
    v.push(("g1.not_on_curve(0,1)".into(), off0, false));
    let mut off1 = vec![0u8; 64];
    off1[31] = 1; // (1, 0)
    v.push(("g1.not_on_curve(1,0)".into(), off1, false));
    for (i, name) in [(0usize, "x"), (1, "y")] {
        let mut b = g.clone();
        assert!(plus_p(&mut b, i), "G + p fits in 256 bits");
        v.push((format!("g1.generator_{name}_plus_p"), b, false));
    }
    let mut b = g1_bytes(&g1_mul(3)).to_vec();
    assert!(plus_p(&mut b, 1));
    v.push(("g1.3G_y_plus_p".into(), b, false));
    let pw = word(&p).expect("p fits");
    v.push((
        "g1.(p,0)_noncanonical_infinity".into(),
        cat(&[&pw, &[0u8; 32]]),
        false,
    ));
    v.push((
        "g1.(0,p)_noncanonical_infinity".into(),
        cat(&[&[0u8; 32], &pw]),
        false,
    ));
    v.push(("g1.(p,p)".into(), cat(&[&pw, &pw]), false));
    v.push(("g1.all_ff".into(), vec![0xffu8; 64], false));
    let pm1 = word(&(p.clone() - 1u32)).expect("fits");
    v.push(("g1.(p-1,p-1)".into(), cat(&[&pm1, &pm1]), false));
    v
}

/// G2 encodings: (label, bytes, valid per EIP-197).
fn g2_variants() -> Vec<(String, Vec<u8>, bool)> {
    let q = g2_bytes(&g2_gen()).to_vec();
    let mut v: Vec<(String, Vec<u8>, bool)> = vec![
        ("g2.infinity".into(), vec![0u8; 128], true),
        ("g2.generator".into(), q.clone(), true),
        ("g2.5Q".into(), g2_bytes(&g2_mul(5)).to_vec(), true),
    ];
    let mut off = q.clone();
    off[127] ^= 1;
    v.push(("g2.not_on_curve".into(), off, false));
    for seed in [1u64, 1_000, 77_777] {
        let ns = g2_not_in_subgroup(seed);
        v.push((
            format!("g2.not_in_subgroup.{seed}"),
            g2_bytes(&ns).to_vec(),
            false,
        ));
    }
    for (i, name) in [(0usize, "x_im"), (1, "x_re"), (2, "y_im"), (3, "y_re")] {
        let mut b = q.clone();
        assert!(plus_p(&mut b, i), "Q limb + p fits");
        v.push((format!("g2.generator_{name}_plus_p"), b, false));
    }
    // Real and imaginary halves swapped (the wrong limb order).
    let swapped = cat(&[&q[32..64], &q[..32], &q[96..128], &q[64..96]]);
    v.push(("g2.limbs_swapped".into(), swapped, false));
    let pw = word(&big(P_HEX)).expect("p fits");
    v.push((
        "g2.(p,0,0,0)_noncanonical_infinity".into(),
        cat(&[&pw, &[0u8; 96]]),
        false,
    ));
    v.push(("g2.all_ff".into(), vec![0xffu8; 128], false));
    v
}

fn corpus() -> Vec<Case> {
    let mut out = Vec::new();
    let g = g1_bytes(&g1_gen()).to_vec();
    let q = g2_bytes(&g2_gen()).to_vec();
    let two = word(&BigUint::from(2u32)).expect("fits").to_vec();

    // G1 encodings in every slot that takes a G1 point.
    for (label, b, valid) in g1_variants() {
        let s = |valid: bool| if valid { Spec::OkAny } else { Spec::Halt };
        out.push(case(
            format!("add[{label},G]"),
            Op::Add,
            cat(&[&b, &g]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("add[G,{label}]"),
            Op::Add,
            cat(&[&g, &b]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("add[{label},{label}]"),
            Op::Add,
            cat(&[&b, &b]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("mul[{label},2]"),
            Op::Mul,
            cat(&[&b, &two]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("pair[{label},Q]"),
            Op::Pair,
            cat(&[&b, &q]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("pair[{label},inf]"),
            Op::Pair,
            cat(&[&b, &[0u8; 128]]),
            BIG_GAS,
            s(valid),
        ));
    }
    // G2 encodings in the pairing slot, after a valid and an infinity G1.
    for (label, b, valid) in g2_variants() {
        let s = |valid: bool| if valid { Spec::OkAny } else { Spec::Halt };
        out.push(case(
            format!("pair[G,{label}]"),
            Op::Pair,
            cat(&[&g, &b]),
            BIG_GAS,
            s(valid),
        ));
        out.push(case(
            format!("pair[inf,{label}]"),
            Op::Pair,
            cat(&[&[0u8; 64], &b]),
            BIG_GAS,
            s(valid),
        ));
        // A valid first pair, the variant second.
        out.push(case(
            format!("pair[(G,Q),(G,{label})]"),
            Op::Pair,
            cat(&[&g, &q, &g, &b]),
            BIG_GAS,
            s(valid),
        ));
    }

    // Pairing semantics.
    let neg_g = g1_bytes(&(-g1_gen())).to_vec();
    out.push(case(
        "pair.empty",
        Op::Pair,
        vec![],
        BIG_GAS,
        Spec::Ok(bool_word(true)),
    ));
    out.push(case(
        "pair.e(G,Q)",
        Op::Pair,
        cat(&[&g, &q]),
        BIG_GAS,
        Spec::Ok(bool_word(false)),
    ));
    out.push(case(
        "pair.e(G,Q)e(-G,Q)",
        Op::Pair,
        cat(&[&g, &q, &neg_g, &q]),
        BIG_GAS,
        Spec::Ok(bool_word(true)),
    ));
    let a_g = g1_bytes(&g1_mul(6)).to_vec();
    let b_q = g2_bytes(&g2_mul(7)).to_vec();
    let neg_ab_g = g1_bytes(&(-g1_mul(42))).to_vec();
    out.push(case(
        "pair.e(6G,7Q)e(-42G,Q)",
        Op::Pair,
        cat(&[&a_g, &b_q, &neg_ab_g, &q]),
        BIG_GAS,
        Spec::Ok(bool_word(true)),
    ));
    out.push(case(
        "pair.e(6G,7Q)e(-41G,Q)",
        Op::Pair,
        cat(&[&a_g, &b_q, &g1_bytes(&(-g1_mul(41))), &q]),
        BIG_GAS,
        Spec::Ok(bool_word(false)),
    ));
    out.push(case(
        "pair.e(inf,Q)",
        Op::Pair,
        cat(&[&[0u8; 64], &q]),
        BIG_GAS,
        Spec::Ok(bool_word(true)),
    ));
    out.push(case(
        "pair.e(G,inf)",
        Op::Pair,
        cat(&[&g, &[0u8; 128]]),
        BIG_GAS,
        Spec::Ok(bool_word(true)),
    ));

    // Input lengths. ecAdd/ecMul right-pad short input with zeros and ignore
    // extra bytes; ecPairing requires a multiple of 192.
    let add_src = cat(&[&g, &g1_bytes(&g1_mul(2)), &[0xAB; 64]]);
    for len in [
        0usize, 1, 31, 32, 33, 63, 64, 65, 96, 127, 128, 129, 160, 192,
    ] {
        out.push(case(
            format!("add.len{len}"),
            Op::Add,
            add_src[..len].to_vec(),
            BIG_GAS,
            Spec::Any,
        ));
    }
    let mul_src = cat(&[&g, &two, &[0xCD; 64]]);
    for len in [0usize, 1, 32, 63, 64, 65, 95, 96, 97, 128, 160] {
        out.push(case(
            format!("mul.len{len}"),
            Op::Mul,
            mul_src[..len].to_vec(),
            BIG_GAS,
            Spec::Any,
        ));
    }
    let pair_src = cat(&[&g, &q, &neg_g, &q, &g, &q]);
    for len in [0usize, 1, 64, 128, 191, 192, 193, 255, 383, 384, 385, 576] {
        let spec = if len.is_multiple_of(192) {
            Spec::OkAny
        } else {
            Spec::Halt
        };
        out.push(case(
            format!("pair.len{len}"),
            Op::Pair,
            pair_src[..len].to_vec(),
            BIG_GAS,
            spec,
        ));
    }
    // Zero-padding produces the G1 infinity when only zeros are missing.
    out.push(case(
        "add.len64_is_G_plus_inf",
        Op::Add,
        g.clone(),
        BIG_GAS,
        Spec::Ok(g.clone()),
    ));
    out.push(case(
        "mul.len64_scalar0",
        Op::Mul,
        g.clone(),
        BIG_GAS,
        Spec::Ok(vec![0u8; 64]),
    ));

    // Scalars, including >= r (reduced mod r by both EIPs' reference code).
    let r = big(R_HEX);
    let max = (BigUint::from(1u32) << 256u32) - 1u32;
    let scalars: Vec<(&str, BigUint, Spec)> = vec![
        ("0", BigUint::from(0u32), Spec::Ok(vec![0u8; 64])),
        ("1", BigUint::from(1u32), Spec::Ok(g.clone())),
        (
            "2",
            BigUint::from(2u32),
            Spec::Ok(g1_bytes(&g1_mul(2)).to_vec()),
        ),
        ("r-1", r.clone() - 1u32, Spec::Ok(neg_g.clone())),
        ("r", r.clone(), Spec::Ok(vec![0u8; 64])),
        ("r+1", r.clone() + 1u32, Spec::Ok(g.clone())),
        ("2r", r.clone() * 2u32, Spec::Ok(vec![0u8; 64])),
        ("p", big(P_HEX), Spec::OkAny),
        ("2^256-1", max.clone(), Spec::OkAny),
    ];
    for (name, s, spec) in scalars {
        let w = word(&s).expect("scalar fits");
        out.push(case(
            format!("mul[G,{name}]"),
            Op::Mul,
            cat(&[&g, &w]),
            BIG_GAS,
            spec,
        ));
        let w = word(&s).expect("scalar fits");
        out.push(case(
            format!("mul[inf,{name}]"),
            Op::Mul,
            cat(&[&[0u8; 64], &w]),
            BIG_GAS,
            Spec::Ok(vec![0u8; 64]),
        ));
    }

    // Gas boundaries.
    for (op, input) in [
        (Op::Add, cat(&[&g, &g])),
        (Op::Mul, cat(&[&g, &two])),
        (Op::Pair, vec![]),
        (Op::Pair, cat(&[&g, &q])),
        (Op::Pair, cat(&[&g, &q, &neg_g, &q])),
    ] {
        let cost = op.gas(input.len());
        for (tag, gas, spec) in [
            ("0", 0u64, Spec::Halt),
            ("cost-1", cost - 1, Spec::Halt),
            ("cost", cost, Spec::OkAny),
            ("cost+1", cost + 1, Spec::OkAny),
            ("max", u64::MAX, Spec::OkAny),
        ] {
            out.push(case(
                format!("gas.{op:?}.len{}.{tag}", input.len()),
                op,
                input.clone(),
                gas,
                spec,
            ));
        }
    }
    // Wrong pairing length with too little and with enough gas: both halt.
    out.push(case(
        "gas.pair.len191.0",
        Op::Pair,
        pair_src[..191].to_vec(),
        0,
        Spec::Halt,
    ));
    out.push(case(
        "gas.pair.len193.79000",
        Op::Pair,
        pair_src[..193].to_vec(),
        79_000,
        Spec::Halt,
    ));
    out
}

// ---------------------------------------------------------------------------
// (c) proptest strategies
// ---------------------------------------------------------------------------

fn any_word() -> impl Strategy<Value = [u8; 32]> {
    any::<[u8; 32]>()
}

/// A G1 encoding: mostly valid multiples of G, mutated in the ways that matter.
fn g1_strategy() -> impl Strategy<Value = Vec<u8>> {
    (any::<u64>(), 0u8..10, any_word(), 0usize..512).prop_map(|(k, m, noise, bit)| {
        let base = g1_bytes(&g1_mul(k.max(1))).to_vec();
        match m {
            0 | 1 => base,
            2 => vec![0u8; 64],
            3 => {
                let mut b = base.clone();
                if plus_p(&mut b, 0) {
                    b
                } else {
                    base
                }
            }
            4 => {
                let mut b = base.clone();
                if plus_p(&mut b, 1) {
                    b
                } else {
                    base
                }
            }
            5 => {
                let mut b = base;
                b[bit / 8] ^= 1 << (bit % 8);
                b
            }
            6 => cat(&[&noise, &base[32..]]),
            7 => cat(&[&noise, &noise]),
            8 => cat(&[&[0u8; 32], &noise]),
            _ => g1_bytes(&(-g1_mul(k.max(1)))).to_vec(),
        }
    })
}

fn g2_strategy() -> impl Strategy<Value = Vec<u8>> {
    (any::<u64>(), 0u8..10, any_word(), 0usize..1024, 0usize..4).prop_map(
        |(k, m, noise, bit, limb)| {
            let base = g2_bytes(&g2_mul(k.max(1))).to_vec();
            match m {
                0 | 1 => base,
                2 => vec![0u8; 128],
                3 => g2_bytes(&g2_not_in_subgroup(k % 100_000)).to_vec(),
                4 => {
                    let mut b = base.clone();
                    if plus_p(&mut b, limb) {
                        b
                    } else {
                        base
                    }
                }
                5 => {
                    let mut b = base;
                    b[bit / 8] ^= 1 << (bit % 8);
                    b
                }
                6 => {
                    let mut b = base;
                    b[limb * 32..limb * 32 + 32].copy_from_slice(&noise);
                    b
                }
                7 => cat(&[&base[32..64], &base[..32], &base[96..128], &base[64..96]]),
                8 => cat(&[&noise, &noise, &noise, &noise]),
                _ => {
                    let mut b = g2_bytes(&g2_not_in_subgroup(k % 100_000)).to_vec();
                    if plus_p(&mut b, limb) {
                        b
                    } else {
                        base
                    }
                }
            }
        },
    )
}

fn scalar_strategy() -> impl Strategy<Value = Vec<u8>> {
    let r = big(R_HEX);
    prop_oneof![
        6 => any_word().prop_map(|w| w.to_vec()),
        1 => (0u64..4).prop_map(move |d| word(&(r.clone() + d)).expect("fits").to_vec()),
        1 => any::<u64>().prop_map(|v| word(&BigUint::from(v)).expect("fits").to_vec()),
        1 => Just(vec![0xffu8; 32]),
    ]
}

/// Optional length change: keep, truncate, or append bytes.
fn tweak(input: Vec<u8>, mode: u8, n: usize, extra: &[u8; 32]) -> Vec<u8> {
    match mode {
        0 => {
            let keep = n % (input.len() + 1);
            input[..keep].to_vec()
        }
        1 => cat(&[&input, &extra[..n % 33]]),
        _ => input,
    }
}

fn gas_for(op: Op, len: usize, mode: u8, raw: u64) -> u64 {
    let cost = op.gas(len);
    match mode {
        0 => cost.saturating_sub(1),
        1 => cost,
        2 => raw % (cost * 2 + 1),
        _ => BIG_GAS,
    }
}

// ---------------------------------------------------------------------------
// Transaction-level layer (the production eth_call entry point)
// ---------------------------------------------------------------------------

fn sender_pk() -> PublicKey {
    let mut pk = [0u8; 32];
    pk[0] = 0x5E;
    pk[1] = 0xC2;
    PublicKey::new(pk)
}

fn embed(addr: Address) -> PublicKey {
    let mut pk = [0u8; 32];
    pk[..20].copy_from_slice(&addr.0);
    PublicKey::new(pk)
}

fn block_at(height: u64) -> Block {
    BlockBuilder::new()
        .hash(Hash::new([0xC2; 32]))
        .height(height)
        .timestamp(1_700_000_000)
        .blue_score(10)
        .blue_work(1000)
        .vrf_reveal(VrfProof {
            proof: vec![0u8; 80],
            output: Hash::default(),
        })
        .build_unhashed()
}

const TX_GAS_LIMIT: u64 = 2_000_000;

fn call_tx(to: Address, data: Vec<u8>) -> ConsensusTransaction {
    let mut h = [0u8; 32];
    h[1..21].copy_from_slice(&to.0);
    h[21] = (data.len() % 251) as u8;
    h[31] = 0xC2;
    ConsensusTransaction {
        hash: Hash::new(h),
        nonce: 0,
        from: sender_pk(),
        to: Some(embed(to)),
        value: 0,
        gas_limit: TX_GAS_LIMIT,
        gas_price: 1,
        data,
        signature: Signature::new([0u8; 64]),
        tx_type: None,
        ..Default::default()
    }
}

async fn eth_call(to: Address, data: Vec<u8>) -> (bool, Vec<u8>, u64) {
    let executor = Executor::new(Arc::new(StateDB::new()));
    let sender = address_utils::normalize_address(&sender_pk());
    executor.set_balance(&sender, U256::from(10u64).pow(U256::from(24u64)));
    let r = executor
        .simulate_transaction(&block_at(1), &call_tx(to, data))
        .await
        .expect("eth_call executes");
    (r.status, r.output, r.gas_used)
}

// ---------------------------------------------------------------------------
// Result file
// ---------------------------------------------------------------------------

const LOCK_PACKAGES: [&str; 8] = [
    "revm",
    "revm-precompile",
    "revm-primitives",
    "revm-interpreter",
    "substrate-bn",
    "ark-bn254",
    "ark-ec",
    "ark-ff",
];

fn lock_blocks() -> Vec<(String, String)> {
    let lock = std::fs::read_to_string(workspace_root().join("Cargo.lock")).expect("Cargo.lock");
    let mut out = Vec::new();
    for block in lock.split("[[package]]") {
        let name = block
            .lines()
            .find_map(|l| l.strip_prefix("name = \""))
            .and_then(|s| s.strip_suffix('"'));
        if let Some(name) = name {
            if LOCK_PACKAGES.contains(&name) {
                out.push((name.to_string(), block.trim().to_string()));
            }
        }
    }
    out.sort();
    out
}

fn lock_version(name: &str) -> String {
    let versions: Vec<String> = lock_blocks()
        .into_iter()
        .filter(|(n, _)| n == name)
        .filter_map(|(_, b)| {
            b.lines()
                .find_map(|l| l.strip_prefix("version = \""))
                .and_then(|s| s.strip_suffix('"'))
                .map(str::to_string)
        })
        .collect();
    versions.join("+")
}

/// sha256 over the sources this result speaks for: the arkworks executor, this
/// test, the vector files and the Cargo.lock entries of the BN254 crates.
fn sources_sha256() -> String {
    let mut h = Sha256::new();
    let mut files: Vec<PathBuf> = vec![
        manifest_dir().join("src/precompiles/mod.rs"),
        manifest_dir().join("tests/bn254_differential.rs"),
    ];
    for (f, _) in VECTOR_FILES {
        files.push(manifest_dir().join(VECTOR_DIR).join(f));
    }
    for f in files {
        let bytes = std::fs::read(&f).expect("source readable");
        let rel = f
            .strip_prefix(workspace_root())
            .expect("under the workspace")
            .to_string_lossy()
            .to_string();
        h.update(rel.as_bytes());
        h.update((bytes.len() as u64).to_be_bytes());
        h.update(&bytes);
    }
    for (name, block) in lock_blocks() {
        h.update(name.as_bytes());
        h.update((block.len() as u64).to_be_bytes());
        h.update(block.as_bytes());
    }
    hex::encode(h.finalize())
}

fn parse_result(text: &str) -> std::collections::BTreeMap<String, String> {
    text.lines()
        .filter(|l| !l.starts_with('#'))
        .filter_map(|l| l.split_once('='))
        .map(|(k, v)| (k.trim().to_string(), v.trim().to_string()))
        .collect()
}

fn env_cases() -> u32 {
    std::env::var("BN254_DIFF_CASES")
        .ok()
        .map(|v| v.parse().expect("BN254_DIFF_CASES is a number"))
        .unwrap_or(32)
}

fn env_seed() -> (String, [u8; 32]) {
    let s = std::env::var("BN254_DIFF_SEED").unwrap_or_else(|_| DEFAULT_SEED.to_string());
    let b = hex::decode(&s).expect("BN254_DIFF_SEED is hex");
    let seed: [u8; 32] = b
        .as_slice()
        .try_into()
        .expect("BN254_DIFF_SEED is 32 bytes");
    (s, seed)
}

// ---------------------------------------------------------------------------
// Tests
// ---------------------------------------------------------------------------

#[tokio::test]
async fn bn254_live_and_node_paths_agree() {
    set_pba_hardening_height(Some(0));
    let live = Live::new(true, true);
    let mut t = Tally::default();

    // The registration does not depend on the activations: the standard
    // 0x06-0x08 are the same before and after hardening and the agent fork.
    let pre = Live::new(false, false);

    // (a) EIP vectors.
    let vectors = load_vectors();
    assert_eq!(vectors.len(), 49, "geth v1.14.12 bn256 vector count");
    for v in &vectors {
        assert_eq!(v.gas, v.op.gas(v.input.len()), "{}: Istanbul gas", v.name);
        let got = t.compare(&live, &v.name, v.op, &v.input, v.gas);
        t.spec(
            &v.name,
            v.op,
            v.input.len(),
            &got,
            &Spec::Ok(v.expected.clone()),
        );
        let below = t.compare(
            &live,
            &format!("{}@gas-1", v.name),
            v.op,
            &v.input,
            v.gas - 1,
        );
        t.spec(&v.name, v.op, v.input.len(), &below, &Spec::Halt);
        if pre.run(v.op, &v.input, v.gas) != got {
            t.spec_violations += 1;
            t.note(format!(
                "ACTIVATION {}: pre-hardening registration differs",
                v.name
            ));
        }
    }

    // Anchors: our encoders match the EIP byte layout.
    assert_eq!(
        hex::encode(g2_bytes(&g2_gen())),
        G2_GEN_HEX,
        "G2 generator encoding"
    );
    assert_eq!(g1_bytes(&g1_gen())[63], 2, "G1 generator is (1, 2)");
    assert_eq!(
        fq_word(&(Fq::ZERO - Fq::ONE)),
        word(&(big(P_HEX) - 1u32)).expect("fits")
    );

    // (b) invalid-input corpus.
    let cases = corpus();
    for c in &cases {
        let got = t.compare(&live, &c.label, c.op, &c.input, c.gas);
        t.spec(&c.label, c.op, c.input.len(), &got, &c.spec);
    }

    // (c) seeded proptest differential.
    let (seed_hex, seed) = env_seed();
    let cases_per_op = env_cases();
    let mut fuzz_iterations = 0u64;
    let tally = std::cell::RefCell::new(std::mem::take(&mut t));
    let iterations = std::cell::Cell::new(0u64);
    let config = Config {
        cases: cases_per_op,
        failure_persistence: None,
        max_shrink_iters: 0,
        ..Config::default()
    };
    {
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed),
        );
        runner
            .run(
                &(
                    g1_strategy(),
                    g1_strategy(),
                    0u8..3,
                    any::<usize>(),
                    any_word(),
                    0u8..4,
                    any::<u64>(),
                ),
                |(a, b, tm, tn, extra, gm, graw)| {
                    let input = tweak(cat(&[&a, &b]), tm, tn, &extra);
                    let gas = gas_for(Op::Add, input.len(), gm, graw);
                    tally
                        .borrow_mut()
                        .compare(&live, "fuzz.add", Op::Add, &input, gas);
                    iterations.set(iterations.get() + 1);
                    Ok(())
                },
            )
            .expect("add fuzz loop never fails a case");
    }
    {
        let seed1: [u8; 32] = Sha256::digest(seed).into();
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed1),
        );
        runner
            .run(
                &(
                    g1_strategy(),
                    scalar_strategy(),
                    0u8..3,
                    any::<usize>(),
                    any_word(),
                    0u8..4,
                    any::<u64>(),
                ),
                |(a, s, tm, tn, extra, gm, graw)| {
                    let input = tweak(cat(&[&a, &s]), tm, tn, &extra);
                    let gas = gas_for(Op::Mul, input.len(), gm, graw);
                    tally
                        .borrow_mut()
                        .compare(&live, "fuzz.mul", Op::Mul, &input, gas);
                    iterations.set(iterations.get() + 1);
                    Ok(())
                },
            )
            .expect("mul fuzz loop never fails a case");
    }
    {
        let seed2: [u8; 32] = Sha256::digest(Sha256::digest(seed)).into();
        let mut runner = TestRunner::new_with_rng(
            config.clone(),
            TestRng::from_seed(RngAlgorithm::ChaCha, &seed2),
        );
        let pair = (g1_strategy(), g2_strategy());
        runner
            .run(
                &(
                    proptest::collection::vec(pair, 0..4),
                    any::<u64>(),
                    0u8..8,
                    any::<usize>(),
                    any_word(),
                    0u8..4,
                    any::<u64>(),
                ),
                |(pairs, k, form, tn, extra, gm, graw)| {
                    let mut input: Vec<u8> = Vec::new();
                    match form {
                        // A balanced product e(aG, bQ) e(-abG, Q) == 1, optionally
                        // followed by a random (often invalid) pair.
                        0 | 1 => {
                            let a = (k % 1_000) + 1;
                            let b = (k / 1_000 % 1_000) + 1;
                            input.extend_from_slice(&g1_bytes(&g1_mul(a)));
                            input.extend_from_slice(&g2_bytes(&g2_mul(b)));
                            input.extend_from_slice(&g1_bytes(&(-g1_mul(a * b))));
                            input.extend_from_slice(&g2_bytes(&g2_gen()));
                            if form == 1 {
                                if let Some((p1, p2)) = pairs.first() {
                                    input.extend_from_slice(p1);
                                    input.extend_from_slice(p2);
                                }
                            }
                        }
                        _ => {
                            for (p1, p2) in &pairs {
                                input.extend_from_slice(p1);
                                input.extend_from_slice(p2);
                            }
                        }
                    }
                    let input = if form == 7 {
                        tweak(input, (tn % 2) as u8, tn, &extra)
                    } else {
                        input
                    };
                    let gas = gas_for(Op::Pair, input.len(), gm, graw);
                    tally
                        .borrow_mut()
                        .compare(&live, "fuzz.pair", Op::Pair, &input, gas);
                    iterations.set(iterations.get() + 1);
                    Ok(())
                },
            )
            .expect("pair fuzz loop never fails a case");
    }
    {
        let seed3: [u8; 32] = Sha256::digest(Sha256::digest(Sha256::digest(seed))).into();
        let mut runner =
            TestRunner::new_with_rng(config, TestRng::from_seed(RngAlgorithm::ChaCha, &seed3));
        runner
            .run(
                &(
                    0u8..3,
                    proptest::collection::vec(any::<u8>(), 0..400),
                    0u8..4,
                    any::<u64>(),
                ),
                |(which, raw, gm, graw)| {
                    let op = [Op::Add, Op::Mul, Op::Pair][which as usize];
                    let gas = gas_for(op, raw.len(), gm, graw);
                    tally.borrow_mut().compare(&live, "fuzz.raw", op, &raw, gas);
                    iterations.set(iterations.get() + 1);
                    Ok(())
                },
            )
            .expect("raw fuzz loop never fails a case");
    }
    fuzz_iterations += iterations.get();
    let mut t = tally.into_inner();

    // Transaction level: a top-level eth_call to 0x06-0x08 runs the live path
    // and charges its gas. The baseline is a top-level call to the identity
    // precompile 0x04 with the same calldata (same intrinsic and calldata cost,
    // same REVM route): gas(0x06-0x08) - (gas(0x04) - identity cost) must be
    // exactly the BN254 precompile's gas for every case.
    let mut tx_cases = 0u64;
    let mut identity = [0u8; 20];
    identity[19] = 0x04;
    let identity = Address(identity);
    let mut tx_inputs: Vec<(String, Op, Vec<u8>)> = vectors
        .iter()
        .map(|v| (v.name.clone(), v.op, v.input.clone()))
        .collect();
    for c in cases.iter().filter(|c| c.gas == BIG_GAS) {
        tx_inputs.push((c.label.clone(), c.op, c.input.clone()));
    }
    // Non-empty calldata only; the precompile-level layers above cover empty input.
    tx_inputs.retain(|(_, _, input)| !input.is_empty());
    for (label, op, input) in tx_inputs {
        let want = live.run(op, &input, TX_GAS_LIMIT);
        let (status, output, gas_used) = eth_call(op.address(), input.clone()).await;
        let (base_status, base_out, base_gas) = eth_call(identity, input.clone()).await;
        assert!(
            base_status && base_out == input,
            "identity baseline call succeeds"
        );
        let identity_cost = 15 + 3 * (input.len() as u64).div_ceil(32);
        tx_cases += 1;
        match want {
            Outcome::Ok { output: w, gas } => {
                let delta = i128::from(gas_used) - i128::from(base_gas) + i128::from(identity_cost)
                    - i128::from(gas);
                if !status || output != w || delta != 0 {
                    t.spec_violations += 1;
                    t.note(format!(
                        "TX {label}: status {status} out {} gas {gas_used} (base {base_gas}, precompile {gas}, off by {delta})",
                        hex::encode(&output)
                    ));
                }
            }
            _ => {
                if status {
                    t.spec_violations += 1;
                    t.note(format!(
                        "TX {label}: succeeded where the live precompile halts"
                    ));
                }
            }
        }
    }

    let report = format!(
        "compared {} (vectors {}, corpus {}, fuzz {}), tx {}; disagreements {}, spec violations {}\n{}",
        t.compared,
        vectors.len(),
        cases.len(),
        fuzz_iterations,
        tx_cases,
        t.disagreements,
        t.spec_violations,
        t.notes.join("\n")
    );
    println!("{report}");

    if std::env::var("BN254_DIFF_WRITE").as_deref() == Ok("1") {
        let commit = std::env::var("BN254_DIFF_COMMIT").expect("BN254_DIFF_COMMIT set for a write");
        assert!(
            commit.len() == 40 && commit.chars().all(|c| c.is_ascii_hexdigit()),
            "BN254_DIFF_COMMIT is a full commit sha"
        );
        let pass = t.disagreements == 0 && t.spec_violations == 0;
        let body = format!(
            "# BN254 differential result (TOK1B C2-7). Written by\n\
             # core/execution/tests/bn254_differential.rs with BN254_DIFF_WRITE=1; checked on\n\
             # every run by result_file_is_current. live = REVM 0x06-0x08 as the Citrate EVM\n\
             # registers them; node = PrecompileExecutor (arkworks). Do not edit by hand.\n\
             schema=1\n\
             tested_commit={commit}\n\
             sources_sha256={}\n\
             revm_precompile={}\n\
             substrate_bn={}\n\
             ark_bn254={}\n\
             eip_vectors={}\n\
             corpus_cases={}\n\
             tx_level_cases={tx_cases}\n\
             fuzz_cases_per_op={cases_per_op}\n\
             fuzz_iterations={fuzz_iterations}\n\
             fuzz_seed={seed_hex}\n\
             compared={}\n\
             disagreements={}\n\
             spec_violations={}\n\
             profile={}\n\
             host={}\n\
             result={}\n",
            sources_sha256(),
            lock_version("revm-precompile"),
            lock_version("substrate-bn"),
            lock_version("ark-bn254"),
            vectors.len(),
            cases.len(),
            t.compared,
            t.disagreements,
            t.spec_violations,
            std::env::var("BN254_DIFF_PROFILE").unwrap_or_else(|_| "unknown".into()),
            std::env::var("BN254_DIFF_HOST").unwrap_or_else(|_| "unknown".into()),
            if pass { "PASS" } else { "FAIL" },
        );
        let path = workspace_root().join(RESULT_PATH);
        std::fs::create_dir_all(path.parent().expect("result dir")).expect("create result dir");
        std::fs::write(&path, body).expect("write result file");
    }

    assert_eq!(
        t.disagreements, 0,
        "BN254 live and node paths disagree:\n{report}"
    );
    assert_eq!(
        t.spec_violations, 0,
        "BN254 live path violates EIP-196/197:\n{report}"
    );
}

/// The committed result speaks for the current sources: same arkworks
/// executor, same test, same vectors, same BN254 crate versions.
#[test]
fn result_file_is_current() {
    let path = workspace_root().join(RESULT_PATH);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|_| {
        panic!(
            "{RESULT_PATH} missing: run bn254_live_and_node_paths_agree with \
             BN254_DIFF_WRITE=1 BN254_DIFF_COMMIT=<sha> on a build host"
        )
    });
    let r = parse_result(&text);
    let get = |k: &str| r.get(k).cloned().unwrap_or_default();
    assert_eq!(get("schema"), "1");
    assert_eq!(get("result"), "PASS", "recorded run passed");
    assert_eq!(get("disagreements"), "0");
    assert_eq!(get("spec_violations"), "0");
    assert_eq!(
        get("sources_sha256"),
        sources_sha256(),
        "BN254 sources changed since the recorded run: re-run and re-commit {RESULT_PATH}"
    );
    assert_eq!(get("eip_vectors"), load_vectors().len().to_string());
    assert_eq!(get("corpus_cases"), corpus().len().to_string());
    let fuzz: u64 = get("fuzz_iterations")
        .parse()
        .expect("fuzz_iterations is a number");
    assert!(
        fuzz >= MIN_RECORDED_FUZZ_ITERATIONS,
        "recorded fuzz run too small: {fuzz} < {MIN_RECORDED_FUZZ_ITERATIONS}"
    );
    assert_eq!(
        get("tested_commit").len(),
        40,
        "tested_commit is a full sha"
    );
}

/// Reachability record for C2-7: in node code, the arkworks BN254 path is
/// constructed (`Executor` keeps a `PrecompileExecutor` on macOS for the
/// inference family) but never called. Transactions, contract calls and
/// `eth_call` reach 0x06-0x08 only through REVM. This fails if any non-test
/// source starts calling the arkworks path, so the change gets a consensus
/// review instead of landing silently.
#[test]
fn arkworks_bn254_path_is_not_called_from_node_code() {
    let root = workspace_root();
    let mut violations = Vec::new();
    let mut stack: Vec<PathBuf> = [
        "core",
        "node",
        "node-app",
        "crates",
        "cli",
        "tools",
        "wallet",
        "wallet-core",
        "wallet-aa",
        "wallet-sdk",
        "faucet",
    ]
    .iter()
    .map(|d| root.join(d))
    .filter(|p| p.is_dir())
    .collect();
    let allowed_mod = root.join("core/execution/src/precompiles/mod.rs");
    let executor_rs = root.join("core/execution/src/executor.rs");
    while let Some(dir) = stack.pop() {
        let entries = std::fs::read_dir(&dir).expect("readable dir");
        for e in entries {
            let p = e.expect("dir entry").path();
            let name = p
                .file_name()
                .and_then(|n| n.to_str())
                .unwrap_or_default()
                .to_string();
            if p.is_dir() {
                if ![
                    "tests",
                    "benches",
                    "target",
                    "fuzz",
                    "examples",
                    "node_modules",
                ]
                .contains(&name.as_str())
                    && !name.starts_with('.')
                {
                    stack.push(p);
                }
                continue;
            }
            if !name.ends_with(".rs") || p == allowed_mod {
                continue;
            }
            let text = match std::fs::read_to_string(&p) {
                Ok(t) => t,
                Err(_) => continue,
            };
            for (i, line) in text.lines().enumerate() {
                let code = line.trim_start();
                if code.starts_with("//") {
                    continue;
                }
                let hit_exec = code.contains("PrecompileExecutor");
                let ok_exec = p == executor_rs
                    && (code.contains("PrecompileExecutor::new().with_inference(")
                        || code.starts_with("PrecompileExecutor,")
                        || code.starts_with("precompile_executor: Option<Arc<tokio::sync::RwLock<PrecompileExecutor>>>"));
                let ok_reexport = p == root.join("core/execution/src/lib.rs")
                    && code.starts_with(
                        "pub use precompiles::{PrecompileExecutor, PrecompileResult};",
                    );
                if hit_exec && !ok_exec && !ok_reexport {
                    violations.push(format!("{}:{}: {}", p.display(), i + 1, code));
                }
                if code.contains("precompile_executor")
                    && [
                        "read(",
                        "write(",
                        "blocking_read",
                        "blocking_write",
                        "try_read",
                        "try_write",
                    ]
                    .iter()
                    .any(|m| code.contains(m))
                {
                    violations.push(format!("{}:{}: {}", p.display(), i + 1, code));
                }
                if [".ecadd(", ".ecmul(", ".ecpairing("]
                    .iter()
                    .any(|m| code.contains(m))
                {
                    violations.push(format!("{}:{}: {}", p.display(), i + 1, code));
                }
            }
        }
    }
    assert!(
        violations.is_empty(),
        "the arkworks BN254 path is now reachable from node code; C2-7 needs a new consensus review:\n{}",
        violations.join("\n")
    );
}

/// Owner decision 2026-12-11: BN254 is retired on a TOK1B genesis, so this differential is the
/// non-TOK1B path. The TOK1B flag is process-wide and never published in this binary, and no
/// BN254 address counts as retired here (the TOK1B side is tok1b_retired_pairing_verifiers.rs).
#[test]
fn the_differential_runs_off_tok1b() {
    assert!(!citrate_consensus::tok1b_hardening::active());
    for op in [Op::Add, Op::Mul, Op::Pair] {
        assert!(!citrate_execution::precompiles::retired_on_this_genesis(
            &op.address().0
        ));
    }
}
