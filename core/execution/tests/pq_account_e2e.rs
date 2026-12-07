// citrate/core/execution/tests/pq_account_e2e.rs
//
// ADR_PQ_ACCOUNTS_2026-12-07 (PR-E): the compiled PQAccount / PQAccountFactory
// (contracts/src/aa/pq) running on the production REVM path against the REAL
// 0x0123 ML-DSA-65 precompile, with real ML-DSA-65 signatures. The forge suite
// covers the account logic with a keyed stand-in for 0x0123; this test proves
// the contract, the precompile and the FIPS 204 contexts fit together.
//
// Bytecode: `tests/fixtures/pq_account/*.creation.hex` is `forge inspect ...
// bytecode` (forge 1.8.3, repo foundry.toml: solc 0.8.36, via-IR, 200 runs,
// cancun, no metadata). `sources_match_the_compiled_fixture` refuses a source
// change that did not regenerate the fixture (SHA-256 of each .sol below).
//
// The TOK1B flag is process-wide; this binary publishes `true` in every test.

use std::collections::HashMap;
use std::sync::Arc;

use citrate_execution::revm_adapter::{
    execute_contract_call_with_context, execute_contract_create, BlockContext, ValueSemantics,
};
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use libcrux_ml_dsa::ml_dsa_65::{generate_key_pair, sign, MLDSA65KeyPair};
use primitive_types::U256;
use sha2::{Digest as _, Sha256};
use sha3::Keccak256;

const CHAIN: u64 = 40204;
const BLOCK: u64 = 10;
const ENTRY_POINT: [u8; 20] = [0xE9; 20];
const DEPLOYER: [u8; 20] = [0xD0; 20];
const SINK: [u8; 20] = [0x51; 20];

/// SHA-256 of the sources the fixture was compiled from (commit 312d6233).
const SOURCES: [(&str, &str); 3] = [
    (
        "MLDSA65.sol",
        "f0bbb4a73d7a4a579e499c00e52a904ad2a05948aca992ede8cad3a68fbc1b16",
    ),
    (
        "PQAccount.sol",
        "606415d60812e1950a38efad7f46addbb187ae5ed36c6ecd9d0da2c6fec2c4af",
    ),
    (
        "PQAccountFactory.sol",
        "60b26b00db3a8eb6d6fc76ddcd490ca25a9736362faffaa024de43334c28a57a",
    ),
];

fn manifest(rel: &str) -> String {
    format!("{}/{rel}", env!("CARGO_MANIFEST_DIR"))
}

fn fixture(name: &str) -> Vec<u8> {
    let s = std::fs::read_to_string(manifest(&format!("tests/fixtures/pq_account/{name}")))
        .expect("fixture");
    hex::decode(s.trim().trim_start_matches("0x")).expect("fixture hex")
}

fn keccak(b: &[u8]) -> [u8; 32] {
    Keccak256::digest(b).into()
}

fn selector(sig: &str) -> [u8; 4] {
    let h = keccak(sig.as_bytes());
    [h[0], h[1], h[2], h[3]]
}

fn word_u(v: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&v.to_be_bytes());
    w
}

fn word_a(a: &[u8; 20]) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[12..].copy_from_slice(a);
    w
}

fn enc_bytes(d: &[u8]) -> Vec<u8> {
    let mut out = word_u(d.len() as u64).to_vec();
    out.extend_from_slice(d);
    out.resize(32 + d.len().div_ceil(32) * 32, 0);
    out
}

fn activate() {
    citrate_consensus::tok1b_hardening::publish_for_tests(true);
}

struct Chain {
    db: Arc<StateDB>,
}

impl Chain {
    fn new() -> Self {
        let db = Arc::new(StateDB::new());
        for who in [DEPLOYER, ENTRY_POINT] {
            db.accounts
                .set_balance(Address(who), U256::from(10u64).pow(U256::from(21u64)));
        }
        Self { db }
    }

    fn create(&self, init: Vec<u8>) -> [u8; 20] {
        let (addr, code, _gas) = execute_contract_create(
            self.db.clone(),
            Address(DEPLOYER),
            init,
            U256::zero(),
            20_000_000,
            U256::from(1_000_000_000u64),
            CHAIN,
            BLOCK,
            1_000_000,
        )
        .expect("deploys");
        assert!(!code.is_empty(), "runtime code");
        // The block executor bumps the sender nonce; this direct entry point does not.
        self.db.accounts.increment_nonce(&Address(DEPLOYER));
        addr.0
    }

    /// Returns (output, gas used). Panics on revert so a failure is loud.
    fn call(&self, from: [u8; 20], to: [u8; 20], data: Vec<u8>) -> (Vec<u8>, u64) {
        self.try_call(from, to, data).expect("call executes")
    }

    /// Whether the call succeeded (a revert is `Err`).
    fn try_call(
        &self,
        from: [u8; 20],
        to: [u8; 20],
        data: Vec<u8>,
    ) -> Result<(Vec<u8>, u64), String> {
        let ctx = BlockContext {
            coinbase: [0x42; 20],
            prevrandao: [0u8; 32],
            block_hashes: HashMap::new(),
            gas_limit: None,
        };
        let (out, gas, _logs) = execute_contract_call_with_context(
            self.db.clone(),
            Address(from),
            Address(to),
            data,
            U256::zero(),
            20_000_000,
            U256::from(1_000_000_000u64),
            CHAIN,
            BLOCK,
            1_000_000,
            ctx,
            None,
            None,
            None,
            ValueSemantics::RevmAuthoritative,
        )
        .map_err(|e| e.to_string())?;
        Ok((out, gas))
    }
}

struct Deployed {
    chain: Chain,
    account: [u8; 20],
    key: MLDSA65KeyPair,
}

/// Implementation + factory + a PQ_ONLY 1-of-1 account created through the
/// factory, funded with 5 SALT.
fn deploy() -> Deployed {
    activate();
    let chain = Chain::new();
    let mut init = fixture("PQAccount.creation.hex");
    init.extend_from_slice(&word_a(&ENTRY_POINT));
    let implementation = chain.create(init);
    let mut init = fixture("PQAccountFactory.creation.hex");
    init.extend_from_slice(&word_a(&implementation));
    let factory = chain.create(init);

    let key = generate_key_pair([0x31; 32]);
    let pk_hash = keccak(key.verification_key.as_ref());

    // createAccount((bytes32[],uint8,uint8,address,bytes32[],uint8,uint32),bytes32)
    let mut cd =
        selector("createAccount((bytes32[],uint8,uint8,address,bytes32[],uint8,uint32),bytes32)")
            .to_vec();
    cd.extend_from_slice(&word_u(0x40)); // offset of the config tuple
    cd.extend_from_slice(&word_u(7)); // userSalt
                                      // tuple head (7 words): signers off, threshold, mode, cosigner, guardians off, gT, delay
    cd.extend_from_slice(&word_u(7 * 32));
    cd.extend_from_slice(&word_u(1));
    cd.extend_from_slice(&word_u(0)); // PQ_ONLY
    cd.extend_from_slice(&word_a(&[0u8; 20]));
    cd.extend_from_slice(&word_u(7 * 32 + 64)); // after signers (len + 1 item)
    cd.extend_from_slice(&word_u(0));
    cd.extend_from_slice(&word_u(0));
    cd.extend_from_slice(&word_u(1));
    cd.extend_from_slice(&pk_hash);
    cd.extend_from_slice(&word_u(0)); // guardians: empty
    let (out, _gas) = chain.call(DEPLOYER, factory, cd);
    assert_eq!(out.len(), 32, "createAccount returns the account");
    let mut account = [0u8; 20];
    account.copy_from_slice(&out[12..32]);
    assert!(account != [0u8; 20]);
    chain.db.accounts.set_balance(
        Address(account),
        U256::from(5u64) * U256::from(10u64).pow(U256::from(18u64)),
    );
    Deployed {
        chain,
        account,
        key,
    }
}

fn mldsa_sign(key: &MLDSA65KeyPair, ctx: &[u8], digest: &[u8; 32]) -> Vec<u8> {
    sign(&key.signing_key, digest, ctx, [0x77; 32])
        .expect("sign")
        .as_ref()
        .to_vec()
}

/// abi.encode(PQSig[] [ (0, pk, sig) ], bytes ecdsa = "")
fn account_signature(pk: &[u8], sig: &[u8]) -> Vec<u8> {
    let pk_enc = enc_bytes(pk);
    let sig_enc = enc_bytes(sig);
    let mut elem = word_u(0).to_vec();
    elem.extend_from_slice(&word_u(96));
    elem.extend_from_slice(&word_u((96 + pk_enc.len()) as u64));
    elem.extend_from_slice(&pk_enc);
    elem.extend_from_slice(&sig_enc);
    let mut arr = word_u(1).to_vec();
    arr.extend_from_slice(&word_u(32)); // offset of element 0
    arr.extend_from_slice(&elem);
    let mut out = word_u(64).to_vec();
    out.extend_from_slice(&word_u((64 + arr.len()) as u64));
    out.extend_from_slice(&arr);
    out.extend_from_slice(&enc_bytes(&[]));
    out
}

/// validateUserOp(PackedUserOperation op, bytes32 userOpHash, uint256 missing)
/// with an op that only carries `sender` and `signature`.
fn validate_calldata(sender: &[u8; 20], user_op_hash: &[u8; 32], signature: &[u8]) -> Vec<u8> {
    let mut cd = selector(
        "validateUserOp((address,uint256,bytes,bytes,bytes32,uint256,bytes32,bytes,bytes),bytes32,uint256)",
    )
    .to_vec();
    cd.extend_from_slice(&word_u(0x60));
    cd.extend_from_slice(user_op_hash);
    cd.extend_from_slice(&word_u(0));
    // tuple head: sender, nonce, initCode off, callData off, gasLimits, pvg, gasFees, pmd off, sig off
    let empty = enc_bytes(&[]);
    let head = 9 * 32;
    let off_init = head;
    let off_call = off_init + empty.len();
    let off_pmd = off_call + empty.len();
    let off_sig = off_pmd + empty.len();
    cd.extend_from_slice(&word_a(sender));
    cd.extend_from_slice(&word_u(0));
    cd.extend_from_slice(&word_u(off_init as u64));
    cd.extend_from_slice(&word_u(off_call as u64));
    cd.extend_from_slice(&[0u8; 32]);
    cd.extend_from_slice(&word_u(0));
    cd.extend_from_slice(&[0u8; 32]);
    cd.extend_from_slice(&word_u(off_pmd as u64));
    cd.extend_from_slice(&word_u(off_sig as u64));
    cd.extend_from_slice(&empty);
    cd.extend_from_slice(&empty);
    cd.extend_from_slice(&empty);
    cd.extend_from_slice(&enc_bytes(signature));
    cd
}

#[test]
fn sources_match_the_compiled_fixture() {
    for (file, want) in SOURCES {
        let src = std::fs::read(manifest(&format!("../../contracts/src/aa/pq/{file}")))
            .expect("contract source");
        assert_eq!(
            hex::encode(Sha256::digest(&src)),
            want,
            "{file} changed: regenerate tests/fixtures/pq_account with forge inspect and update SOURCES"
        );
    }
}

#[test]
fn real_mldsa_signature_validates_a_user_op() {
    let d = deploy();
    let h = keccak(b"user op");
    let sig = mldsa_sign(&d.key, b"citrate-pq-account/v1/userop", &h);
    let cd = validate_calldata(
        &d.account,
        &h,
        &account_signature(d.key.verification_key.as_ref(), &sig),
    );
    let (out, gas) = d.chain.call(ENTRY_POINT, d.account, cd);
    assert_eq!(out, word_u(0).to_vec(), "SIG_VALIDATION_SUCCESS");
    eprintln!("validateUserOp gas (1-of-1, real 0x0123): {gas}");
}

#[test]
fn wrong_context_digest_or_key_fails_validation() {
    let d = deploy();
    let h = keccak(b"user op");
    let pk = d.key.verification_key.as_ref().to_vec();
    for (ctx, digest) in [
        (b"citrate-pq-account/v1/1271".as_slice(), h),
        (b"citrate-pq-account/v1/recovery".as_slice(), h),
        (
            b"citrate-pq-account/v1/userop".as_slice(),
            keccak(b"other op"),
        ),
    ] {
        let sig = mldsa_sign(&d.key, ctx, &digest);
        let cd = validate_calldata(&d.account, &h, &account_signature(&pk, &sig));
        let (out, _) = d.chain.call(ENTRY_POINT, d.account, cd);
        assert_eq!(out, word_u(1).to_vec(), "SIG_VALIDATION_FAILED");
    }
    let other = generate_key_pair([0x32; 32]);
    let sig = mldsa_sign(&other, b"citrate-pq-account/v1/userop", &h);
    let cd = validate_calldata(
        &d.account,
        &h,
        &account_signature(other.verification_key.as_ref(), &sig),
    );
    let (out, _) = d.chain.call(ENTRY_POINT, d.account, cd);
    assert_eq!(out, word_u(1).to_vec(), "a key that is not a signer");
}

#[test]
fn erc1271_with_a_real_signature() {
    let d = deploy();
    let hash = keccak(b"login challenge");
    let mut pre = keccak(b"citrate.pq-account.erc1271.v1").to_vec();
    pre.extend_from_slice(&word_a(&d.account));
    pre.extend_from_slice(&word_u(CHAIN));
    pre.extend_from_slice(&hash);
    let digest = keccak(&pre);
    let sig = mldsa_sign(&d.key, b"citrate-pq-account/v1/1271", &digest);
    let blob = account_signature(d.key.verification_key.as_ref(), &sig);
    let mut cd = selector("isValidSignature(bytes32,bytes)").to_vec();
    cd.extend_from_slice(&hash);
    cd.extend_from_slice(&word_u(0x40));
    cd.extend_from_slice(&enc_bytes(&blob));
    let (out, _) = d.chain.call(DEPLOYER, d.account, cd);
    assert_eq!(&out[..4], &[0x16, 0x26, 0xba, 0x7e], "ERC-1271 magic value");
}

#[test]
fn only_the_entry_point_moves_funds() {
    let d = deploy();
    // execute(address,uint256,bytes) from the EntryPoint moves 1 SALT.
    let mut cd = selector("execute(address,uint256,bytes)").to_vec();
    cd.extend_from_slice(&word_a(&SINK));
    let one = U256::from(10u64).pow(U256::from(18u64));
    let mut v = [0u8; 32];
    one.to_big_endian(&mut v);
    cd.extend_from_slice(&v);
    cd.extend_from_slice(&word_u(0x60));
    cd.extend_from_slice(&enc_bytes(&[]));
    let _ = d.chain.call(ENTRY_POINT, d.account, cd.clone());
    assert_eq!(d.chain.db.accounts.get_balance(&Address(SINK)), one);
    // From anyone else it reverts (NotEntryPointOrSelf) and nothing moves.
    let err = d
        .chain
        .try_call(DEPLOYER, d.account, cd)
        .expect_err("reverts");
    assert!(err.contains("0x0796d945"), "NotEntryPointOrSelf(): {err}");
    assert_eq!(d.chain.db.accounts.get_balance(&Address(SINK)), one);
}
