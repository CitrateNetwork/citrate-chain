//! STARK-SOAK finding F1 (2026-12-10): on a REHEARSAL TOK1B genesis (chain#639) the B21
//! tx-size rule (chain#627) must exempt a PQAccount-wrapped membership mint at EVERY site,
//! because the compiled `TOK1B_MEMBERSHIP_MINT` / `TOK1B_ENTRY_POINT` rows stay `None` until
//! the network cut. The rehearsal run that found it wired only the mempool side: the mempool
//! admitted a 633 KB mint, the producer's pre-seal class-A check capped it at 128 KiB, and the
//! producer stalled. This test pins that the mempool / gossip cap (`tx_size::data_cap`) and the
//! class-A / block rule (`acceptance::class_a_violation`, which runs
//! `tx_size::block_size_violation`) agree on a wrapped mint and on its look-alikes.
//!
//! Its own process (an integration test): it registers a rehearsal genesis, which is
//! once-per-process state.

use citrate_consensus::acceptance::class_a_violation;
use citrate_consensus::tok1b_hardening::{
    init_for_genesis, is_tok1b_genesis, register_rehearsal_genesis, rehearsal_entry_point,
    rehearsal_membership_mint, RehearsalGenesis, RehearsalOptIn, REHEARSAL_OPT_IN_ENV,
};
use citrate_consensus::tx_size::{
    data_cap, is_large_target_with, MAX_LARGE_TX_DATA_BYTES, MAX_TX_DATA_BYTES,
};
use citrate_consensus::types::{Hash, PublicKey, Transaction};

const CHAIN: u64 = 40204;
const GENESIS: [u8; 32] = [0x77; 32];
const EP: [u8; 20] = [0xE7; 20];
const MINT: [u8; 20] = [0x5B; 20];

fn evm(addr: [u8; 20]) -> PublicKey {
    let mut k = [0u8; 32];
    k[..20].copy_from_slice(&addr);
    PublicKey::new(k)
}

fn w(n: usize) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[24..].copy_from_slice(&(n as u64).to_be_bytes());
    x
}

fn addr_word(a: [u8; 20]) -> [u8; 32] {
    let mut x = [0u8; 32];
    x[12..].copy_from_slice(&a);
    x
}

fn tail(b: &[u8]) -> Vec<u8> {
    let mut out = w(b.len()).to_vec();
    out.extend_from_slice(b);
    out.resize(32 + b.len().div_ceil(32) * 32, 0);
    out
}

/// `PQAccount.execute(dest, value, data)`.
fn execute(dest: [u8; 20], value: usize, data: &[u8]) -> Vec<u8> {
    let mut out = vec![0xb6, 0x1d, 0x27, 0xf6];
    out.extend_from_slice(&addr_word(dest));
    out.extend_from_slice(&w(value));
    out.extend_from_slice(&w(0x60));
    out.extend_from_slice(&tail(data));
    out
}

/// `MemberSBTv2.mint(...)` calldata stand-in: the selector and `n` proof-sized bytes.
fn mint_data(n: usize) -> Vec<u8> {
    let mut d = vec![0x0c, 0x8e, 0x0e, 0x23];
    d.resize(4 + n, 0xAB);
    d
}

/// One packed op tuple (canonical ABI), as in chain#627's tx_size tests.
fn op(init: &[u8], call: &[u8], pm: &[u8], sig: &[u8]) -> Vec<u8> {
    let tails = [tail(init), tail(call), tail(pm), tail(sig)];
    let mut off = 9 * 32;
    let mut offs = vec![];
    for t in &tails {
        offs.push(off);
        off += t.len();
    }
    let mut out = vec![];
    out.extend_from_slice(&addr_word([0xAC; 20])); // sender
    out.extend_from_slice(&w(1)); // nonce
    out.extend_from_slice(&w(offs[0]));
    out.extend_from_slice(&w(offs[1]));
    out.extend_from_slice(&[0x11; 32]); // accountGasLimits
    out.extend_from_slice(&w(90_000)); // preVerificationGas
    out.extend_from_slice(&[0x22; 32]); // gasFees
    out.extend_from_slice(&w(offs[2]));
    out.extend_from_slice(&w(offs[3]));
    for t in &tails {
        out.extend_from_slice(t);
    }
    out
}

/// `EntryPoint.handleOps(ops, beneficiary)` (v0.7, selector 0x765e827f).
fn handle_ops(ops: &[Vec<u8>]) -> Vec<u8> {
    let mut out = vec![0x76, 0x5e, 0x82, 0x7f];
    out.extend_from_slice(&w(0x40));
    out.extend_from_slice(&addr_word([0xBE; 20]));
    out.extend_from_slice(&w(ops.len()));
    let mut off = 32 * ops.len();
    for o in ops {
        out.extend_from_slice(&w(off));
        off += o.len();
    }
    for o in ops {
        out.extend_from_slice(o);
    }
    out
}

fn mint_op(target: [u8; 20], proof: usize) -> Vec<u8> {
    op(
        &[],
        &execute(target, 0, &mint_data(proof)),
        &[0x9A; 5325],
        &[0x51; 5400],
    )
}

fn tx_to(seed: u8, to: [u8; 20], data: Vec<u8>) -> Transaction {
    Transaction {
        hash: Hash::new([seed; 32]),
        from: evm([0xA0; 20]),
        to: Some(evm(to)),
        nonce: u64::from(seed),
        data,
        ..Default::default()
    }
}

/// The mempool / gossip admission decision on size alone.
fn mempool_admits(tx: &Transaction) -> bool {
    tx.data.len() <= data_cap(tx)
}

/// The class-A (block / pre-seal) decision on a block holding just `tx`; `Err` text kept for
/// the failure message.
fn class_a(tx: &Transaction) -> Result<(), String> {
    class_a_violation(std::slice::from_ref(tx), 0, 1)
}

#[test]
fn mempool_and_class_a_agree_on_a_wrapped_mint_on_a_rehearsal_genesis() {
    // This test binary runs this one test, so the env write races nothing.
    std::env::set_var(REHEARSAL_OPT_IN_ENV, "1");
    let opt_in = RehearsalOptIn::from_env().expect("opt-in");
    register_rehearsal_genesis(
        RehearsalGenesis {
            chain_id: CHAIN,
            genesis_hash: GENESIS,
            genesis_hash_recorder: [0x31; 20],
            pq_account_factory: [0x32; 20],
            entry_point: EP,
            membership_mint: MINT,
        },
        &opt_in,
    )
    .expect("register the rehearsal");
    assert!(is_tok1b_genesis(CHAIN, Some(&GENESIS)));
    assert!(
        init_for_genesis(CHAIN, Some(&GENESIS)),
        "the rehearsal is a TOK1B genesis"
    );
    assert_eq!(rehearsal_entry_point(), Some(EP));
    assert_eq!(rehearsal_membership_mint(), Some(MINT));

    // A real-size STARK mint (~622 KB proof) wrapped in handleOps: over 128 KiB, under 1 MiB.
    let wrapped = tx_to(1, EP, handle_ops(&[mint_op(MINT, 622_038)]));
    assert!(wrapped.data.len() > MAX_TX_DATA_BYTES && wrapped.data.len() < MAX_LARGE_TX_DATA_BYTES);
    // Every site exempts it: the mempool cap, the large-target test, and class A (block rule).
    assert_eq!(
        data_cap(&wrapped),
        MAX_LARGE_TX_DATA_BYTES,
        "mempool / gossip cap"
    );
    assert!(
        is_large_target_with(&wrapped, rehearsal_membership_mint()),
        "large target"
    );
    assert!(mempool_admits(&wrapped));
    assert_eq!(class_a(&wrapped), Ok(()), "class A / block size rule");

    // Look-alikes keep the 128 KiB cap at every site: another target inside the op, and the
    // same calldata sent to an address that is not the rehearsal EntryPoint.
    let other_target = tx_to(2, EP, handle_ops(&[mint_op([0x11; 20], 622_038)]));
    let not_entry_point = tx_to(3, [0x12; 20], wrapped.data.clone());
    for (what, tx) in [
        ("other target", &other_target),
        ("not the EntryPoint", &not_entry_point),
    ] {
        assert_eq!(data_cap(tx), MAX_TX_DATA_BYTES, "{what}: mempool cap");
        assert!(!mempool_admits(tx), "{what}: mempool refuses");
        assert!(class_a(tx).is_err(), "{what}: class A refuses");
    }

    // A small wrapped mint is admitted everywhere too.
    let small = tx_to(4, EP, handle_ops(&[mint_op(MINT, 1_000)]));
    assert!(mempool_admits(&small));
    assert_eq!(class_a(&small), Ok(()));

    // Agreement over every case: the mempool never admits what class A refuses, nor the reverse.
    for tx in [&wrapped, &other_target, &not_entry_point, &small] {
        assert_eq!(mempool_admits(tx), class_a(tx).is_ok(), "tx {:?}", tx.hash);
    }
}
