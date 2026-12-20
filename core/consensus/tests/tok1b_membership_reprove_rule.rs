//! Owner decision 2026-12-20 ("consensus fix in rc.3"): a PQAccount-wrapped
//! `MemberSBTv2.reprove` gets the large-input cap from the genesis-keyed activation height
//! (`GenesisActivations::membership_reprove_large_input`). This test pins that every site
//! agrees at every height: the mempool / gossip cap (`tx_size::data_cap`, reading the applied
//! tip through the registered policy reader), the large-target test, and the class-A / block
//! rule (`acceptance::class_a_violation`, which reads the block's own height). A disagreement
//! would let a node admit what its producer cannot seal (a stall), or seal what an older node
//! rejects before the height (a fork).
//!
//! Its own process (an integration test): it registers a rehearsal genesis and sets the
//! process-wide activation and tip reader, which are once-per-process state.

use citrate_consensus::acceptance::class_a_violation;
use citrate_consensus::hardening::TOK1B_REHEARSAL_ACTIVATIONS;
use citrate_consensus::tok1b_hardening::{
    init_for_genesis, register_rehearsal_genesis, rehearsal_membership_mint, RehearsalGenesis,
    RehearsalOptIn, REHEARSAL_OPT_IN_ENV,
};
use citrate_consensus::tx_size::{
    data_cap, is_large_target_with, membership_reprove_activation, policy_next_height,
    reprove_admitted_by_policy, set_membership_reprove_activation, set_policy_tip_reader,
    MAX_LARGE_TX_DATA_BYTES, MAX_TX_DATA_BYTES,
};
use citrate_consensus::types::{Hash, PublicKey, Transaction};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

const CHAIN: u64 = 40204;
const GENESIS: [u8; 32] = [0x78; 32];
const EP: [u8; 20] = [0xE7; 20];
const MINT: [u8; 20] = [0x5B; 20];
const H: u64 = 1_000;
/// A tip the reader reports as unreadable.
const NO_TIP: u64 = u64::MAX;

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

/// A MemberSBTv2 call stand-in: `selector` and `n` proof-sized bytes.
fn call_data(selector: [u8; 4], n: usize) -> Vec<u8> {
    let mut d = selector.to_vec();
    d.resize(4 + n, 0xAB);
    d
}

const MINT_SEL: [u8; 4] = [0x0c, 0x8e, 0x0e, 0x23];
const REPROVE_SEL: [u8; 4] = [0xc2, 0xf3, 0x97, 0xd9];

/// One packed op tuple (canonical ABI), as in tx_size's tests.
fn op(call: &[u8]) -> Vec<u8> {
    let tails = [
        tail(&[]),
        tail(call),
        tail(&[0x9A; 5325]),
        tail(&[0x51; 5400]),
    ];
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

/// `EntryPoint.handleOps(ops, beneficiary)` (v0.7).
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

fn mempool_admits(tx: &Transaction) -> bool {
    tx.data.len() <= data_cap(tx)
}

fn block_admits(tx: &Transaction, height: u64) -> bool {
    class_a_violation(std::slice::from_ref(tx), 0, height).is_ok()
}

#[test]
fn every_site_agrees_on_a_wrapped_reprove_at_every_height() {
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
    assert!(init_for_genesis(CHAIN, Some(&GENESIS)));
    assert_eq!(rehearsal_membership_mint(), Some(MINT));
    // init_for_genesis publishes the genesis-keyed height: a rehearsal re-proves from block 0.
    assert_eq!(
        membership_reprove_activation(),
        TOK1B_REHEARSAL_ACTIVATIONS.membership_reprove_large_input
    );
    assert_eq!(membership_reprove_activation(), Some(0));

    // No tip reader registered yet: the policy refuses the large re-proof (fails closed).
    assert_eq!(policy_next_height(), None);
    assert!(!reprove_admitted_by_policy());

    // Stand in for a running chain whose rule starts at H.
    set_membership_reprove_activation(Some(H));
    let tip = Arc::new(AtomicU64::new(0));
    {
        let tip = tip.clone();
        set_policy_tip_reader(Arc::new(move || {
            let t = tip.load(Ordering::SeqCst);
            (t != NO_TIP).then_some(t)
        }));
    }

    let reprove = tx_to(
        1,
        EP,
        handle_ops(&[op(&execute(MINT, 0, &call_data(REPROVE_SEL, 622_038)))]),
    );
    let mint = tx_to(
        2,
        EP,
        handle_ops(&[op(&execute(MINT, 0, &call_data(MINT_SEL, 622_038)))]),
    );
    assert!(reprove.data.len() > MAX_TX_DATA_BYTES && reprove.data.len() < MAX_LARGE_TX_DATA_BYTES);

    // Before the height: the next block (tip + 1) is below H. Mempool, gossip and the block
    // rule all refuse, exactly as a node built before this rule does.
    for t in [0, H - 10, H - 2] {
        tip.store(t, Ordering::SeqCst);
        assert_eq!(
            data_cap(&reprove),
            MAX_TX_DATA_BYTES,
            "tip {t}: mempool cap"
        );
        assert!(!mempool_admits(&reprove), "tip {t}");
        assert!(!is_large_target_with(&reprove, Some(MINT)), "tip {t}");
        assert!(
            !block_admits(&reprove, t + 1),
            "tip {t}: block at {}",
            t + 1
        );
        // A wrapped mint is unaffected.
        assert!(
            mempool_admits(&mint) && block_admits(&mint, t + 1),
            "tip {t}: mint"
        );
    }
    // Block rule at the edge: H - 1 refuses, H admits.
    assert!(!block_admits(&reprove, H - 1));
    assert!(block_admits(&reprove, H));
    assert!(block_admits(&reprove, H + 1));

    // Tip H - 1: the next block is H, so the pool admits it now and the producer's block at
    // H admits it too.
    tip.store(H - 1, Ordering::SeqCst);
    assert_eq!(policy_next_height(), Some(H));
    assert_eq!(data_cap(&reprove), MAX_LARGE_TX_DATA_BYTES);
    assert!(mempool_admits(&reprove));
    assert!(is_large_target_with(&reprove, Some(MINT)));
    assert!(block_admits(&reprove, H));
    tip.store(H + 500, Ordering::SeqCst);
    assert!(mempool_admits(&reprove) && block_admits(&reprove, H + 501));

    // After the height, look-alikes still keep 128 KiB at every site: another contract,
    // value, another selector, two ops, the same calldata to a non-EntryPoint address.
    let near_sel = {
        let mut s = REPROVE_SEL;
        s[3] ^= 1;
        s
    };
    let look_alikes = [
        (
            "other contract",
            tx_to(
                3,
                EP,
                handle_ops(&[op(&execute(
                    [0x11; 20],
                    0,
                    &call_data(REPROVE_SEL, 622_038),
                ))]),
            ),
        ),
        (
            "value",
            tx_to(
                4,
                EP,
                handle_ops(&[op(&execute(MINT, 1, &call_data(REPROVE_SEL, 622_038)))]),
            ),
        ),
        (
            "other selector",
            tx_to(
                5,
                EP,
                handle_ops(&[op(&execute(MINT, 0, &call_data(near_sel, 622_038)))]),
            ),
        ),
        (
            "two ops",
            tx_to(
                6,
                EP,
                handle_ops(&[
                    op(&execute(MINT, 0, &call_data(REPROVE_SEL, 300_000))),
                    op(&execute(MINT, 0, &call_data(REPROVE_SEL, 300_000))),
                ]),
            ),
        ),
        (
            "not the EntryPoint",
            tx_to(7, [0x12; 20], reprove.data.clone()),
        ),
    ];
    for (what, t) in &look_alikes {
        assert!(t.data.len() > MAX_TX_DATA_BYTES, "{what}: large");
        assert_eq!(data_cap(t), MAX_TX_DATA_BYTES, "{what}: mempool cap");
        assert!(!block_admits(t, H + 501), "{what}: block rule");
    }

    // An unreadable tip: the pool refuses again (fails closed); the block rule is unchanged
    // because it reads the block's own height.
    tip.store(NO_TIP, Ordering::SeqCst);
    assert_eq!(policy_next_height(), None);
    assert!(!mempool_admits(&reprove));
    assert!(block_admits(&reprove, H + 501));

    // No schedule (another genesis): refused at every height.
    tip.store(H + 500, Ordering::SeqCst);
    set_membership_reprove_activation(None);
    assert!(!mempool_admits(&reprove));
    assert!(!block_admits(&reprove, H + 501));
    assert!(!block_admits(&reprove, u64::MAX));
}
