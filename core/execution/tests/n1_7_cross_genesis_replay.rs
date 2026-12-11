// TOK1B GEN-S1 N1-7, INV-S4: negative replay tests for the cross-genesis replay
// defence (04_FEATURES_BDD, Feature "a clean reroll point"; interface X10).
//
// The TOK1B genesis keeps chain id 40204, so a transaction signed on r1007 (EIP-155 or
// native V2, both chain-bound, neither genesis-bound) authenticates on the new genesis
// exactly as it did on r1007. Two rules stop the replay:
//
//   R1  the nonce floor in block-0 state (citrate_economics::nonce_floor): the signer
//       starts at (its r1007 next nonce + 1,000), and execution requires
//       tx.nonce == state nonce;
//   R2  EIP-155 only: a transaction with no chain id (legacy v = 27/28, or an EVM
//       transaction with chain_id None) and a native V1 signature (digest without
//       the chain id) are refused by the block rule, which is active from block 1 on a
//       40204 genesis.
//
// The floor value used here (8 + 1,000) is what nonce_floor computes for a signer whose
// r1007 next nonce is 8 (core/economics/tests/n1_7_nonce_floor_genesis.rs builds it
// through the shared genesis function). Execution cannot depend on economics, so this
// file sets that state directly.

use citrate_consensus::crypto;
use citrate_consensus::hardening::{
    resolve_pba_hardening_for_chain, GENESIS_ACTIVATIONS, PINNED_ACTIVATIONS,
};
use citrate_consensus::tx_auth::{authenticate, native_tx_id, verify_for_block, TxAuthError};
use citrate_consensus::types::{Block, BlockBuilder, Hash, PublicKey, Transaction, VrfProof};
use citrate_execution::types::ExecutionError;
use citrate_execution::{address_utils, Executor, StateDB};
use primitive_types::U256;
use std::sync::Arc;

const CHAIN: u64 = 40204;
const R1007_NEXT_NONCE: u64 = 8;
const MARGIN: u64 = 1_000;
const FLOOR: u64 = R1007_NEXT_NONCE + MARGIN;
const PAYEE: [u8; 20] = [0xB7; 20];

fn embedded(addr: [u8; 20]) -> PublicKey {
    let mut b = [0u8; 32];
    b[..20].copy_from_slice(&addr);
    PublicKey::new(b)
}

/// A native transfer at account nonce `seq`, signed with the chain-bound (V2) digest for 40204: the
/// bytes an r1007 wallet produced, valid on every 40204 genesis.
fn r1007_signed(sk: &crypto::Ed25519SigningKey, seq: u64) -> Transaction {
    let mut tx = Transaction {
        nonce: seq,
        to: Some(embedded(PAYEE)),
        value: 1_000,
        gas_limit: 21_000,
        gas_price: 1_000_000_000,
        chain_id: Some(CHAIN),
        ..Default::default()
    };
    crypto::sign_transaction_v2(&mut tx, sk).expect("v2 signing");
    tx.hash = native_tx_id(&tx);
    tx
}

fn block() -> Block {
    let mut b = BlockBuilder::new()
        .version(2)
        .height(1)
        .parent(Hash::default())
        .coinbase([0x77; 20])
        .timestamp(1_700_000_000)
        .vrf_reveal(VrfProof {
            proof: vec![1],
            output: Hash::new([0x5A; 32]),
        })
        .transactions(vec![])
        .state_root(Hash::default())
        .build_unhashed();
    b.header.block_hash = b.compute_hash();
    b
}

/// The new genesis' state for the signer: funded (so the balance never refuses), at
/// its floor.
fn floored_executor(sk: &crypto::Ed25519SigningKey) -> Executor {
    let ex = Executor::new(Arc::new(StateDB::new()));
    let from = address_utils::normalize_address(&PublicKey::new(sk.verifying_key().to_bytes()));
    ex.set_balance(&from, U256::from(10u64).pow(U256::from(21u64)));
    ex.set_nonce(&from, FLOOR);
    ex
}

#[tokio::test]
async fn a_transaction_signed_on_an_earlier_genesis_cannot_replay() {
    // BDD: "Given an address signed a transaction with nonce 7 on r1007, when that signed
    // transaction is submitted to the new genesis, then it is rejected because the
    // address's nonce floor is above 7".
    let sk = crypto::Ed25519SigningKey::from_bytes(&[0x71; 32]);
    let replayed = r1007_signed(&sk, 7);

    // The replayed bytes are a valid, chain-bound transaction here: authentication and
    // the block rule's chain check pass, so the floor is the only defence.
    verify_for_block(&replayed, CHAIN).expect("r1007 bytes authenticate on the new genesis");

    let ex = floored_executor(&sk);
    let err = ex
        .execute_transaction(&block(), &replayed)
        .await
        .expect_err("a replayed r1007 transaction must not execute");
    assert!(
        matches!(
            err,
            ExecutionError::InvalidNonce {
                expected: FLOOR,
                got: 7
            }
        ),
        "{err:?}"
    );

    // Every nonce an r1007 wallet can have signed up to the margin is refused too.
    for n in [0, R1007_NEXT_NONCE, FLOOR - 1] {
        let err = ex
            .execute_transaction(&block(), &r1007_signed(&sk, n))
            .await
            .expect_err("below the floor");
        assert!(
            matches!(err, ExecutionError::InvalidNonce { .. }),
            "nonce {n}: {err:?}"
        );
    }
}

#[tokio::test]
async fn the_signer_itself_continues_at_its_floor() {
    // Control: the floor refuses old bytes, not the account. A new transaction signed
    // at the floor nonce (what a wallet reads from eth_getTransactionCount) executes.
    let sk = crypto::Ed25519SigningKey::from_bytes(&[0x72; 32]);
    let ex = floored_executor(&sk);
    let tx = r1007_signed(&sk, FLOOR);
    verify_for_block(&tx, CHAIN).expect("authenticates");
    ex.execute_transaction(&block(), &tx)
        .await
        .expect("the floor nonce executes");
    let from = address_utils::normalize_address(&tx.from);
    assert_eq!(ex.get_nonce(&from), FLOOR + 1);
}

#[test]
fn a_transaction_without_a_chain_id_is_rejected() {
    // BDD: "When a pre-EIP-155 signed transaction is submitted, then it is rejected".
    // An EVM-shaped sender with no chain id is what the RLP decoder produces for a
    // legacy v = 27/28 transaction (core/api/src/eth_tx_decoder.rs).
    let pre_eip155 = Transaction {
        nonce: FLOOR,
        from: embedded([0xE1; 20]),
        to: Some(embedded(PAYEE)),
        value: 1,
        gas_limit: 21_000,
        gas_price: 1_000_000_000,
        eth_tx_type: 0,
        chain_id: None,
        ..Default::default()
    };
    assert_eq!(
        verify_for_block(&pre_eip155, CHAIN),
        Err(TxAuthError::WrongChainId {
            expected: CHAIN,
            got: None
        }),
        "the block rule refuses it before any signature work"
    );
    assert_eq!(
        authenticate(&pre_eip155),
        Err(TxAuthError::MissingChainId),
        "and authentication (the mempool's verifier) refuses it on its own"
    );
}

#[test]
fn a_native_signature_without_the_chain_id_is_rejected() {
    // The native analogue of pre-EIP-155: a V1 signature (digest without the chain id)
    // labelled with this chain's id is refused by the block rule.
    let sk = crypto::Ed25519SigningKey::from_bytes(&[0x73; 32]);
    let mut tx = Transaction {
        nonce: FLOOR,
        to: Some(embedded(PAYEE)),
        value: 1,
        gas_limit: 21_000,
        gas_price: 1_000_000_000,
        chain_id: Some(CHAIN),
        ..Default::default()
    };
    crypto::sign_transaction(&mut tx, &sk).expect("v1 signing");
    tx.hash = native_tx_id(&tx);
    assert!(
        verify_for_block(&tx, CHAIN).is_err(),
        "V1 is refused in a block"
    );
}

#[test]
fn the_chain_id_rule_is_on_from_block_1_on_every_40204_genesis() {
    // R2 holds only while PBA hardening is active. Tripwires: (a) a 40204 genesis this
    // release does not know yet (the TOK1B rehearsal before its hash is compiled in)
    // resolves the chain pin, active from 0; (b) every compiled 40204 genesis entry has
    // it at 0, and so must the TOK1B entry when N1-4 adds it.
    assert!(
        PINNED_ACTIVATIONS.contains(&(CHAIN, Some(0))),
        "40204 must pin PBA hardening at 0: {PINNED_ACTIVATIONS:?}"
    );
    if std::env::var_os("CITRATE_PBA_HARDENING_HEIGHT").is_none() {
        let r = resolve_pba_hardening_for_chain(CHAIN, None, false).expect("resolves");
        assert_eq!(r.height, Some(0));
    }
    for (chain, genesis, a) in GENESIS_ACTIVATIONS {
        if *chain == CHAIN {
            assert_eq!(
                a.pba_hardening,
                Some(0),
                "genesis {} on 40204 must have PBA hardening (EIP-155-only block rule) from 0",
                hex::encode(genesis)
            );
        }
    }
}
