//! TOK1B GEN-S1 N1-7, INV-S4 (04_FEATURES_BDD "A transaction signed on an earlier genesis
//! cannot replay"): the nonce floor reaches block-0 state through the ONE shared genesis
//! function every node calls (`initialize_shared_genesis_state`), and it is part of the
//! genesis state root, so of the genesis hash.
//!
//! The execution half (a replayed, validly signed transaction is refused by the nonce
//! rule alone) is `core/execution/tests/n1_7_cross_genesis_replay.rs`.

use citrate_economics::genesis::{
    initialize_shared_genesis_state, GenesisAccount, GenesisConfig, DEVNET_CHAIN_ID,
};
use citrate_economics::nonce_floor::{
    apply_nonce_floors, check_nonce_floors, compute_nonce_floors, default_margin, floored_chain_id,
    PriorAccount, PriorChainSnapshot, SNAPSHOT_SCHEMA,
};
use citrate_execution::executor::Executor;
use citrate_execution::types::Address;
use citrate_execution::StateDB;
use primitive_types::U256;
use std::sync::Arc;

const R1007_LIKE: &str = "0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631";
const R1006_LIKE: &str = "0xa3651a272fe411948cbb4cf7cca4cee44be4248d32ab4376cea7636821c6cdd4";
const SIGNER: [u8; 20] = [0x5A; 20];
const OTHER: [u8; 20] = [0x6B; 20];
const CONTRACT: [u8; 20] = [0xC0; 20];

fn hex20(a: [u8; 20]) -> String {
    format!("0x{}", hex::encode(a))
}

fn snapshot(genesis: &str, accounts: Vec<([u8; 20], u64, bool)>) -> PriorChainSnapshot {
    PriorChainSnapshot {
        schema: SNAPSHOT_SCHEMA.to_string(),
        chain_id: floored_chain_id().expect("chain id"),
        genesis: genesis.to_string(),
        head_height: 1_000,
        head_hash: R1007_LIKE.to_string(),
        accounts: accounts
            .into_iter()
            .map(|(a, nonce, has_code)| PriorAccount {
                address: hex20(a),
                nonce,
                has_code,
            })
            .collect(),
    }
}

fn base_config() -> GenesisConfig {
    // The signer is funded at genesis, so only its nonce (never its balance) can
    // stand between a replayed transaction and execution.
    GenesisConfig {
        chain_id: floored_chain_id().expect("chain id"),
        accounts: vec![GenesisAccount {
            address: Address(SIGNER),
            balance: U256::from(10u64).pow(U256::from(21u64)),
            nonce: 0,
            code: None,
            storage: vec![],
        }],
        ..GenesisConfig::default()
    }
}

/// Seeds `config` (floors already applied on the floored chain id) through the shared
/// genesis function. On the TOK1B chain id that function builds only the generated TOK1B
/// distribution (chain#541, X19), which this minimal fixture is not, so the seeding runs on
/// the devnet chain id: the accounts, nonces and balances, which are all the floor touches,
/// are unchanged. `the_tok1b_chain_id_refuses_this_fixture` keeps the refusal in view.
fn build(config: &GenesisConfig) -> ([u8; 32], Arc<Executor>) {
    let mut devnet = config.clone();
    devnet.chain_id = DEVNET_CHAIN_ID;
    let executor = Arc::new(Executor::new(Arc::new(StateDB::new())));
    let root = initialize_shared_genesis_state(&executor, &devnet).expect("genesis builds");
    (root, executor)
}

#[test]
fn the_tok1b_chain_id_refuses_this_fixture() {
    let executor = Arc::new(Executor::new(Arc::new(StateDB::new())));
    let config = base_config();
    assert_eq!(config.chain_id, floored_chain_id().expect("chain id"));
    assert!(
        initialize_shared_genesis_state(&executor, &config).is_err(),
        "on the TOK1B chain id only the generated distribution builds (X19)"
    );
}

#[test]
fn an_earlier_signer_starts_above_every_nonce_it_used() {
    // r1007: the signer sent nonces 0..=7 (next nonce 8); r1006: 0..=2. OTHER sent one
    // transaction on r1006 only; CONTRACT is a contract on r1007 and never signs.
    let snaps = [
        snapshot(R1007_LIKE, vec![(SIGNER, 8, false), (CONTRACT, 4, true)]),
        snapshot(R1006_LIKE, vec![(SIGNER, 3, false), (OTHER, 1, false)]),
    ];
    let margin = default_margin().expect("margin");
    let chain = floored_chain_id().expect("chain id");
    let floors = compute_nonce_floors(chain, &snaps, margin).expect("floors");
    let mut config = base_config();
    apply_nonce_floors(&mut config, chain, &floors).expect("apply");
    assert!(check_nonce_floors(&config, &floors).is_empty());

    let (_, executor) = build(&config);
    assert_eq!(executor.get_nonce(&Address(SIGNER)), 8 + 1_000);
    assert_eq!(executor.get_nonce(&Address(OTHER)), 1 + 1_000);
    assert_eq!(
        executor.get_nonce(&Address(CONTRACT)),
        0,
        "contracts get no floor"
    );
    assert_eq!(
        executor.get_balance(&Address(OTHER)),
        U256::zero(),
        "a floor account is created with no balance"
    );
    // INV-S4 (GenesisCheck: NonceFloor >= PriorNonce + NonceMargin, PriorNonce = the
    // highest nonce seen = 7 for the signer).
    assert!(executor.get_nonce(&Address(SIGNER)) >= 7 + margin);
}

#[test]
fn the_floor_is_part_of_the_genesis_state_root() {
    let chain = floored_chain_id().expect("chain id");
    let floors = compute_nonce_floors(
        chain,
        &[snapshot(R1007_LIKE, vec![(SIGNER, 8, false)])],
        default_margin().expect("margin"),
    )
    .expect("floors");
    let (without, _) = build(&base_config());
    let mut floored = base_config();
    apply_nonce_floors(&mut floored, chain, &floors).expect("apply");
    let (with, _) = build(&floored);
    assert_ne!(
        with, without,
        "the floor moves the genesis root, so the genesis hash"
    );
    let (again, _) = build(&floored);
    assert_eq!(with, again, "deterministic");
}

#[test]
fn a_floored_block0_contract_is_refused() {
    let chain = floored_chain_id().expect("chain id");
    let floors = compute_nonce_floors(
        chain,
        &[snapshot(R1007_LIKE, vec![(CONTRACT, 2, false)])],
        default_margin().expect("margin"),
    )
    .expect("floors");
    let mut config = base_config();
    config.accounts.push(GenesisAccount {
        address: Address(CONTRACT),
        balance: U256::zero(),
        nonce: 1,
        code: Some(vec![0x60, 0x00, 0x60, 0x00, 0xf3]),
        storage: vec![],
    });
    let err = apply_nonce_floors(&mut config, chain, &floors).expect_err("refused");
    assert!(err.to_string().contains("code"), "{err}");
}
