// citrate/core/economics/src/genesis.rs
// PANIC-S1 G2: this module is on the block/genesis path (T1). Production code here
// may not panic; money math returns errors (D3 = reject).
#![cfg_attr(
    not(test),
    deny(
        clippy::unwrap_used,
        clippy::expect_used,
        clippy::panic,
        clippy::unreachable,
        clippy::indexing_slicing,
        clippy::arithmetic_side_effects,
        clippy::string_slice
    )
)]

use crate::latt_to_wei;
use citrate_consensus::types::{
    Block, BlockBuilder, BlockHeader, EmbeddedModel, Hash, ModelId as ConsensusModelId,
    ModelMetadata as ConsensusModelMetadata, ModelType, PublicKey, RequiredModel, VrfProof,
};
use citrate_execution::types::Address;
use primitive_types::U256;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;

// FRESH-KEYS REROLL 2026-09-29 (pre-TOB-audit alpha re-baseline): treasury,
// deployer, faucet-reserve, team, validator-coinbase and the 4 stakers below are
// all rotated to BRAND-NEW keys generated on the DGX (encrypted Foundry keystore,
// private keys never leave the box). Rationale: chainId 40204 is preserved, so any
// reused genesis-funded key would have replayable old-chain tx history — fresh keys
// close that. The faucet signer (FAUCET_SIGNER_ADDRESS) is ALSO rotated: the old
// address was the publicly-derivable keccak256("citrate-faucet-testnet-v1") key, so
// funding it was a honeypot anyone could sweep — it now points at a fresh DGX key
// (set as FAUCET_PRIVATE_KEY on the faucet service). Signing stays on DGX for this
// alpha reroll; proper genesis ceremony (HW wallets + 3rd-party signers) follows
// post-reroll + multi-operator soak.
pub const TESTNET_TREASURY_ADDRESS: Address = Address([
    0x26, 0xf8, 0xe5, 0xc4, 0x41, 0xaf, 0xbe, 0x40, 0xd1, 0x6d, 0x3e, 0x52, 0x1a, 0x69, 0x36, 0x11,
    0x72, 0x55, 0x68, 0x96,
]);
// Deployer wallet for contract deployment.
// ROTATED 2026-10-05 (fresh-keys reroll r1005): fresh DGX-generated deployer. All 4
// validator stakers below are re-derived from THIS deployer key via
// keccak256(DEPLOYER_PRIVATE_KEY ‖ "citrate/validator-staker/{i}/v1").
pub const TESTNET_DEPLOYER_ADDRESS: Address = Address([
    0x7d, 0xab, 0xc3, 0x19, 0x86, 0x7f, 0xcc, 0xa7, 0xde, 0x8a, 0x20, 0x80, 0x9e, 0xfb, 0xd3, 0x9b,
    0xbf, 0x17, 0xac, 0xdf,
]);
// Faucet signing wallet
pub const TESTNET_FAUCET_ADDRESS: Address = Address([
    0xcb, 0xce, 0x12, 0x95, 0xca, 0x21, 0xf4, 0xac, 0xf3, 0x1e, 0x89, 0xb7, 0x15, 0xe2, 0xf8, 0x48,
    0xdb, 0x84, 0x02, 0x87,
]);
// Team/Dev wallet
pub const TESTNET_TEAM_ADDRESS: Address = Address([
    0x58, 0xbf, 0xf2, 0x8e, 0xeb, 0xc5, 0x5b, 0x24, 0xe8, 0x62, 0x64, 0x04, 0x72, 0x2d, 0xd2, 0x37,
    0xa6, 0x49, 0xd7, 0xa7,
]);
// Validator coinbase wallet
pub const TESTNET_VALIDATOR_ADDRESS: Address = Address([
    0xd0, 0x4b, 0xbb, 0x7e, 0x81, 0x68, 0x7d, 0x81, 0x53, 0x92, 0xe8, 0x69, 0xd6, 0x12, 0xc0, 0xed,
    0xe3, 0x77, 0x6d, 0x85,
]);
// Legacy ecosystem address (kept for backward compat, no genesis funding)
pub const TESTNET_ECOSYSTEM_ADDRESS: Address = Address([0x22; 20]);
pub const LEGACY_FAUCET_PLACEHOLDER_ADDRESS: Address = Address([0x33; 20]);
pub const HARDHAT_DEFAULT_ADDRESS: Address = Address([
    0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce, 0x6a, 0xb8, 0x82, 0x72, 0x79, 0xcf,
    0xff, 0xb9, 0x22, 0x66,
]);
pub const HARDHAT_SECONDARY_ADDRESS: Address = Address([
    0x70, 0x99, 0x79, 0x70, 0xc5, 0x18, 0x12, 0xdc, 0x3a, 0x01, 0x0c, 0x7d, 0x01, 0xb5, 0x0e, 0x0d,
    0x17, 0xdc, 0x79, 0xc8,
]);
pub const HARDHAT_TERTIARY_ADDRESS: Address = Address([
    0x3c, 0x44, 0xcd, 0xdd, 0xb6, 0xa9, 0x00, 0xfa, 0x2b, 0x58, 0x5d, 0xd2, 0x99, 0xe0, 0x3d, 0x12,
    0xfa, 0x42, 0x93, 0xbc,
]);
pub const FOUNDRY_RECOVERED_DEPLOYER_ADDRESS: Address = Address([
    0xfc, 0xad, 0x0b, 0x19, 0xbb, 0x29, 0xd4, 0x67, 0x45, 0x31, 0xd6, 0xf1, 0x15, 0x23, 0x7e, 0x16,
    0xaf, 0xce, 0x37, 0x7c,
]);
pub const SAUL_DEPLOYER_ADDRESS: Address = Address([
    0x9f, 0x5b, 0x15, 0x6c, 0x53, 0x30, 0x5d, 0x4b, 0x20, 0xc9, 0x4c, 0xa0, 0x8e, 0x32, 0x19, 0xd1,
    0xc0, 0xe7, 0x40, 0x1a,
]);
// Faucet signing account, funded so the faucet service can pay out grants + gas.
// FRESH-KEYS REROLL 2026-09-29: rotated OFF the old deterministic address
// (keccak256("citrate-faucet-testnet-v1") — a PUBLICLY derivable key; funding it
// was a 10B-SALT honeypot anyone could sweep) to a brand-new DGX-generated key.
// The faucet service loads it from FAUCET_PRIVATE_KEY (faucet/src/main.rs); the
// deterministic fallback is gated behind the `unsafe-deterministic-key` feature
// (default OFF) so production refuses to start without the env key.
pub const FAUCET_SIGNER_ADDRESS: Address = Address([
    0xd8, 0x7b, 0x5c, 0xc9, 0x48, 0x97, 0xe9, 0x32, 0xd3, 0x7b, 0xeb, 0x8d, 0x78, 0x06, 0x3c, 0x9c,
    0xbc, 0xbd, 0xb3, 0x2d,
]);

// ─────────────────────────────────────────────────────────────────────────────
// VALIDATOR-S1 (WS-5) genesis staker seed.
//
// Four DEDICATED validator-staker EOAs, one per fleet node (rpc-1 + boot1/2/3).
// They are the `msg.sender` that calls `ValidatorRegistry.registerValidator` and
// bonds the stake — one-staker-one-pubkey, so 4 DISTINCT funded stakers are
// mandatory. Each is pre-funded with 40,000 SALT (>= the 32,000 minStake plus gas
// headroom) so the registration ceremony can run at the reroll before S(1)=800.
//
// Keys are DETERMINISTIC and owner-regenerable — NOT stored as new secrets:
//   key_i = keccak256( DEPLOYER_PRIVATE_KEY_bytes || utf8("citrate/validator-staker/{i}/v1") )
// (the same derivation as scripts/ops/derive-operator-keys.sh; see
// scripts/ops/derive-validator-stakers.sh). The deployer key is already the
// genesis root of trust, so this adds no new secret to back up.
//
// The 40,000-SALT total (160,000 across the four) comes out of the mining pool,
// exactly as the deterministic faucet signer's pre-fund does — see the reduced
// `mining_pool_max` in testnet_beta().
// ROTATED 2026-10-05 (r1005) with the deployer (see TESTNET_DEPLOYER_ADDRESS): these are
// keccak256(NEW_DEPLOYER_PRIVATE_KEY ‖ "citrate/validator-staker/{i}/v1") of the
// fresh DGX deployer, derived key-safely (addresses only) by the ceremony script
// ~/.citrate-reroll-keys/gen_r1005.sh. The registration ceremony re-derives
// the staker keys with the SAME scheme, so the funded addresses match the signers.
pub const VALIDATOR_STAKER_1_ADDRESS: Address = Address([
    0x6f, 0x24, 0xc8, 0x6b, 0xea, 0x62, 0xe4, 0x67, 0x62, 0x17, 0xf1, 0xce, 0xc7, 0x62, 0xc8, 0xeb,
    0xae, 0xff, 0x28, 0x80,
]);
pub const VALIDATOR_STAKER_2_ADDRESS: Address = Address([
    0x8b, 0x93, 0xa3, 0xee, 0xf0, 0x23, 0x09, 0x0f, 0x92, 0x72, 0x90, 0xdb, 0x14, 0x11, 0xb3, 0xbe,
    0x2d, 0x68, 0x2d, 0x52,
]);
pub const VALIDATOR_STAKER_3_ADDRESS: Address = Address([
    0xf3, 0x41, 0x5a, 0x53, 0x8c, 0xee, 0xea, 0xe3, 0x0a, 0xa1, 0xbc, 0x11, 0x75, 0x7c, 0x7b, 0x5b,
    0x11, 0x2b, 0x86, 0x4a,
]);
pub const VALIDATOR_STAKER_4_ADDRESS: Address = Address([
    0x1b, 0x1c, 0x2e, 0xc4, 0x7d, 0xc0, 0x5d, 0xaa, 0x43, 0x6b, 0x15, 0x15, 0x19, 0xb3, 0x32, 0xe2,
    0x6f, 0x26, 0x37, 0xe3,
]);

/// Per-staker genesis funding: 40,000,000 SALT. Scaled 1000× with the 1T-supply
/// reroll (2026-09). The 32k minStake threshold is unchanged, so this is now
/// generous headroom over the bond rather than a tight 40k-over-32k margin.
pub const VALIDATOR_STAKER_GENESIS_SALT: u64 = 40_000_000;

fn account(address: Address, balance_latt: u64) -> GenesisAccount {
    GenesisAccount {
        address,
        balance: latt_to_wei(balance_latt),
        nonce: 0,
        code: None,
        storage: vec![],
    }
}

/// Canonical address of Arachnid's deterministic CREATE2 deployer (EIP-2470).
///
/// Every modern Ethereum testnet (Holesky, Sepolia, …) ships this address
/// with the same 69-byte runtime so deployment tooling that depends on
/// CREATE2-at-a-known-address — including the eth-infinitism ERC-4337
/// bundler — can find it. The bundler's boot path:
///
///   1. checks `eth_getCode(ARACHNID_DEPLOYER_ADDRESS)`
///   2. if empty, broadcasts a pre-EIP-155 Nick's-method tx that deploys
///      the contract at this exact address
///
/// Citrate strictly enforces `chain_id` on every signed tx, which rejects
/// the pre-EIP-155 Nick's tx — so the bundler restart-loops forever. The
/// canonical mitigation, used by every chain that hosts ERC-4337, is to
/// stamp the deployer's runtime into genesis at this address. After that
/// the bundler sees "already deployed" and proceeds.
///
/// Source of the bytecode: https://github.com/Arachnid/deterministic-deployment-proxy
pub const ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS: Address = Address([
    0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f, 0xbf, 0x26,
    0xc0, 0xb4, 0x95, 0x6c,
]);

/// 69-byte deployed runtime of {@link ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS}.
///
/// The literal bytes Arachnid's deterministic-deployment-proxy compiles to —
/// the same payload every other chain stamps at the canonical address. Do NOT
/// modify; the bundler's boot check compares against this exact runtime.
pub const ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE: &[u8] = &[
    // 7f               PUSH32                                                 (1 byte)
    0x7f,
    // ff..ff e0        immediate: 31 × 0xff then 0xe0                          (32 bytes)
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff,
    0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xff, 0xe0,
    // 36 01 60 00 81 60 20 82 37 80 35 82 82 34 f5  — the CREATE2 prologue     (15 bytes)
    0x36, 0x01, 0x60, 0x00, 0x81, 0x60, 0x20, 0x82, 0x37, 0x80, 0x35, 0x82, 0x82, 0x34, 0xf5,
    // 80 15 15 60 39 57 81 82 fd 5b 80 82 52 50 50 50  — branch + epilogue    (16 bytes)
    0x80, 0x15, 0x15, 0x60, 0x39, 0x57, 0x81, 0x82, 0xfd, 0x5b, 0x80, 0x82, 0x52, 0x50, 0x50, 0x50,
    // 60 14 60 0c f3  — RETURN(0x0c, 0x14)                                    (5 bytes)
    0x60, 0x14, 0x60, 0x0c, 0xf3,
    // total 1 + 32 + 15 + 16 + 5 = 69 bytes
];

/// Genesis account that pre-deploys the Arachnid deterministic CREATE2
/// deployer at its canonical address. Used by every chain preset so the
/// ERC-4337 bundler boots regardless of which genesis profile is selected.
fn arachnid_deterministic_deployer_account() -> GenesisAccount {
    GenesisAccount {
        address: ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS,
        balance: U256::zero(),
        // Nonce 1 marks the account as a contract per EIP-161 semantics.
        // The real on-chain history is "0xMike deployed it once at nonce 0
        // of the canonical pre-EIP-155 tx" — nonce 1 is post-deploy.
        nonce: 1,
        code: Some(ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE.to_vec()),
        storage: vec![],
    }
}

fn create_embedded_bge_m3() -> EmbeddedModel {
    // Post-WP-B (2026-04-21): the genesis block carries only a SHA-256
    // commitment to the off-chain weights, not the weights themselves.
    //
    // Rationale — see .audit/2026-04-21-repo-walkthrough/
    //             02_GENESIS_AND_EMBEDDED_MODELS.md for the footgun
    // analysis. The pre-WP-B design committed `weights: Vec<u8>` to
    // artifact_root, which allowed multi-gigabyte genesis blocks by
    // construction. Option 1 (Saul-approved 2026-04-21) replaces the
    // field with `weights_sha256: Hash`.
    //
    // The commitment below is the SHA-256 of the canonical BGE-M3 GGUF
    // content addressed by the project's model resolver. For the initial
    // genesis we commit to a well-known zero hash (no actual BGE-M3
    // weights shipped at this sprint); the real commitment is populated
    // when the off-chain distribution path is wired (deferred to the
    // pre-mainnet integration WP).
    //
    // Determinism property: this function is deterministic — same code
    // produces the same commitment across nodes. Verified by
    // `test_canonical_genesis_block_hash_deterministic`.

    EmbeddedModel {
        model_id: ConsensusModelId::from_name("bge-m3"),
        model_type: ModelType::Embeddings,
        // Placeholder commitment: all-zero hash. When the distribution
        // layer ships, replace with Sha256(gguf_bytes) of the canonical
        // BGE-M3 artifact. Nodes fetching the off-chain bytes compare
        // against this commitment and reject on mismatch.
        weights_sha256: Hash::default(),
        metadata: ConsensusModelMetadata {
            name: "BGE-M3 Embeddings".to_string(),
            version: "1.0.0".to_string(),
            context_length: 8192,
            embedding_dim: Some(1024),
            license: "MIT".to_string(),
            framework: Some("GGUF".to_string()),
        },
    }
}

fn create_required_mistral_7b() -> RequiredModel {
    let sha256_bytes: [u8; 32] = [
        0x12, 0x70, 0xd2, 0x2c, 0x0f, 0xbb, 0x3d, 0x09, 0x2f, 0xb7, 0x25, 0xd4, 0xd9, 0x6c, 0x45,
        0x7b, 0x7b, 0x68, 0x7a, 0x5f, 0x5a, 0x71, 0x5a, 0xbe, 0x1e, 0x81, 0x8d, 0xa3, 0x03, 0xe5,
        0x62, 0xb6,
    ];

    RequiredModel::new(
        ConsensusModelId::from_name("mistral-7b-instruct-v0.3"),
        "QmUsYyxg71bV8USRQ6Ccm3SdMqeWgEEVnCYkgNDaxvBTZB".to_string(),
        Hash::new(sha256_bytes),
        4_367_438_912,
        1_000_000_000_000_000_000_000,
    )
}

/// Genesis account configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisAccount {
    pub address: Address,
    pub balance: U256,
    pub nonce: u64,
    pub code: Option<Vec<u8>>,
    /// Contract storage at genesis, as (32-byte slot, 32-byte value) pairs. Zero
    /// values are not stored. Empty for every account except those taken from a
    /// ceremony state dump (the `r1006` profile).
    #[serde(default)]
    pub storage: Vec<([u8; 32], [u8; 32])>,
}

/// Genesis configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct GenesisConfig {
    /// Chain ID
    pub chain_id: u64,

    /// Initial accounts
    pub accounts: Vec<GenesisAccount>,

    /// Treasury address
    pub treasury_address: Address,

    /// Team addresses and allocations
    pub team_allocations: HashMap<Address, U256>,

    /// Ecosystem fund address
    pub ecosystem_fund: Address,

    /// Mining rewards pool (not pre-allocated, minted as needed)
    pub mining_pool_max: U256,
}

impl Default for GenesisConfig {
    fn default() -> Self {
        // Default addresses for testnet
        let treasury = TESTNET_TREASURY_ADDRESS;
        let ecosystem = TESTNET_ECOSYSTEM_ADDRESS;
        let faucet = FAUCET_SIGNER_ADDRESS;

        // Test accounts with initial balances
        let test_accounts = vec![
            // Faucet account (10 million SALT for testnet distribution)
            account(faucet, 10_000_000),
            // Treasury (100 million SALT)
            account(treasury, 100_000_000),
            // Ecosystem fund (250 million SALT)
            account(ecosystem, 250_000_000),
            // Test account 1
            account(Address([0x01; 20]), 1_000),
            // Test account 2
            account(Address([0x02; 20]), 1_000),
            // Hardhat / Foundry default deployer for local dev flows
            account(HARDHAT_DEFAULT_ADDRESS, 10_000),
            // Secondary and tertiary Hardhat accounts for SDK / wallet integration tests
            account(HARDHAT_SECONDARY_ADDRESS, 10_000),
            account(HARDHAT_TERTIARY_ADDRESS, 10_000),
            // Arachnid deterministic CREATE2 deployer — required for the
            // ERC-4337 bundler to boot (see helper docstring).
            arachnid_deterministic_deployer_account(),
        ];

        Self {
            // A devnet: the TOK1B chain id builds only the TOK1B genesis (crosswalk X19).
            chain_id: DEVNET_CHAIN_ID,
            accounts: test_accounts,
            treasury_address: treasury,
            team_allocations: HashMap::new(), // No team allocations for testnet
            ecosystem_fund: ecosystem,
            mining_pool_max: latt_to_wei(500_000_000), // 500M SALT for mining
        }
    }
}

impl GenesisConfig {
    /// The legacy `mainnet` profile: refused by a build with the TOK1B cap (crosswalk X19,
    /// chain#541 review), like r1006 and r1007; the layout stays readable through
    /// [`Self::mainnet_layout`] (the RELEASE_GENESIS reproduction test).
    pub fn mainnet() -> Result<Self, GenesisError> {
        if let Some(why) = retired_profile("mainnet") {
            return Err(GenesisError::Retired(why));
        }
        Ok(Self::mainnet_layout())
    }

    /// The legacy mainnet layout (key-held treasury and ecosystem buckets), as a record.
    pub fn mainnet_layout() -> Self {
        // 0x1111…1111 / 0x2222…2222 written as the byte arrays they parse to: no
        // runtime parse, so no panic path (PANIC-S1). Pinned by test_mainnet_config.
        let treasury = Address([0x11; 20]);
        let ecosystem = Address([0x22; 20]);

        // Team allocations (15% = 150M SALT, vested over 4 years)
        let team_allocations = HashMap::new();
        // Add team member addresses and allocations here

        Self {
            chain_id: 1, // Mainnet
            accounts: vec![
                // Treasury
                GenesisAccount {
                    address: treasury,
                    balance: latt_to_wei(100_000_000),
                    nonce: 0,
                    code: None,
                    storage: vec![],
                },
                // Ecosystem fund
                GenesisAccount {
                    address: ecosystem,
                    balance: latt_to_wei(250_000_000),
                    nonce: 0,
                    code: None,
                    storage: vec![],
                },
                // Arachnid deterministic CREATE2 deployer — required for the
                // ERC-4337 bundler to boot on mainnet.
                arachnid_deterministic_deployer_account(),
            ],
            treasury_address: treasury,
            team_allocations,
            ecosystem_fund: ecosystem,
            mining_pool_max: latt_to_wei(500_000_000),
        }
    }

    /// Create testnet beta genesis configuration (chain_id = 40204).
    /// Used for the closed beta testnet with peer whitelist + API key gating.
    pub fn testnet_beta() -> Self {
        // Re-genesis 2026-04-01: Clean start with real wallet addresses.
        // Keys stored in .env.testnet (NOT committed to repo).
        // 1T-supply reroll (2026-09): every allocation below scaled 1000×,
        // preserving the original distribution proportions. Total: 1T SALT.
        Self {
            chain_id: 40204,
            accounts: vec![
                // Treasury — main supply, funds future allocations (500B SALT)
                account(TESTNET_TREASURY_ADDRESS, 500_000_000_000),
                // Reserve — legacy faucet wallet, retained as a reserve (50B SALT).
                // The LIVE faucet service does NOT sign with this address; it
                // derives its signer deterministically (see the faucet signing
                // key below). Matches DEPLOYED_ADDRESSES.md ("Reserve").
                account(TESTNET_FAUCET_ADDRESS, 50_000_000_000),
                // Deployer — deploys all smart contracts (10B SALT)
                account(TESTNET_DEPLOYER_ADDRESS, 10_000_000_000),
                // Team/Dev — development and testing (10B SALT)
                account(TESTNET_TEAM_ADDRESS, 10_000_000_000),
                // Validator — block production and staking (5B SALT)
                account(TESTNET_VALIDATOR_ADDRESS, 5_000_000_000),
                // Faucet signing key — the fresh DGX faucet-signer the live service
                // loads from FAUCET_PRIVATE_KEY (faucet/src/main.rs). Rotated off the
                // old publicly-derivable keccak256("citrate-faucet-testnet-v1") key.
                // RELEASE R1 / OPS_DGX_HANDOFF D-2: fold the pre-fund into genesis
                // so a re-roll no longer needs a manual `cast send` to top it up.
                // (10B SALT — 1000×-scaled with the 1T reroll.)
                account(FAUCET_SIGNER_ADDRESS, 10_000_000_000),
                // VALIDATOR-S1 (WS-5): 4 dedicated validator-staker EOAs, one per
                // fleet node, each pre-funded with 40,000 SALT (>= 32k minStake +
                // gas) so the registration ceremony can bond them before S(1)=800.
                // Deterministic, owner-regenerable keys — see the address consts.
                account(VALIDATOR_STAKER_1_ADDRESS, VALIDATOR_STAKER_GENESIS_SALT),
                account(VALIDATOR_STAKER_2_ADDRESS, VALIDATOR_STAKER_GENESIS_SALT),
                account(VALIDATOR_STAKER_3_ADDRESS, VALIDATOR_STAKER_GENESIS_SALT),
                account(VALIDATOR_STAKER_4_ADDRESS, VALIDATOR_STAKER_GENESIS_SALT),
                // Arachnid deterministic CREATE2 deployer — required for
                // the ERC-4337 bundler to boot (EW-S1 unblocker).
                arachnid_deterministic_deployer_account(),
            ],
            treasury_address: TESTNET_TREASURY_ADDRESS,
            team_allocations: HashMap::new(),
            ecosystem_fund: TESTNET_TREASURY_ADDRESS, // Treasury doubles as ecosystem fund
            // 585.16B pre-allocated (585B + 4×40M validator stakers) + 414.84B mining
            // = the 1T supply cap. The staker pre-fund (160M) comes out of the mining
            // pool, exactly as the faucet-signer pre-fund does. (1000×-scaled.)
            mining_pool_max: latt_to_wei(414_840_000_000),
        }
    }

    /// Create team testnet genesis configuration (a devnet chain id, [`DEVNET_CHAIN_ID`]:
    /// the TOK1B chain id builds only the TOK1B genesis, crosswalk X19).
    ///
    /// Pre-funds 10 team validator addresses with 100,000 SALT each for staking
    /// and operations, plus a faucet (10M SALT) and treasury (100M SALT).
    ///
    /// Validator addresses use a deterministic derivation: `0xVV00...00` where VV
    /// ranges from 0x01 to 0x0A. Team members should replace these with their
    /// actual validator addresses before a coordinated genesis.
    pub fn team_testnet_genesis() -> Self {
        let treasury = TESTNET_TREASURY_ADDRESS;
        let ecosystem = TESTNET_ECOSYSTEM_ADDRESS;
        let faucet = LEGACY_FAUCET_PLACEHOLDER_ADDRESS;

        let mut accounts = vec![
            // Faucet account (10M SALT for testnet distribution via faucet service)
            GenesisAccount {
                address: faucet,
                balance: latt_to_wei(10_000_000),
                nonce: 0,
                code: None,
                storage: vec![],
            },
            // Treasury (100M SALT for governance and ecosystem development)
            GenesisAccount {
                address: treasury,
                balance: latt_to_wei(100_000_000),
                nonce: 0,
                code: None,
                storage: vec![],
            },
            // Ecosystem fund (50M SALT — reduced vs beta since validators get direct funding)
            GenesisAccount {
                address: ecosystem,
                balance: latt_to_wei(50_000_000),
                nonce: 0,
                code: None,
                storage: vec![],
            },
        ];

        // Pre-fund 10 team validator addresses at 100,000 SALT each.
        for i in 1u8..=10 {
            let mut addr = [0u8; 20];
            addr[0] = i;
            accounts.push(GenesisAccount {
                address: Address(addr),
                balance: latt_to_wei(100_000),
                nonce: 0,
                code: None,
                storage: vec![],
            });
        }

        // Dev deployer account (Foundry default key: 0x0123456789abcdef...)
        // Address: 0xFCAd0B19bB29D4674531d6f115237E16AfCE377c
        // Pre-funded with 1M SALT for contract deployment on testnet.
        accounts.push(GenesisAccount {
            address: FOUNDRY_RECOVERED_DEPLOYER_ADDRESS,
            balance: latt_to_wei(1_000_000),
            nonce: 0,
            code: None,
            storage: vec![],
        });

        // Larry's deployer wallet (0x9f5B156C53305D4b20c94ca08E3219D1C0e7401a)
        // Pre-funded with 5M SALT for contract deployment and testing.
        accounts.push(GenesisAccount {
            address: SAUL_DEPLOYER_ADDRESS,
            balance: latt_to_wei(5_000_000),
            nonce: 0,
            code: None,
            storage: vec![],
        });

        // Faucet signing key account (fresh DGX key, FAUCET_PRIVATE_KEY).
        // Rotated off the old deterministic "citrate-faucet-testnet-v1" key. Pre-funded 10M SALT.
        accounts.push(GenesisAccount {
            address: FAUCET_SIGNER_ADDRESS,
            balance: latt_to_wei(10_000_000),
            nonce: 0,
            code: None,
            storage: vec![],
        });

        // Arachnid deterministic CREATE2 deployer — required for the
        // ERC-4337 bundler to boot. See helper docstring.
        accounts.push(arachnid_deterministic_deployer_account());

        Self {
            chain_id: DEVNET_CHAIN_ID,
            accounts,
            treasury_address: treasury,
            team_allocations: HashMap::new(),
            ecosystem_fund: ecosystem,
            mining_pool_max: latt_to_wei(500_000_000),
        }
    }

    /// Get total pre-allocated supply, or `None` if the sum overflows U256
    /// (PANIC-S1 D3: such a config is rejected by `validate`, never saturated).
    pub fn total_preallocation(&self) -> Option<U256> {
        self.accounts
            .iter()
            .map(|a| a.balance)
            .chain(self.team_allocations.values().copied())
            .try_fold(U256::zero(), |acc, b| acc.checked_add(b))
    }

    /// Validate genesis configuration against the compiled cap ([`crate::TOTAL_SUPPLY`]).
    pub fn validate(&self) -> Result<(), GenesisError> {
        self.validate_with_cap(crate::TOTAL_SUPPLY)
    }

    /// Validate against the supply cap `cap_salt` (whole SALT). Only the prior (1T-era)
    /// layouts use another cap than the compiled one ([`R1T_SUPPLY_SALT`]); a node builds
    /// block 0 only through [`initialize_shared_genesis_state`], which uses [`Self::validate`].
    pub fn validate_with_cap(&self, cap_salt: u128) -> Result<(), GenesisError> {
        // Check total allocation doesn't exceed supply
        let total_supply = U256::from(cap_salt)
            .checked_mul(crate::wei_per_salt())
            .ok_or(GenesisError::ExceedsSupply)?;
        // Overflow anywhere in the sum is, by definition, more than the supply cap.
        let allocated = self
            .total_preallocation()
            .and_then(|p| p.checked_add(self.mining_pool_max))
            .ok_or(GenesisError::ExceedsSupply)?;
        if allocated > total_supply {
            return Err(GenesisError::ExceedsSupply);
        }

        // Check for duplicate addresses
        let mut addresses = std::collections::HashSet::new();
        for account in &self.accounts {
            if !addresses.insert(account.address) {
                return Err(GenesisError::DuplicateAddress(account.address));
            }
        }

        Ok(())
    }
}

#[derive(Debug, thiserror::Error)]
pub enum GenesisError {
    #[error("Total allocation exceeds maximum supply")]
    ExceedsSupply,

    #[error("Duplicate address in genesis: {0:?}")]
    DuplicateAddress(Address),

    #[error("Invalid configuration: {0}")]
    Invalid(String),

    #[error("Retired genesis profile: {0}")]
    Retired(&'static str),
}

/// The supply cap (whole SALT) the 1T-era 40204 profiles were laid out for: testnet_beta
/// (r1005), r1006 and r1007 all allocate against it.
pub const R1T_SUPPLY_SALT: u128 = 1_000_000_000_000;

/// The profiles a build with the TOK1B cap refuses on every chain id, and why (crosswalk
/// X4/X19): the 1T-era profiles, and the legacy `mainnet` layout the TOK1B distribution
/// supersedes.
pub const RETIRED_PROFILES: [(&str, &str); 4] = [
    (
        "testnet_beta",
        "testnet_beta (r1005) allocates 1T SALT; this build carries the TOK1B 1B SALT cap \
         (economics/salt-economics.toml) and runs only the TOK1B genesis",
    ),
    (
        "r1006",
        "r1006 allocates 1T SALT; this build carries the TOK1B 1B SALT cap \
         (economics/salt-economics.toml) and runs only the TOK1B genesis",
    ),
    (
        "r1007",
        "r1007 is the 1T SALT rehearsal genesis; this build carries the TOK1B 1B SALT cap \
         (economics/salt-economics.toml) and runs only the TOK1B genesis",
    ),
    (
        "mainnet",
        "mainnet is the legacy layout (key-held treasury and ecosystem buckets), superseded \
         by the TOK1B distribution; this build runs only the TOK1B genesis",
    ),
];

/// Why this build refuses the genesis profile `name` on every chain id, or `None`. A
/// retired profile is refused whenever the compiled cap is not the 1T the 1T-era profiles
/// were laid out for, so a node never runs r1007's state under the 1B cap (the cap is also
/// `TokenConfig`'s runtime supply).
pub fn retired_profile(name: &str) -> Option<&'static str> {
    if crate::TOTAL_SUPPLY == R1T_SUPPLY_SALT {
        return None;
    }
    RETIRED_PROFILES
        .iter()
        .find(|(n, _)| *n == name)
        .map(|(_, why)| *why)
}

/// Chain id of local dev chains (the node's `DEV_CHAIN_ID`, `devnet.toml`). Never a release
/// network's id.
pub const DEVNET_CHAIN_ID: u64 = 1337;

/// Why this build refuses to build the genesis profile `profile` (`None`: the chain-id
/// default) for a node on `chain_id`, or `None` when it may build it (crosswalk X4/X19,
/// lead decision 2026-11-30 on chain#541). A retired profile is refused on every chain id.
/// On the TOK1B chain id ([`crate::generated::GENESIS_CHAIN_ID`]) only the TOK1B profile
/// ([`crate::tok1b::PROFILE`]) may build, so one release has exactly one buildable block 0
/// on that chain id; `default` and `team_testnet` run on a devnet chain id
/// ([`DEVNET_CHAIN_ID`]).
pub fn profile_refusal(chain_id: u64, profile: Option<&str>) -> Option<String> {
    if crate::TOTAL_SUPPLY == R1T_SUPPLY_SALT {
        return None;
    }
    if let Some(why) = profile.and_then(retired_profile) {
        return Some(why.to_string());
    }
    let tok1b_chain = u128::from(chain_id) == crate::generated::GENESIS_CHAIN_ID;
    if tok1b_chain && profile != Some(crate::tok1b::PROFILE) {
        return Some(format!(
            "chain {chain_id} is the TOK1B network: this build builds only the `{}` genesis \
             profile on it (got {profile:?}); default and team_testnet run on a devnet chain \
             id such as {DEVNET_CHAIN_ID}",
            crate::tok1b::PROFILE
        ));
    }
    None
}

// Helper function to create Address from hex string (test-only since PANIC-S1:
// mainnet() now writes its constants as byte arrays).
#[cfg(test)]
fn address_from_hex(hex: &str) -> Result<Address, hex::FromHexError> {
    let bytes = hex::decode(hex.trim_start_matches("0x"))?;
    if bytes.len() != 20 {
        return Err(hex::FromHexError::InvalidStringLength);
    }
    let mut addr = [0u8; 20];
    addr.copy_from_slice(&bytes);
    Ok(Address(addr))
}

// ============================================================================
// Shared genesis state initialization (WP-1.1 of Sprint FULL-NODE-SYNC)
//
// This function is the SINGLE SOURCE OF TRUTH for genesis state initialization.
// Both the standalone node (node/src/genesis.rs) and the GUI embedded node
// (gui/src-tauri/src/node/mod.rs) MUST call this function to ensure identical
// genesis block hashes across all nodes.
//
// Invariant (from GenesisSafetyAcrossNodes.tla):
//   DeterministicGenesis: same config → same initialized accounts → same state root → same hash
//
// Note: the executor's model registry is initialized here for runtime parity, but it is
// not currently folded into the account/storage trie state root. The embedded genesis
// model still matters for block determinism through the block artifact data.
// ============================================================================

use citrate_execution::executor::Executor;
use std::sync::Arc;

/// Genesis model ONNX bytes (147 bytes, deterministic hash).
/// Both standalone and GUI nodes use this exact file.
const GENESIS_MODEL_ONNX: &[u8] = include_bytes!("../assets/genesis_model.onnx");

/// Canonical genesis timestamp (2026-01-01T00:00:00Z).
pub const CANONICAL_GENESIS_TIMESTAMP: u64 = 1_767_225_600;

/// Build the canonical genesis block contents shared by standalone and GUI nodes.
///
/// The block hash itself is left unhashed so callers can set the state root first.
pub fn create_canonical_genesis_block(timestamp: u64) -> Block {
    let zero = Hash::default();

    let header = BlockHeader {
        version: 1,
        block_hash: zero,
        selected_parent_hash: zero,
        merge_parent_hashes: vec![],
        timestamp,
        height: 0,
        blue_score: 0,
        blue_work: 0,
        pruning_point: zero,
        proposer_pubkey: PublicKey::new([0u8; 32]),
        // VRF-PROOF-SOURCE: none. Genesis has no proposer and is never VRF-verified.
        vrf_reveal: VrfProof {
            proof: vec![],
            output: Hash::default(),
        },
        base_fee_per_gas: 1_000_000_000,
        gas_used: 0,
        gas_limit: 30_000_000,
        coinbase: [0u8; 20],
    };

    BlockBuilder::new()
        .header(header)
        .embedded_models(vec![create_embedded_bge_m3()])
        .required_pins(vec![create_required_mistral_7b()])
        .build_unhashed()
}

/// Calculate the canonical genesis/full block hash used by both standalone and GUI nodes.
/// One definition: [`Block::canonical_genesis_hash`], which the consensus genesis
/// exemption checks against.
pub fn calculate_canonical_block_hash(block: &Block) -> Hash {
    block.canonical_genesis_hash()
}

/// Initialize genesis state in the executor's state DB.
///
/// This function:
/// 1. Sets balances/nonces for all accounts in the config
/// 2. Registers the genesis AI model (deterministic hash from ONNX bytes)
/// 3. Commits the state DB
/// 4. Returns the state root hash
///
/// The returned state root is used to compute the genesis block hash.
/// All nodes MUST call this function to produce matching genesis blocks.
///
/// PANIC-S1: an invalid config is returned as an error (the node refuses to start
/// with a clean message) instead of panicking.
pub fn initialize_shared_genesis_state(
    executor: &Arc<Executor>,
    config: &GenesisConfig,
) -> Result<[u8; 32], GenesisError> {
    config.validate()?;
    // chain#541 review (TOK-REV-6): every caller of this one function (node, GUI, light
    // node) is refused a block 0 on the TOK1B chain id that is not the generated TOK1B
    // distribution (crosswalk X19); the node's profile switch refuses it earlier too.
    if crate::TOTAL_SUPPLY != R1T_SUPPLY_SALT
        && u128::from(config.chain_id) == crate::generated::GENESIS_CHAIN_ID
        && !crate::tok1b::is_generated_distribution(config)
    {
        return Err(GenesisError::Retired(
            "on the TOK1B chain id the shared genesis function builds only the generated TOK1B \
             distribution (citrate_economics::tok1b::config_from_alloc)",
        ));
    }
    seed_genesis_state(executor, config)
}

/// TEST-ONLY fixture (chain#541 review, finding 3): seeds a PRIOR (1T-era) 40204 layout
/// exactly as the shared genesis function seeded it before the TOK1B cap, so the pinned
/// prior genesis hashes (`R1006_GENESIS`, `R1007_GENESIS`, r1005's `RELEASE_GENESIS` row)
/// stay tied to the layouts the TOK1B builder and the N1-7 nonce floor read. Compiled only
/// into this crate's own unit tests (`#[cfg(test)]`), never into a node build, which builds
/// block 0 only through [`initialize_shared_genesis_state`] (the compiled cap).
#[cfg(test)]
pub(crate) fn initialize_prior_genesis_state(
    executor: &Arc<Executor>,
    config: &GenesisConfig,
) -> Result<[u8; 32], GenesisError> {
    config.validate_with_cap(R1T_SUPPLY_SALT)?;
    seed_genesis_state(executor, config)
}

/// The shared seeding step after validation: the r1007 MPT-rule guard, the accounts, the
/// genesis model, the state root.
fn seed_genesis_state(
    executor: &Arc<Executor>,
    config: &GenesisConfig,
) -> Result<[u8; 32], GenesisError> {
    // r1007 (S3-6, CV-14): block 0 is rooted under the MPT state root rule. A caller that
    // has not published the rule from 0 (a GUI or light node building the profile
    // directly) would build a different block 0 under the legacy root, so it is refused.
    // Data source: the process-wide activation height `citrate_execution::mpt_state_root`.
    if crate::r1007::is_r1007_config(config)
        && citrate_execution::mpt_state_root::mpt_state_root_height() != Some(0)
    {
        return Err(GenesisError::Invalid(format!(
            "the r1007 genesis is rooted under the MPT state root rule from block 0, but this \
             process has it {}. Publish it before building the genesis \
             (citrate_execution::mpt_state_root::init_for_genesis(40204, \
             Some(&R1007_GENESIS), None), or the node's genesis build)",
            match citrate_execution::mpt_state_root::mpt_state_root_height() {
                Some(h) => format!("from height {h}"),
                None => "unset".to_string(),
            }
        )));
    }

    // TOK1B (STATE-ROOT RULE, crate::tok1b module docs): block 0 is rooted under the MPT
    // state root rule from 0, the rule the node runs for every block after it on this
    // genesis. Building it under any other schedule is refused, as for r1007.
    if crate::tok1b::is_tok1b_config(config)
        && citrate_execution::mpt_state_root::mpt_state_root_height() != Some(0)
    {
        return Err(GenesisError::Invalid(format!(
            "the TOK1B genesis is rooted under the MPT state root rule from block 0, but this \
             process has it {}. Publish it before building the genesis \
             (citrate_execution::mpt_state_root::set_mpt_state_root_height(Some(0)) in the \
             ceremony tool, or the node's genesis-keyed table once N1-4 adds the TOK1B row)",
            match citrate_execution::mpt_state_root::mpt_state_root_height() {
                Some(h) => format!("from height {h}"),
                None => "unset".to_string(),
            }
        )));
    }

    // 1. Initialize genesis accounts
    for account in &config.accounts {
        executor.set_balance(&account.address, account.balance);
        if account.nonce > 0 {
            executor.set_nonce(&account.address, account.nonce);
        }
        if let Some(code) = &account.code {
            executor.set_code(&account.address, code.clone());
        }
        for (slot, value) in &account.storage {
            executor.set_genesis_storage(&account.address, *slot, *value);
        }
        tracing::info!(
            "Genesis account 0x{}: {} SALT",
            hex::encode(account.address.0),
            account
                .balance
                .checked_div(crate::wei_per_salt())
                .unwrap_or_default()
        );
    }

    // 2. Register genesis AI model (deterministic — same ONNX bytes on all nodes)
    executor.register_genesis_model_from_bytes(
        GENESIS_MODEL_ONNX,
        "Genesis BERT Tiny",
        CANONICAL_GENESIS_TIMESTAMP,
    );

    // 3. Commit state DB and return state root
    let state_root = executor.state_db().commit();
    let root_bytes: [u8; 32] = *state_root.as_bytes();

    tracing::info!("Genesis state root: 0x{}", hex::encode(&root_bytes[..8]));

    Ok(root_bytes)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_genesis_config_validation() {
        let config = GenesisConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_total_preallocation() {
        let config = GenesisConfig::default();
        let total = config.total_preallocation().expect("no overflow");

        // 10M faucet + 100M treasury + 250M ecosystem + 2K test accounts + 30K hardhat accounts
        let expected = latt_to_wei(360_032_000);
        assert_eq!(total, expected);
    }

    #[test]
    fn test_default_genesis_funds_sdk_test_accounts() {
        let config = GenesisConfig::default();

        for address in [
            HARDHAT_DEFAULT_ADDRESS,
            HARDHAT_SECONDARY_ADDRESS,
            HARDHAT_TERTIARY_ADDRESS,
        ] {
            let account = config
                .accounts
                .iter()
                .find(|account| account.address == address)
                .expect("default genesis must fund SDK test account");

            assert_eq!(account.balance, latt_to_wei(10_000));
        }
    }

    /// Crosswalk X4/X19 (lead decision 2026-11-30 on chain#541, TOK-REV-5 finding 1): on
    /// the TOK1B chain id this build builds the `tok1b` profile and nothing else, so one
    /// release has exactly one buildable 40204 block 0. The legacy `mainnet` layout and the
    /// 1T-era profiles are refused on every chain id; `default` and `team_testnet` (and the
    /// chain-id default) build on a devnet chain id only.
    #[test]
    fn only_the_tok1b_profile_may_build_on_the_tok1b_chain_id() {
        let tok1b_chain =
            u64::try_from(crate::generated::GENESIS_CHAIN_ID).expect("chain id fits u64");
        for p in [
            None,
            Some("default"),
            Some("team_testnet"),
            Some("mainnet"),
            Some("testnet_beta"),
            Some("r1006"),
            Some("r1007"),
        ] {
            let why = profile_refusal(tok1b_chain, p)
                .unwrap_or_else(|| panic!("{p:?} must be refused on {tok1b_chain}"));
            assert!(why.contains("TOK1B"), "{p:?}: {why}");
        }
        assert_eq!(
            profile_refusal(tok1b_chain, Some(crate::tok1b::PROFILE)),
            None
        );
        for p in [None, Some("default"), Some("team_testnet")] {
            assert_eq!(profile_refusal(DEVNET_CHAIN_ID, p), None, "{p:?}");
        }
        for p in ["mainnet", "testnet_beta", "r1006", "r1007"] {
            assert!(
                profile_refusal(DEVNET_CHAIN_ID, Some(p)).is_some(),
                "{p} must be refused on every chain id"
            );
            assert!(retired_profile(p).is_some(), "{p}");
        }
    }

    /// The dev profiles carry the devnet chain id, never the TOK1B one (X19).
    #[test]
    fn dev_profiles_carry_the_devnet_chain_id() {
        assert_ne!(
            u128::from(DEVNET_CHAIN_ID),
            crate::generated::GENESIS_CHAIN_ID
        );
        assert_eq!(GenesisConfig::default().chain_id, DEVNET_CHAIN_ID);
        assert_eq!(
            GenesisConfig::team_testnet_genesis().chain_id,
            DEVNET_CHAIN_ID
        );
    }

    /// The prior 40204 rows of `RELEASE_GENESIS` that are not ceremony geneses (r1005's
    /// testnet_beta, team_testnet, the legacy mainnet layout) are still reproduced from
    /// their layouts: testnet_beta through the TEST-ONLY prior fixture (it allocates 1T),
    /// team_testnet and mainnet through the shared genesis function (they fit 1B). The
    /// r1006 and r1007 rows are reproduced in their own modules.
    #[test]
    fn prior_release_genesis_rows_are_reproduced_from_their_layouts() {
        use citrate_consensus::hardening::RELEASE_GENESIS;
        let at = CANONICAL_GENESIS_TIMESTAMP;
        let beta = crate::r1006::prior_genesis_block_at(&GenesisConfig::testnet_beta(), at)
            .expect("prior fixture");
        assert_eq!(
            *beta.header.block_hash.as_bytes(),
            RELEASE_GENESIS[0].1,
            "r1005"
        );
        let shared = |cfg: &GenesisConfig| {
            *crate::r1006::genesis_block_at(cfg, at)
                .expect("builds under the 1B cap")
                .header
                .block_hash
                .as_bytes()
        };
        assert_eq!(
            shared(&GenesisConfig::team_testnet_genesis()),
            RELEASE_GENESIS[1].1,
            "team_testnet"
        );
        assert_eq!(
            shared(&GenesisConfig::mainnet_layout()),
            RELEASE_GENESIS[4].1,
            "legacy mainnet"
        );
    }

    /// chain#541 review (TOK-REV-6): the shared genesis function itself refuses a block 0 on
    /// the TOK1B chain id that is not the generated TOK1B distribution, whatever the caller.
    #[test]
    fn the_shared_function_refuses_a_non_tok1b_block_0_on_the_tok1b_chain_id() {
        use citrate_execution::state::state_db::StateDB;
        let tok1b_chain = u64::try_from(crate::generated::GENESIS_CHAIN_ID).expect("fits");
        for cfg in [
            GenesisConfig {
                chain_id: tok1b_chain,
                ..GenesisConfig::default()
            },
            GenesisConfig {
                chain_id: tok1b_chain,
                ..GenesisConfig::team_testnet_genesis()
            },
            GenesisConfig {
                chain_id: tok1b_chain,
                ..GenesisConfig::mainnet_layout()
            },
        ] {
            let ex = Arc::new(Executor::with_chain_id(
                Arc::new(StateDB::new()),
                tok1b_chain,
            ));
            assert!(matches!(
                initialize_shared_genesis_state(&ex, &cfg),
                Err(GenesisError::Retired(_))
            ));
            let first = cfg.accounts.first().expect("an account");
            assert!(ex.get_balance(&first.address).is_zero(), "nothing seeded");
        }
        // The same layouts on the devnet chain id still build.
        let ex = Arc::new(Executor::with_chain_id(
            Arc::new(StateDB::new()),
            DEVNET_CHAIN_ID,
        ));
        initialize_shared_genesis_state(&ex, &GenesisConfig::default()).expect("devnet builds");
    }

    #[test]
    fn test_mainnet_genesis_valid() {
        assert!(matches!(
            GenesisConfig::mainnet(),
            Err(GenesisError::Retired(_))
        ));
        let config = GenesisConfig::mainnet_layout();
        assert!(config.validate().is_ok());
        assert_eq!(config.chain_id, 1);
    }

    /// WP-B: every genesis preset MUST pre-deploy Arachnid's deterministic
    /// CREATE2 deployer at its canonical address with the canonical 69-byte
    /// runtime. Without it the ERC-4337 bundler restart-loops at boot (its
    /// pre-EIP-155 deploy tx is rejected by Citrate's strict chain_id gate).
    /// See {@link arachnid_deterministic_deployer_account} docstring.
    #[test]
    fn test_arachnid_deployer_predeployed_in_every_preset() {
        for (label, config) in [
            ("default", GenesisConfig::default()),
            ("mainnet", GenesisConfig::mainnet_layout()),
            ("testnet_beta", GenesisConfig::testnet_beta()),
            (
                "team_testnet_genesis",
                GenesisConfig::team_testnet_genesis(),
            ),
        ] {
            let arachnid = config
                .accounts
                .iter()
                .find(|a| a.address == ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS)
                .unwrap_or_else(|| panic!("{label} genesis missing Arachnid deployer"));
            assert_eq!(arachnid.balance, U256::zero(), "{label}: Arachnid balance");
            assert_eq!(arachnid.nonce, 1, "{label}: Arachnid nonce");
            let code = arachnid
                .code
                .as_ref()
                .unwrap_or_else(|| panic!("{label}: Arachnid has no code"));
            assert_eq!(
                code.as_slice(),
                ARACHNID_DETERMINISTIC_DEPLOYER_BYTECODE,
                "{label}: Arachnid runtime bytecode mismatch — \
                 every Citrate chain MUST stamp the exact canonical 69-byte \
                 deployed runtime so deployment tooling that depends on the \
                 well-known address (notably the eth-infinitism ERC-4337 \
                 bundler) finds the contract on boot"
            );
            assert_eq!(
                code.len(),
                69,
                "{label}: Arachnid runtime is exactly 69 bytes"
            );
        }
    }

    /// The Arachnid deployer's canonical address is a fixed point of
    /// every EVM chain that hosts CREATE2 tooling. Pin the address bytes
    /// to the literal so a typo in the hardcoded `Address([...])` never
    /// slips past review unnoticed.
    #[test]
    fn test_arachnid_deployer_address_is_canonical() {
        // 0x4e59b44847b379578588920cA78FbF26c0B4956C (case-insensitive).
        assert_eq!(
            ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS.0,
            [
                0x4e, 0x59, 0xb4, 0x48, 0x47, 0xb3, 0x79, 0x57, 0x85, 0x88, 0x92, 0x0c, 0xa7, 0x8f,
                0xbf, 0x26, 0xc0, 0xb4, 0x95, 0x6c,
            ]
        );
    }

    #[test]
    fn test_testnet_beta_genesis_valid() {
        // The r1005 layout is valid under the 1T cap it was laid out for, and refused
        // under the TOK1B cap (E0-5).
        let config = GenesisConfig::testnet_beta();
        assert!(config.validate_with_cap(R1T_SUPPLY_SALT).is_ok());
        assert!(matches!(
            config.validate(),
            Err(GenesisError::ExceedsSupply)
        ));
        assert!(retired_profile("testnet_beta").is_some());
        assert_eq!(config.chain_id, 40204);
        // 6 funded accounts (incl. the deterministic faucet signer) + 4 VALIDATOR-S1
        // stakers (WS-5) + the Arachnid deterministic CREATE2 deployer.
        assert_eq!(config.accounts.len(), 11);
    }

    /// VALIDATOR-S1 (WS-5) regression: testnet_beta() MUST pre-fund 4 DISTINCT
    /// validator-staker EOAs, each with >= the 32,000 SALT minStake so the
    /// registration ceremony can bond them before the epoch-1 snapshot S(1)=800.
    #[test]
    fn test_testnet_beta_funds_four_validator_stakers() {
        let config = GenesisConfig::testnet_beta();
        let stakers = [
            VALIDATOR_STAKER_1_ADDRESS,
            VALIDATOR_STAKER_2_ADDRESS,
            VALIDATOR_STAKER_3_ADDRESS,
            VALIDATOR_STAKER_4_ADDRESS,
        ];
        // Distinct addresses (one-staker-one-pubkey).
        let mut seen = std::collections::HashSet::new();
        for s in stakers {
            assert!(seen.insert(s), "validator stakers must be distinct");
        }
        // Each funded at 40,000 SALT (>= 32,000 minStake).
        for staker in stakers {
            let acct = config
                .accounts
                .iter()
                .find(|a| a.address == staker)
                .expect("testnet beta must fund every validator staker (WS-5)");
            assert_eq!(acct.balance, latt_to_wei(VALIDATOR_STAKER_GENESIS_SALT));
            assert!(
                acct.balance >= latt_to_wei(32_000),
                "staker must hold >= the 32k minStake"
            );
        }
    }

    #[test]
    fn test_testnet_beta_funds_faucet() {
        let config = GenesisConfig::testnet_beta();

        let faucet_account = config
            .accounts
            .iter()
            .find(|account| account.address == TESTNET_FAUCET_ADDRESS)
            .expect("testnet beta must fund faucet address");

        assert_eq!(faucet_account.balance, latt_to_wei(50_000_000_000));
    }

    /// RELEASE R1 / OPS_DGX_HANDOFF D-2 regression: testnet_beta() MUST pre-fund
    /// the faucet signer (FAUCET_SIGNER_ADDRESS — the fresh DGX key the live faucet
    /// service loads from FAUCET_PRIVATE_KEY). Before this
    /// fix the address had ZERO genesis balance and every re-roll required a
    /// manual `cast send` to top it up. The legacy `node` config's
    /// `initial_accounts` listed it but those are explicitly skipped — only this
    /// economics config funds accounts.
    #[test]
    fn test_testnet_beta_funds_deterministic_faucet_signer() {
        let config = GenesisConfig::testnet_beta();

        let faucet_signer = config
            .accounts
            .iter()
            .find(|account| account.address == FAUCET_SIGNER_ADDRESS)
            .expect("testnet beta must pre-fund the deterministic faucet signer (R1/D-2)");

        assert_eq!(faucet_signer.balance, latt_to_wei(10_000_000_000));
    }

    #[test]
    fn test_testnet_beta_total_preallocation() {
        let config = GenesisConfig::testnet_beta();
        let total = config.total_preallocation().expect("no overflow");

        // 500B treasury + 50B reserve + 10B deployer + 10B team + 5B validator
        // + 10B deterministic faucet signer (R1/D-2) + 4×40M VALIDATOR-S1 stakers
        // (WS-5, 160M) = 585.16B. (1000×-scaled with the 1T reroll.)
        let expected = latt_to_wei(585_160_000_000);
        assert_eq!(total, expected);
    }

    #[test]
    fn test_team_testnet_genesis_valid() {
        let config = GenesisConfig::team_testnet_genesis();
        assert!(config.validate().is_ok());
        assert_eq!(config.chain_id, DEVNET_CHAIN_ID);

        // 3 system + 10 validators + 1 dev deployer + 1 Larry deployer + 1 faucet
        // signing key + 1 Arachnid CREATE2 deployer = 17 total.
        assert_eq!(config.accounts.len(), 17);

        // Verify validator funding: accounts[3..13] are validators at 100,000 SALT each
        for account in &config.accounts[3..13] {
            assert_eq!(account.balance, latt_to_wei(100_000));
        }

        // Verify deployer accounts
        assert_eq!(config.accounts[13].balance, latt_to_wei(1_000_000)); // dev deployer
        assert_eq!(config.accounts[14].balance, latt_to_wei(5_000_000)); // Saul deployer

        // Verify system accounts
        assert_eq!(config.accounts[0].balance, latt_to_wei(10_000_000)); // faucet
        assert_eq!(config.accounts[1].balance, latt_to_wei(100_000_000)); // treasury
        assert_eq!(config.accounts[2].balance, latt_to_wei(50_000_000)); // ecosystem
    }

    #[test]
    fn test_team_testnet_genesis_no_duplicate_addresses() {
        let config = GenesisConfig::team_testnet_genesis();
        let mut addresses = std::collections::HashSet::new();
        for account in &config.accounts {
            assert!(
                addresses.insert(account.address),
                "Duplicate address found: {:?}",
                account.address
            );
        }
    }

    #[test]
    fn test_team_testnet_genesis_total_preallocation() {
        let config = GenesisConfig::team_testnet_genesis();
        let total = config.total_preallocation().expect("no overflow");
        // 10M faucet + 100M treasury + 50M ecosystem + 10*100K validators + 1M dev deployer + 5M Larry deployer + 10M faucet key = 177M SALT
        let expected = latt_to_wei(177_000_000);
        assert_eq!(total, expected);
    }

    #[test]
    fn test_exceeds_supply_rejected() {
        // Create a config that exceeds total supply
        let mut config = GenesisConfig::default();
        // Add an account with balance that pushes over the 1T total supply cap
        config.accounts.push(GenesisAccount {
            address: Address([0xAA; 20]),
            balance: latt_to_wei(999_999_999_999), // This + existing ~360M > 1T with mining_pool_max
            nonce: 0,
            code: None,
            storage: vec![],
        });
        assert!(matches!(
            config.validate(),
            Err(GenesisError::ExceedsSupply)
        ));
    }

    #[test]
    fn test_duplicate_address_rejected() {
        let mut config = GenesisConfig::default();
        // Add duplicate of an existing address
        let dup_addr = config.accounts[0].address;
        config.accounts.push(GenesisAccount {
            address: dup_addr,
            balance: U256::from(1),
            nonce: 0,
            code: None,
            storage: vec![],
        });
        assert!(matches!(
            config.validate(),
            Err(GenesisError::DuplicateAddress(_))
        ));
    }

    /// WP-1.3: Genesis state root determinism test.
    ///
    /// Proves the invariant from GenesisSafetyAcrossNodes.tla:
    ///   DeterministicGenesis: same config → same state root
    ///
    /// Two independent executor instances with the same genesis config
    /// MUST produce identical state roots.
    #[test]
    fn test_genesis_state_root_deterministic() {
        use citrate_execution::state::state_db::StateDB;

        let config = GenesisConfig::team_testnet_genesis();

        // Initialize two independent executors
        let state_db_1 = Arc::new(StateDB::new());
        let executor_1 = Arc::new(Executor::with_chain_id(state_db_1, config.chain_id));
        let root_1 = initialize_shared_genesis_state(&executor_1, &config).expect("valid genesis");

        let state_db_2 = Arc::new(StateDB::new());
        let executor_2 = Arc::new(Executor::with_chain_id(state_db_2, config.chain_id));
        let root_2 = initialize_shared_genesis_state(&executor_2, &config).expect("valid genesis");

        assert_eq!(
            root_1, root_2,
            "Two independent executors with the same config must produce identical state roots. \
             This is the DeterministicGenesis invariant from GenesisSafetyAcrossNodes.tla."
        );

        // State root must not be zero (genesis has real accounts)
        assert_ne!(
            root_1, [0u8; 32],
            "Genesis state root must not be zero — accounts and model should be initialized."
        );
    }

    /// Proves the current runtime behavior of shared genesis model registration.
    ///
    /// The shared initializer must deterministically populate the executor's model
    /// registry, but that registry is not currently part of the committed account trie.
    #[test]
    fn test_model_registration_populates_registry() {
        use citrate_execution::state::state_db::StateDB;

        let config = GenesisConfig::team_testnet_genesis();

        // With model registration (via shared function)
        let state_db_with = Arc::new(StateDB::new());
        let executor_with = Arc::new(Executor::with_chain_id(state_db_with, config.chain_id));
        let root_with =
            initialize_shared_genesis_state(&executor_with, &config).expect("valid genesis");

        // Without model registration (manual account init only). Mirrors
        // {@link initialize_shared_genesis_state} EXACTLY for the account
        // setup phase — balance, nonce, and code — so the only difference
        // between the two roots is whether model registration ran. Pre-WP-B
        // every genesis account had `code: None` so the original test set
        // only balance; the WP-B Arachnid pre-deploy has `code: Some(...)`,
        // and that has to be set here too or the precondition slips.
        let state_db_without = Arc::new(StateDB::new());
        let executor_without = Arc::new(Executor::with_chain_id(state_db_without, config.chain_id));
        for account in &config.accounts {
            executor_without.set_balance(&account.address, account.balance);
            if account.nonce > 0 {
                executor_without.set_nonce(&account.address, account.nonce);
            }
            if let Some(code) = &account.code {
                executor_without.set_code(&account.address, code.clone());
            }
        }
        // Deliberately skip model registration
        let root_without = executor_without.state_db().commit();
        let root_without_bytes: [u8; 32] = *root_without.as_bytes();

        assert_eq!(
            root_with, root_without_bytes,
            "The committed state root currently covers the account/storage trie only. \
             Model registration is tracked separately in the executor state."
        );
        assert_eq!(executor_with.state_db().all_models().len(), 1);
        assert_eq!(executor_without.state_db().all_models().len(), 0);
    }

    /// A ceremony state dump carries contract storage. Genesis must write every
    /// slot, and the state root must commit to it (two allocs that differ only in
    /// one slot give two genesis hashes).
    #[test]
    fn genesis_storage_is_applied_and_enters_the_state_root() {
        use citrate_execution::state::state_db::StateDB;

        let contract = Address([0xC1; 20]);
        let mut slot = [0u8; 32];
        slot[31] = 7;
        let mut value = [0u8; 32];
        value[0] = 0xAB;
        value[31] = 0x01;
        let with = |storage: Vec<([u8; 32], [u8; 32])>| GenesisConfig {
            chain_id: DEVNET_CHAIN_ID,
            accounts: vec![GenesisAccount {
                address: contract,
                balance: U256::zero(),
                nonce: 1,
                code: Some(vec![0x60, 0x00]),
                storage,
            }],
            treasury_address: TESTNET_TREASURY_ADDRESS,
            team_allocations: HashMap::new(),
            ecosystem_fund: TESTNET_ECOSYSTEM_ADDRESS,
            mining_pool_max: latt_to_wei(1),
        };
        let run = |c: &GenesisConfig| {
            let ex = Arc::new(Executor::with_chain_id(Arc::new(StateDB::new()), 40204));
            let root = initialize_shared_genesis_state(&ex, c).expect("valid genesis");
            (ex, root)
        };
        let (ex, root_with) = run(&with(vec![(slot, value)]));
        assert_eq!(
            ex.state_db().get_storage(&contract, &slot),
            Some(value.to_vec()),
            "the slot from the alloc is in the genesis state"
        );
        let (_, root_without) = run(&with(vec![]));
        assert_ne!(root_with, root_without, "storage enters the state root");
        let mut other = value;
        other[31] = 0x02;
        let (_, root_other) = run(&with(vec![(slot, other)]));
        assert_ne!(root_with, root_other, "a changed value moves the root");
    }

    #[test]
    fn test_preallocation_with_team_allocations() {
        let mut config = GenesisConfig::default();
        let team_member = Address([0xBB; 20]);
        let team_amount = latt_to_wei(1_000);
        config.team_allocations.insert(team_member, team_amount);

        let expected = latt_to_wei(360_032_000) + team_amount;
        assert_eq!(config.total_preallocation().expect("no overflow"), expected);
    }

    #[test]
    fn test_shared_genesis_does_not_seed_undeclared_accounts() {
        use citrate_execution::state::state_db::StateDB;

        let only_declared = Address([0xAB; 20]);
        let config = GenesisConfig {
            chain_id: DEVNET_CHAIN_ID,
            accounts: vec![account(only_declared, 123)],
            treasury_address: TESTNET_TREASURY_ADDRESS,
            team_allocations: HashMap::new(),
            ecosystem_fund: TESTNET_ECOSYSTEM_ADDRESS,
            mining_pool_max: latt_to_wei(500_000_000),
        };

        let state_db = Arc::new(StateDB::new());
        let executor = Arc::new(Executor::with_chain_id(state_db, config.chain_id));
        let _ = initialize_shared_genesis_state(&executor, &config).expect("valid genesis");

        assert_eq!(executor.get_balance(&only_declared), latt_to_wei(123));
        assert_eq!(executor.get_balance(&HARDHAT_DEFAULT_ADDRESS), U256::zero());
        assert_eq!(
            executor.get_balance(&FOUNDRY_RECOVERED_DEPLOYER_ADDRESS),
            U256::zero()
        );
        assert_eq!(executor.get_balance(&SAUL_DEPLOYER_ADDRESS), U256::zero());
        assert_eq!(executor.get_balance(&FAUCET_SIGNER_ADDRESS), U256::zero());
    }

    #[test]
    fn test_canonical_genesis_block_contains_artifacts() {
        let block = create_canonical_genesis_block(CANONICAL_GENESIS_TIMESTAMP);

        assert_eq!(block.header.timestamp, CANONICAL_GENESIS_TIMESTAMP);
        assert_eq!(block.header.height, 0);
        assert_eq!(block.embedded_models.len(), 1);
        assert_eq!(block.required_pins.len(), 1);
    }

    #[test]
    fn test_canonical_genesis_block_hash_deterministic() {
        let block_a = create_canonical_genesis_block(CANONICAL_GENESIS_TIMESTAMP);
        let block_b = create_canonical_genesis_block(CANONICAL_GENESIS_TIMESTAMP);

        assert_eq!(
            calculate_canonical_block_hash(&block_a),
            calculate_canonical_block_hash(&block_b)
        );
    }

    #[test]
    fn panic_s1_canonical_block_hash_commits_to_its_fields() {
        // Determinism alone passes for a constant hash (a mutant returning
        // Hash::default() survived). The hash must be non-zero and must change
        // when any committed root changes.
        let base = create_canonical_genesis_block(CANONICAL_GENESIS_TIMESTAMP);
        let h = calculate_canonical_block_hash(&base);
        assert_ne!(h, Hash::default());
        let mut other = base.clone();
        other.state_root = Hash::new([0x5A; 32]);
        assert_ne!(
            calculate_canonical_block_hash(&other),
            h,
            "state_root is committed"
        );
        let mut other = base.clone();
        other.tx_root = Hash::new([0x5B; 32]);
        assert_ne!(
            calculate_canonical_block_hash(&other),
            h,
            "tx_root is committed"
        );
    }

    #[test]
    fn test_address_from_hex_invalid_length() {
        // Too short
        let result = address_from_hex("0x1234");
        assert!(result.is_err());
    }

    #[test]
    fn panic_s1_mainnet_constant_addresses_equal_their_hex_literals() {
        // mainnet() used to parse these strings at runtime (with a panic path);
        // the byte arrays that replaced them must be identical.
        let cfg = GenesisConfig::mainnet_layout();
        assert_eq!(
            address_from_hex("0x2222222222222222222222222222222222222222").unwrap(),
            cfg.ecosystem_fund
        );
        assert_eq!(
            Address([0x11; 20]),
            address_from_hex("0x1111111111111111111111111111111111111111").unwrap()
        );
    }

    #[test]
    fn panic_s1_validate_rejects_overflowing_allocation_instead_of_panicking() {
        let mut cfg = GenesisConfig::mainnet_layout();
        cfg.accounts.push(GenesisAccount {
            address: Address([0xAB; 20]),
            balance: U256::MAX,
            nonce: 0,
            code: None,
            storage: vec![],
        });
        assert!(cfg.total_preallocation().is_none(), "sum overflows U256");
        assert!(matches!(cfg.validate(), Err(GenesisError::ExceedsSupply)));
    }

    #[test]
    fn test_address_from_hex_valid() {
        let result = address_from_hex("0x0000000000000000000000000000000000000001");
        assert!(result.is_ok());
        let addr = result.unwrap();
        assert_eq!(addr.0[19], 1);
    }

    #[test]
    fn test_zero_balance_accounts_valid() {
        // A genesis config with zero-balance accounts should be valid
        let config = GenesisConfig {
            chain_id: 40204,
            accounts: vec![GenesisAccount {
                address: Address([0x01; 20]),
                balance: U256::zero(),
                nonce: 0,
                code: None,
                storage: vec![],
            }],
            treasury_address: Address([0x11; 20]),
            team_allocations: HashMap::new(),
            ecosystem_fund: Address([0x22; 20]),
            mining_pool_max: latt_to_wei(500_000_000),
        };
        assert!(config.validate().is_ok());
    }

    /// WP-P4-3 regression: CIF-03 — every initialized balance for testnet_beta()
    /// must come from a declared `config.accounts` entry, with no drift.
    ///
    /// The 2026-03-26 internal-final audit (CIF-03, High) flagged a concern
    /// that `initialize_shared_genesis_state()` was seeding extra balances
    /// outside `config.accounts`, making the declared GenesisConfig not the
    /// full economic truth. The defect was resolved (verified at HEAD: the
    /// initializer at lines ~516-529 only iterates `config.accounts`).
    ///
    /// This regression covers the actual production testnet config — the
    /// existing `test_shared_genesis_does_not_seed_undeclared_accounts`
    /// uses a synthetic 1-account config; this asserts the same property
    /// for the live `testnet_beta()` config that runs chain-id 40204.
    ///
    /// Acceptance: for each declared account, `get_balance` matches
    /// `account.balance` byte-for-byte; sum of observed balances equals
    /// `config.total_preallocation().expect("no overflow")`.
    #[test]
    fn test_p4_3_testnet_beta_declared_equals_initialized() {
        use citrate_execution::state::state_db::StateDB;

        // Under the TOK1B cap (E0-5) the shared genesis function refuses testnet_beta
        // outright and seeds nothing; the declared-equals-initialized property is checked
        // on the r1005 layout by initializing it account by account below, and on the
        // TOK1B profile in tok1b::tests.
        let config = GenesisConfig::testnet_beta();
        config
            .validate_with_cap(R1T_SUPPLY_SALT)
            .expect("testnet_beta config must validate under its 1T cap");

        let state_db = Arc::new(StateDB::new());
        let executor = Arc::new(Executor::with_chain_id(state_db, config.chain_id));
        assert!(matches!(
            initialize_shared_genesis_state(&executor, &config),
            Err(GenesisError::ExceedsSupply)
        ));
        for account in &config.accounts {
            assert!(
                executor.get_balance(&account.address).is_zero(),
                "a refused genesis seeds no balance"
            );
        }
        let probe = GenesisConfig {
            chain_id: DEVNET_CHAIN_ID,
            mining_pool_max: U256::zero(),
            accounts: config
                .accounts
                .iter()
                .map(|a| GenesisAccount {
                    balance: a.balance / U256::from(1000u32),
                    ..a.clone()
                })
                .collect(),
            ..config.clone()
        };
        let _root = initialize_shared_genesis_state(&executor, &probe).expect("valid genesis");
        let config = probe;

        let mut total_observed = U256::zero();
        for account in &config.accounts {
            let observed = executor.get_balance(&account.address);
            assert_eq!(
                observed,
                account.balance,
                "testnet_beta balance drift for 0x{}: declared {} wei, initialized {} wei",
                hex::encode(account.address.0),
                account.balance,
                observed
            );
            total_observed += observed;
        }

        // U256 doesn't implement std::iter::Sum, so fold by hand.
        let declared_total: U256 = config
            .accounts
            .iter()
            .fold(U256::zero(), |acc, a| acc + a.balance);
        assert_eq!(
            declared_total, total_observed,
            "sum of initialized balances must equal sum of declared balances"
        );
        assert_eq!(
            declared_total,
            config.total_preallocation().expect("no overflow"),
            "declared total must equal config.total_preallocation()"
        );
    }

    /// WP-P4-3 regression: same property for team_testnet_genesis(), which
    /// has 16 accounts (3 base + 10 validators + 3 deployer/faucet keys).
    /// This config is more complex than testnet_beta and covers the
    /// `accounts.push(...)` paths in `team_testnet_genesis()`.
    #[test]
    fn test_p4_3_team_testnet_declared_equals_initialized() {
        use citrate_execution::state::state_db::StateDB;

        let config = GenesisConfig::team_testnet_genesis();
        config
            .validate()
            .expect("team_testnet_genesis config must validate");

        let state_db = Arc::new(StateDB::new());
        let executor = Arc::new(Executor::with_chain_id(state_db, config.chain_id));
        let _root = initialize_shared_genesis_state(&executor, &config).expect("valid genesis");

        let mut total_observed = U256::zero();
        for account in &config.accounts {
            let observed = executor.get_balance(&account.address);
            assert_eq!(
                observed,
                account.balance,
                "team_testnet balance drift for 0x{}: declared {} wei, initialized {} wei",
                hex::encode(account.address.0),
                account.balance,
                observed
            );
            total_observed += observed;
        }

        // U256 doesn't implement std::iter::Sum, so fold by hand.
        let declared_total: U256 = config
            .accounts
            .iter()
            .fold(U256::zero(), |acc, a| acc + a.balance);
        assert_eq!(declared_total, total_observed);
        assert_eq!(
            declared_total,
            config.total_preallocation().expect("no overflow")
        );
    }
}
