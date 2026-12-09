//! The `r1006` genesis profile: block 0 already holds the genesis contracts.
//!
//! r1006's genesis is built from ceremony state ("genesis from ceremony state"): the real
//! contract ceremony (P0-P5) runs on a private Citrate devnet, the devnet's post-ceremony
//! state is dumped, and that dump is this profile's allocation
//! (`assets/r1006/alloc.json`, written by `scripts/genesis/r1006/build_r1006_genesis.sh`).
//! On top of it come the base allocations (the testnet_beta set r1005 shipped), the
//! genesis note (the "seed planted" message, in state at [`GENESIS_NOTE_ADDRESS`]). The
//! OrangeSeed accounts arrive inside the allocation (`emit_alloc.py --orangeseed`).
//!
//! Fail closed. Three inputs are owner-supplied and may still be placeholders: the ceremony
//! inputs (council holders, signers: A-3), the producer set ([`R1006_VALIDATORS_JSON`],
//! filled by `scripts/genesis/r1006/fill_producers.py`) and the OrangeSeed artifacts.
//! [`readiness`] reports them; a node refuses to create or run an r1006 genesis that is
//! not release-ready unless it is explicitly a rehearsal (see the node's genesis module).

use crate::genesis::{GenesisAccount, GenesisConfig, GenesisError};
use citrate_execution::types::Address;
use primitive_types::U256;
use serde::Deserialize;
use sha3::{Digest, Keccak256};
use std::collections::{BTreeMap, HashMap, HashSet};

/// The ceremony-state allocation (see the module docs).
pub const R1006_ALLOC_JSON: &str = include_str!("../assets/r1006/alloc.json");
/// The producer set the ceremony registered (status `placeholder` until filled).
pub const R1006_VALIDATORS_JSON: &str = include_str!("../assets/r1006/validators.json");

/// Number of producers r1006 starts with.
pub const R1006_PRODUCER_COUNT: usize = 7;

/// Where the genesis note lives: an account with no code whose storage holds the note as a
/// Solidity `string` at slot 0 (so `eth_getStorageAt` and any ABI decoder read it).
/// `0x000000000000000000000000000000C17A7E1006`: "citrate r1006".
pub const GENESIS_NOTE_ADDRESS: Address = Address([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC1, 0x7A, 0x7E, 0x10, 0x06,
]);

/// The block-0 message, in the orchard voice. It is part of the genesis state, so it is
/// part of the genesis hash.
pub const GENESIS_NOTE: &str =
    "Citrate r1006. The seed is planted: every contract was grown in the open, at block zero. Tend the orchard; share the harvest.";

/// The OrangeSeed proxy address (owner-confirmed 2026-10-26, as the 20-byte
/// `0x000000000000000000000000000000C17A7E5EED`).
pub const ORANGESEED_ADDRESS: Address = Address([
    0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xC1, 0x7A, 0x7E, 0x5E, 0xED,
]);

/// What the r1006 genesis still waits for. Release-ready only when nothing is missing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Readiness {
    /// The ceremony ran with the owner's final A-3 inputs.
    pub inputs_final: bool,
    /// The producer set is filled and is the one the ceremony registered.
    pub validators_final: bool,
    /// The OrangeSeed accounts are in the genesis.
    pub orangeseed_present: bool,
}

impl Readiness {
    pub fn is_release_ready(&self) -> bool {
        self.inputs_final && self.validators_final && self.orangeseed_present
    }

    /// The missing pieces, by name (empty when release-ready).
    pub fn missing(&self) -> Vec<&'static str> {
        let mut m = Vec::new();
        if !self.inputs_final {
            m.push("ceremony inputs are placeholders (A-3 addresses)");
        }
        if !self.validators_final {
            m.push("producer set is a placeholder (fill_producers.py, then rebuild)");
        }
        if !self.orangeseed_present {
            m.push("OrangeSeed artifacts are not in the genesis yet");
        }
        m
    }
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct AllocFile {
    format: String,
    profile: String,
    inputs_status: String,
    #[allow(dead_code)]
    inputs_sha256: String,
    /// The ceremony's ValidatorRegistry (the producer set is registered there).
    validator_registry: String,
    /// The base allocations (fresh accounts, from final inputs). `null` for placeholder
    /// inputs: the rehearsal then carries r1005's testnet_beta set.
    base_allocations: Option<Vec<BaseAllocation>>,
    /// TYPED SLOT for the OrangeSeed accounts: `null` until the OrangeSeed artifacts
    /// (proxy + implementation code and storage, from its PR's GenesisOrangeSeed script)
    /// are merged in by `emit_alloc.py --orangeseed`. While `null` the genesis is not
    /// release-ready.
    orangeseed: Option<OrangeSeedRecord>,
    #[allow(dead_code)]
    deployer: String,
    /// r1007 (D-K3): the record of the key rotation this alloc was built by
    /// (`scripts/genesis/r1007/rotate_keys.py`); absent for r1006.
    #[serde(default)]
    #[allow(dead_code)]
    rotated_from: Option<serde_json::Value>,
    accounts: Vec<AllocAccount>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct BaseAllocation {
    role: String,
    address: String,
    balance: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct OrangeSeedRecord {
    proxy: String,
    implementation: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct AllocAccount {
    address: String,
    balance: String,
    nonce: u64,
    #[serde(default)]
    code: Option<String>,
    #[serde(default)]
    storage: BTreeMap<String, String>,
}

/// The producer set file (`assets/r1006/validators.json`, schema `r1006-validators/1`),
/// written by `scripts/genesis/r1006/fill_producers.py`.
#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidatorsFile {
    #[serde(rename = "_doc", default)]
    #[allow(dead_code)]
    doc: Option<String>,
    schema: String,
    status: String,
    #[serde(rename = "validatorRegistry")]
    validator_registry: Option<String>,
    validators: Vec<ValidatorEntry>,
    /// The registry's state after registering `validators` at block 0, computed by
    /// running the registry's own code (contracts/script/GenesisValidators.s.sol).
    registry: Option<RegistryDelta>,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct ValidatorEntry {
    #[allow(dead_code)]
    name: String,
    proposer_pubkey: String,
    staker: String,
    stake_wei: String,
    /// The staker's liquid balance at genesis (gas), wei.
    liquid_wei: String,
    /// The proposer key's signature over the registration digest (the proof of key
    /// control the registry checked when the build registered this producer).
    #[allow(dead_code)]
    registration_sig: String,
}

#[derive(Deserialize)]
#[serde(deny_unknown_fields, rename_all = "camelCase")]
struct RegistryDelta {
    balance: String,
    #[allow(dead_code)]
    activation_epoch: u64,
    storage: BTreeMap<String, String>,
}

fn decimal(s: &str, what: &str) -> Result<U256, GenesisError> {
    U256::from_dec_str(s).map_err(|e| invalid(format!("{what} {s}: {e:?}")))
}

fn parse_validators() -> Result<ValidatorsFile, GenesisError> {
    let v: ValidatorsFile = serde_json::from_str(R1006_VALIDATORS_JSON)
        .map_err(|e| invalid(format!("validators.json: {e}")))?;
    if v.schema != "r1006-validators/1" {
        return Err(invalid("validators.json: not r1006-validators/1"));
    }
    Ok(v)
}

fn invalid(msg: impl Into<String>) -> GenesisError {
    GenesisError::Invalid(format!("r1006 alloc: {}", msg.into()))
}

fn hex_bytes(s: &str, what: &str) -> Result<Vec<u8>, GenesisError> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("{what}: no 0x prefix")))?;
    if h.chars().any(|c| c.is_ascii_uppercase()) {
        return Err(invalid(format!("{what}: not lowercase")));
    }
    hex::decode(h).map_err(|e| invalid(format!("{what}: {e}")))
}

fn word(s: &str, what: &str) -> Result<[u8; 32], GenesisError> {
    let b = hex_bytes(s, what)?;
    <[u8; 32]>::try_from(b.as_slice()).map_err(|_| invalid(format!("{what}: not 32 bytes")))
}

fn address(s: &str) -> Result<Address, GenesisError> {
    let b = hex_bytes(s, "address")?;
    <[u8; 20]>::try_from(b.as_slice())
        .map(Address)
        .map_err(|_| invalid(format!("address {s}: not 20 bytes")))
}

fn quantity(s: &str) -> Result<U256, GenesisError> {
    let h = s
        .strip_prefix("0x")
        .ok_or_else(|| invalid(format!("balance {s}: no 0x prefix")))?;
    U256::from_str_radix(h, 16).map_err(|e| invalid(format!("balance {s}: {e}")))
}

/// The storage of a Solidity `string` at slot 0 holding `s`.
pub fn solidity_string_slots(s: &str) -> Vec<([u8; 32], [u8; 32])> {
    let b = s.as_bytes();
    let mut out = Vec::new();
    if b.len() < 32 {
        let mut v = [0u8; 32];
        for (d, x) in v.iter_mut().zip(b.iter()) {
            *d = *x;
        }
        if let Some(last) = v.last_mut() {
            *last = (b.len() as u8).saturating_mul(2);
        }
        out.push(([0u8; 32], v));
        return out;
    }
    let len_word = U256::from(b.len())
        .saturating_mul(U256::from(2u8))
        .saturating_add(U256::one());
    let mut lw = [0u8; 32];
    len_word.to_big_endian(&mut lw);
    out.push(([0u8; 32], lw));
    let base = U256::from_big_endian(&Keccak256::digest([0u8; 32]));
    for (i, chunk) in b.chunks(32).enumerate() {
        let mut v = [0u8; 32];
        for (d, x) in v.iter_mut().zip(chunk.iter()) {
            *d = *x;
        }
        let mut k = [0u8; 32];
        base.overflowing_add(U256::from(i)).0.to_big_endian(&mut k);
        out.push((k, v));
    }
    out
}

#[cfg(test)]
fn parse_alloc() -> Result<(AllocFile, Vec<GenesisAccount>), GenesisError> {
    parse_alloc_text(R1006_ALLOC_JSON, "r1006")
}

/// Parse a ceremony allocation (`citrate-genesis-alloc-v1`) written for `profile`.
fn parse_alloc_text(
    text: &str,
    profile: &str,
) -> Result<(AllocFile, Vec<GenesisAccount>), GenesisError> {
    let f: AllocFile = serde_json::from_str(text).map_err(|e| invalid(format!("parse: {e}")))?;
    if f.format != "citrate-genesis-alloc-v1" || f.profile != profile {
        return Err(invalid(format!(
            "not a citrate-genesis-alloc-v1 file for {profile}"
        )));
    }
    let mut accounts = Vec::with_capacity(f.accounts.len());
    let mut prev: Option<[u8; 20]> = None;
    for a in &f.accounts {
        let addr = address(&a.address)?;
        if prev.is_some_and(|p| p >= addr.0) {
            return Err(invalid(format!(
                "{}: accounts not strictly sorted",
                a.address
            )));
        }
        prev = Some(addr.0);
        let code = match &a.code {
            Some(c) => Some(hex_bytes(c, "code")?),
            None => None,
        };
        let mut storage = Vec::with_capacity(a.storage.len());
        for (k, v) in &a.storage {
            let v = word(v, "storage value")?;
            if v == [0u8; 32] {
                return Err(invalid(format!("{}: a zero storage value", a.address)));
            }
            storage.push((word(k, "storage slot")?, v));
        }
        accounts.push(GenesisAccount {
            address: addr,
            balance: quantity(&a.balance)?,
            nonce: a.nonce,
            code,
            storage,
        });
    }
    Ok((f, accounts))
}

/// The height from which r1006 enforces the stake-gated producer set: the start of epoch
/// 1, which is the activation epoch the registry records for every producer registered at
/// block 0 (`firstEpochAfterSnapshot(0)`), and at or above the first snapshot S(1)=800 the
/// node requires. Compiled, never a per-node setting.
pub const R1006_VALIDATOR_ACTIVATION_HEIGHT: u64 = 1_000;

/// The ValidatorRegistry the compiled r1006 genesis registers its producers in, and the
/// activation height, when the producer set is filled (`None` while it is a placeholder).
pub fn validator_set_binding() -> Result<Option<([u8; 20], u64)>, GenesisError> {
    validator_set_binding_of(R1006_ALLOC_JSON, "r1006")
}

/// [`validator_set_binding`] for the ceremony allocation `alloc_json` of `profile`
/// (the producer set is the shared `validators.json`).
pub(crate) fn validator_set_binding_of(
    alloc_json: &str,
    profile: &str,
) -> Result<Option<([u8; 20], u64)>, GenesisError> {
    let (f, _) = parse_alloc_text(alloc_json, profile)?;
    let v = parse_validators()?;
    if v.status != "final" || v.registry.is_none() {
        return Ok(None);
    }
    Ok(Some((
        address(&f.validator_registry)?.0,
        R1006_VALIDATOR_ACTIVATION_HEIGHT,
    )))
}

/// One genesis validator: `(proposer public key, stake in wei)`.
pub type GenesisValidator = ([u8; 32], u128);

/// The genesis validator set of the compiled r1006 genesis: each producer the
/// ValidatorRegistry registers at block 0, as `(proposer public key, stake in wei)`, in
/// file order. It is the epoch-0 checkpoint committee's input (spec 06 §7): the
/// committee for every checkpoint no registry snapshot governs. `None` while the producer
/// set is a placeholder (status not `final`). Data source: `assets/r1006/validators.json`,
/// the same file the block-0 registry state is built from.
pub fn genesis_validator_set() -> Result<Option<Vec<GenesisValidator>>, GenesisError> {
    let v = parse_validators()?;
    if v.status != "final" {
        return Ok(None);
    }
    let mut out = Vec::with_capacity(v.validators.len());
    for e in &v.validators {
        let key = word(&e.proposer_pubkey, "proposer_pubkey")?;
        let stake = decimal(&e.stake_wei, "stake_wei")?;
        if stake.is_zero() || stake > U256::from(u128::MAX) {
            return Err(invalid(format!(
                "validators.json: stake_wei {} of {} is not a positive u128",
                e.stake_wei, e.proposer_pubkey
            )));
        }
        out.push((key, stake.low_u128()));
    }
    Ok(Some(out))
}

/// What the compiled r1006 genesis still waits for.
pub fn readiness() -> Result<Readiness, GenesisError> {
    readiness_of(R1006_ALLOC_JSON, "r1006")
}

/// [`readiness`] for the ceremony allocation `alloc_json` of `profile`.
pub(crate) fn readiness_of(alloc_json: &str, profile: &str) -> Result<Readiness, GenesisError> {
    let (f, accounts) = parse_alloc_text(alloc_json, profile)?;
    let has_code = |a: &Address| {
        accounts
            .iter()
            .any(|x| x.address == *a && x.code.as_ref().is_some_and(|c| !c.is_empty()))
    };
    let orangeseed_present = match &f.orangeseed {
        None => false,
        Some(o) => {
            let proxy = address(&o.proxy)?;
            let implementation = address(&o.implementation)?;
            if proxy != ORANGESEED_ADDRESS {
                return Err(invalid(
                    "the OrangeSeed proxy is not at its confirmed address",
                ));
            }
            if !has_code(&proxy) || !has_code(&implementation) {
                return Err(invalid(
                    "the OrangeSeed record names an account without code",
                ));
            }
            true
        }
    };
    let v = parse_validators()?;
    let vr = address(&f.validator_registry)?;
    let validators_final = v.status == "final"
        && v.validators.len() == R1006_PRODUCER_COUNT
        && v.registry.is_some()
        && v.validator_registry.as_deref().map(address).transpose()? == Some(vr);
    Ok(Readiness {
        inputs_final: f.inputs_status == "final",
        validators_final,
        orangeseed_present,
    })
}

impl GenesisConfig {
    /// The r1006 genesis configuration (chain 40204): the base allocations, the ceremony
    /// state, the genesis note and the OrangeSeed accounts. A ceremony account replaces a
    /// base account at the same address (the Arachnid factory, whose nonce the ceremony
    /// moved). The mining pool is what the 1T supply leaves after every pre-allocation.
    /// Refused by a build with the TOK1B cap ([`crate::genesis::retired_profile`]); the
    /// layout itself stays readable through [`prior_layout`].
    pub fn r1006() -> Result<Self, GenesisError> {
        if let Some(why) = crate::genesis::retired_profile("r1006") {
            return Err(GenesisError::Retired(why));
        }
        prior_layout()
    }
}

/// The r1006 block-0 layout as it was built for the 1T SALT cap
/// ([`crate::genesis::R1T_SUPPLY_SALT`]): a record of a prior 40204 genesis, read by the
/// TOK1B genesis builder for the carry-over snapshot and the nonce floor of every earlier
/// signer (GEN-S1 N1-1, N1-7). Never a node genesis under the TOK1B cap: the node refuses
/// the r1006 profile, and [`crate::genesis::initialize_shared_genesis_state`] refuses this
/// layout (it exceeds the compiled cap).
pub fn prior_layout() -> Result<GenesisConfig, GenesisError> {
    config_from_alloc(R1006_ALLOC_JSON, "r1006")
}

/// The genesis configuration built from the ceremony allocation `alloc_json` of
/// `profile`, as [`GenesisConfig::r1006`] builds r1006's: the base allocations, the
/// ceremony state, the registry delta from the shared `validators.json`, the stakers,
/// the r1006 genesis note and the OrangeSeed accounts. r1007 replaces the note.
pub(crate) fn config_from_alloc(
    alloc_json: &str,
    profile: &str,
) -> Result<GenesisConfig, GenesisError> {
    {
        let (f, mut ceremony) = parse_alloc_text(alloc_json, profile)?;
        let v = parse_validators()?;
        if let Some(reg) = &v.registry {
            let vr = address(&f.validator_registry)?;
            if v.validator_registry.as_deref().map(address).transpose()? != Some(vr) {
                return Err(invalid(
                    "validators.json was filled for another ValidatorRegistry",
                ));
            }
            let acct = ceremony
                .iter_mut()
                .find(|a| a.address == vr)
                .ok_or_else(|| invalid("the ValidatorRegistry is not in the alloc"))?;
            acct.balance = decimal(&reg.balance, "registry balance")?;
            let mut slots: BTreeMap<[u8; 32], [u8; 32]> = acct.storage.iter().copied().collect();
            for (k, val) in &reg.storage {
                let val = word(val, "registry storage value")?;
                let k = word(k, "registry storage slot")?;
                if val == [0u8; 32] {
                    slots.remove(&k);
                } else {
                    slots.insert(k, val);
                }
            }
            acct.storage = slots.into_iter().collect();
        }
        let mut extra = ceremony;
        for e in &v.validators {
            let _ = word(&e.proposer_pubkey, "proposer_pubkey")?;
            let _ = decimal(&e.stake_wei, "stake_wei")?;
            extra.push(GenesisAccount {
                address: address(&e.staker)?,
                balance: decimal(&e.liquid_wei, "liquid_wei")?,
                nonce: 0,
                code: None,
                storage: vec![],
            });
        }
        extra.push(GenesisAccount {
            address: GENESIS_NOTE_ADDRESS,
            balance: U256::zero(),
            nonce: 1,
            code: None,
            storage: solidity_string_slots(GENESIS_NOTE),
        });
        let taken: HashSet<[u8; 20]> = extra.iter().map(|a| a.address.0).collect();
        let (base_accounts, treasury) = match &f.base_allocations {
            // Final inputs: only the fresh base accounts (no account that transacted on an
            // earlier 40204 chain is funded).
            Some(b) => {
                let mut v = Vec::with_capacity(b.len());
                let mut treasury = None;
                for e in b {
                    let address = address(&e.address)?;
                    if e.role == "treasury" {
                        treasury = Some(address);
                    }
                    v.push(GenesisAccount {
                        address,
                        balance: quantity(&e.balance)?,
                        nonce: 0,
                        code: None,
                        storage: vec![],
                    });
                }
                let t = treasury.ok_or_else(|| invalid("base allocations name no treasury"))?;
                (v, t)
            }
            // Placeholder inputs (rehearsal): r1005's testnet_beta set.
            None => {
                let b = GenesisConfig::testnet_beta();
                (b.accounts, b.treasury_address)
            }
        };
        let mut accounts: Vec<GenesisAccount> = base_accounts
            .into_iter()
            .filter(|a| !taken.contains(&a.address.0))
            .collect();
        accounts.extend(extra);
        let mut cfg = GenesisConfig {
            chain_id: 40204,
            accounts,
            treasury_address: treasury,
            team_allocations: HashMap::new(),
            ecosystem_fund: treasury,
            mining_pool_max: U256::zero(),
        };
        // The 1T-era layout: the mining pool is what the 1T supply leaves.
        let supply = U256::from(crate::genesis::R1T_SUPPLY_SALT)
            .checked_mul(crate::wei_per_salt())
            .ok_or(GenesisError::ExceedsSupply)?;
        let pre = cfg
            .total_preallocation()
            .ok_or(GenesisError::ExceedsSupply)?;
        cfg.mining_pool_max = supply.checked_sub(pre).ok_or(GenesisError::ExceedsSupply)?;
        cfg.validate_with_cap(crate::genesis::R1T_SUPPLY_SALT)?;
        Ok(cfg)
    }
}

/// Block 0's hash for `cfg`, built exactly as a node builds it (shared genesis state
/// on a fresh executor, the canonical genesis block, its state root).
pub fn genesis_block_hash(cfg: &GenesisConfig) -> Result<[u8; 32], GenesisError> {
    Ok(
        *genesis_block_at(cfg, crate::genesis::CANONICAL_GENESIS_TIMESTAMP)?
            .header
            .block_hash
            .as_bytes(),
    )
}

/// Block 0 for `cfg` stamped `timestamp`, built exactly as a node builds it, with its hash
/// set.
pub(crate) fn genesis_block_at(
    cfg: &GenesisConfig,
    timestamp: u64,
) -> Result<citrate_consensus::types::Block, GenesisError> {
    use citrate_execution::executor::Executor;
    use citrate_execution::state::state_db::StateDB;
    use std::sync::Arc;
    let ex = Arc::new(Executor::with_chain_id(
        Arc::new(StateDB::new()),
        cfg.chain_id,
    ));
    let root = crate::genesis::initialize_shared_genesis_state(&ex, cfg)?;
    Ok(block_with_root(root, timestamp))
}

/// TEST-ONLY: block 0 of a PRIOR (1T-era) layout as the node built it before the TOK1B cap
/// ([`crate::genesis::initialize_prior_genesis_state`]); reproduces the prior pins.
#[cfg(test)]
pub(crate) fn prior_genesis_block_at(
    cfg: &GenesisConfig,
    timestamp: u64,
) -> Result<citrate_consensus::types::Block, GenesisError> {
    use citrate_execution::executor::Executor;
    use citrate_execution::state::state_db::StateDB;
    use std::sync::Arc;
    let ex = Arc::new(Executor::with_chain_id(
        Arc::new(StateDB::new()),
        cfg.chain_id,
    ));
    let root = crate::genesis::initialize_prior_genesis_state(&ex, cfg)?;
    Ok(block_with_root(root, timestamp))
}

fn block_with_root(root: [u8; 32], timestamp: u64) -> citrate_consensus::types::Block {
    let mut b = crate::genesis::create_canonical_genesis_block(timestamp);
    b.state_root = citrate_consensus::types::Hash::new(root);
    b.header.block_hash = crate::genesis::calculate_canonical_block_hash(&b);
    b
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_note_is_a_solidity_string_at_slot_zero() {
        let short = solidity_string_slots("seed");
        assert_eq!(short.len(), 1);
        assert_eq!(&short[0].1[..4], b"seed");
        assert_eq!(short[0].1[31], 8);
        let long = solidity_string_slots(GENESIS_NOTE);
        let n = GENESIS_NOTE.len();
        assert!(n >= 32);
        assert_eq!(long.len(), 1 + n.div_ceil(32));
        assert_eq!(U256::from_big_endian(&long[0].1), U256::from(n * 2 + 1));
        let mut joined = Vec::new();
        for (_, v) in &long[1..] {
            joined.extend_from_slice(v);
        }
        assert_eq!(&joined[..n], GENESIS_NOTE.as_bytes());
        // keccak256(bytes32(0)), the data slot of a string at slot 0.
        assert_eq!(
            hex::encode(long[1].0),
            "290decd9548b62a8d60345a988386fc84ba6bc95484008f6362f93160ef3e563"
        );
    }

    #[test]
    fn the_profile_builds_and_keeps_the_supply_cap() {
        let cfg = prior_layout().expect("r1006 layout builds");
        assert_eq!(cfg.chain_id, 40204);
        cfg.validate_with_cap(crate::genesis::R1T_SUPPLY_SALT)
            .expect("valid under its 1T cap");
        assert!(matches!(cfg.validate(), Err(GenesisError::ExceedsSupply)));
        let supply = U256::from(crate::genesis::R1T_SUPPLY_SALT) * crate::wei_per_salt();
        assert_eq!(
            cfg.total_preallocation().expect("sum") + cfg.mining_pool_max,
            supply
        );
        assert!(cfg
            .accounts
            .iter()
            .any(|a| a.address == GENESIS_NOTE_ADDRESS && !a.storage.is_empty()));
    }

    /// The r1006 pin is still reproduced from the layout the TOK1B builder and the N1-7
    /// nonce floor read (chain#541 review, finding 3), twice over, through the TEST-ONLY
    /// prior fixture (never a node path; the node path refuses it, below).
    #[test]
    fn r1006_genesis_hash_is_pinned_and_reproducible_from_the_prior_layout() {
        let at = crate::genesis::CANONICAL_GENESIS_TIMESTAMP;
        let a = prior_genesis_block_at(&prior_layout().expect("r1006 layout"), at)
            .expect("prior fixture");
        let b = prior_genesis_block_at(&prior_layout().expect("r1006 layout"), at)
            .expect("prior fixture");
        assert_eq!(
            a.header.block_hash, b.header.block_hash,
            "two builds differ"
        );
        assert_eq!(
            *a.header.block_hash.as_bytes(),
            citrate_consensus::hardening::R1006_GENESIS,
            "R1006_GENESIS no longer matches its layout: the prior layout builds 0x{}",
            hex::encode(a.header.block_hash.as_bytes())
        );
    }

    /// Under the TOK1B cap the r1006 block 0 cannot be built: the profile is refused and the
    /// shared genesis function refuses its layout. Its pinned hash stays a PRIOR genesis
    /// (GenesisCheck PriorGenesisHashes), distinct from r1005's.
    #[test]
    fn r1006_genesis_is_refused_and_its_pin_stays_a_prior_genesis() {
        assert!(matches!(
            GenesisConfig::r1006(),
            Err(GenesisError::Retired(_))
        ));
        let layout = prior_layout().expect("r1006 layout");
        assert!(matches!(
            genesis_block_hash(&layout),
            Err(GenesisError::ExceedsSupply)
        ));
        assert_ne!(
            citrate_consensus::hardening::R1006_GENESIS,
            citrate_consensus::hardening::RELEASE_GENESIS[0].1,
            "r1006 must not be r1005"
        );
    }

    /// Every account in the ceremony alloc reaches the genesis byte for byte.
    #[test]
    fn every_alloc_account_is_in_the_profile_unchanged() {
        let (f, alloc) = parse_alloc().expect("alloc");
        let cfg = prior_layout().expect("r1006");
        let vr = address(&f.validator_registry).expect("vr");
        let filled = parse_validators().expect("validators").registry.is_some();
        for a in alloc.iter().filter(|a| !(filled && a.address == vr)) {
            let g = cfg
                .accounts
                .iter()
                .find(|x| x.address == a.address)
                .expect("alloc account in the profile");
            assert_eq!(g.code, a.code);
            assert_eq!(g.storage, a.storage);
            assert_eq!((g.balance, g.nonce), (a.balance, a.nonce));
        }
        let mut seen = HashSet::new();
        assert!(
            cfg.accounts.iter().all(|a| seen.insert(a.address.0)),
            "no duplicates"
        );
    }

    /// Final inputs fund only the fresh base accounts: none of r1005's testnet_beta
    /// accounts (which transacted on an earlier 40204 chain) is in the genesis.
    #[test]
    fn final_base_allocations_replace_the_r1005_accounts() {
        let (f, _) = parse_alloc().expect("alloc");
        let cfg = prior_layout().expect("r1006");
        let r1005: Vec<Address> = GenesisConfig::testnet_beta()
            .accounts
            .iter()
            .map(|a| a.address)
            .filter(|a| *a != crate::genesis::ARACHNID_DETERMINISTIC_DEPLOYER_ADDRESS)
            .collect();
        let has_r1005 = cfg.accounts.iter().any(|a| r1005.contains(&a.address));
        match &f.base_allocations {
            Some(b) => {
                assert!(
                    !has_r1005,
                    "an r1005 account is funded in a final r1006 genesis"
                );
                assert_eq!(b.len(), 3);
            }
            None => assert!(has_r1005, "the rehearsal carries the testnet_beta set"),
        }
    }

    #[test]
    fn readiness_names_every_missing_piece() {
        let r = Readiness {
            inputs_final: false,
            validators_final: false,
            orangeseed_present: false,
        };
        assert!(!r.is_release_ready());
        assert_eq!(r.missing().len(), 3);
        let ok = Readiness {
            inputs_final: true,
            validators_final: true,
            orangeseed_present: true,
        };
        assert!(ok.is_release_ready() && ok.missing().is_empty());
        for (i, f) in [
            Readiness {
                inputs_final: false,
                ..ok.clone()
            },
            Readiness {
                validators_final: false,
                ..ok.clone()
            },
            Readiness {
                orangeseed_present: false,
                ..ok.clone()
            },
        ]
        .iter()
        .enumerate()
        {
            assert!(!f.is_release_ready(), "case {i}");
            assert_eq!(f.missing().len(), 1, "case {i}");
        }
    }

    #[test]
    fn the_compiled_genesis_is_not_release_ready_while_placeholders_remain() {
        let (f, _) = parse_alloc().expect("alloc");
        let r = readiness().expect("readiness");
        assert_eq!(r.orangeseed_present, f.orangeseed.is_some());
        assert_eq!(r.inputs_final, f.inputs_status == "final");
        if f.orangeseed.is_none() || f.inputs_status != "final" {
            assert!(!r.is_release_ready());
        }
    }

    #[test]
    fn the_reserved_addresses_are_the_confirmed_ones() {
        assert_eq!(
            hex::encode(ORANGESEED_ADDRESS.0),
            "000000000000000000000000000000c17a7e5eed"
        );
        assert_eq!(
            hex::encode(GENESIS_NOTE_ADDRESS.0),
            "000000000000000000000000000000c17a7e1006"
        );
    }
}
