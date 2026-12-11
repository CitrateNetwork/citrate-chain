use citrate_consensus::dag_store::DagStore;
use citrate_consensus::types::{Block, Hash, PublicKey};
use citrate_economics::genesis::{self as shared_genesis, GenesisConfig as EconomicsGenesisConfig};
use citrate_execution::executor::Executor;
use citrate_storage::StorageManager;
use std::sync::Arc;

/// Calculate block hash using SHA3-256
fn calculate_block_hash(block: &Block) -> Hash {
    shared_genesis::calculate_canonical_block_hash(block)
}

/// Genesis block configuration
pub struct GenesisConfig {
    #[allow(dead_code)]
    pub chain_id: u64,
    pub timestamp: u64,
    pub initial_accounts: Vec<(PublicKey, u128)>, // (address, balance)
}

/// Canonical genesis timestamp: 2026-01-01T00:00:00Z (UTC).
/// C2 fix: All nodes MUST use this same timestamp so the genesis block hash
/// is deterministic and identical across independent node startups.
pub const CANONICAL_GENESIS_TIMESTAMP: u64 = shared_genesis::CANONICAL_GENESIS_TIMESTAMP;

impl Default for GenesisConfig {
    /// SECREM-01 CONS-7: this default is the **testnet-beta / dev genesis**
    /// — it ships well-known dev accounts (the Forge default deployer, the
    /// deterministic faucet key) with large pre-funded balances so a local
    /// or testnet node boots usable. It MUST NOT be used as a mainnet
    /// genesis: a mainnet deployment supplies its own `GenesisConfig` with
    /// real allocations. The accounts below are public, deterministic
    /// testnet keys, not a production validator set, so there is no secret
    /// material here — but the pre-funded dev balances make the
    /// testnet-vs-mainnet distinction load-bearing. Documented rather than
    /// `#[cfg(test)]`-gated because the live testnet boots from exactly
    /// this config.
    fn default() -> Self {
        Self {
            // A devnet (crosswalk X19): the TOK1B chain id builds only the TOK1B genesis.
            // Callers set the node's own chain id (`GenesisConfig { chain_id, ..Default }`).
            chain_id: crate::config::DEV_CHAIN_ID,
            timestamp: CANONICAL_GENESIS_TIMESTAMP,
            initial_accounts: vec![
                // Dev account with initial balance (ed25519)
                (PublicKey::new([1; 32]), 1_000_000_000_000_000_000), // 1 ETH worth
                // Forge default deployer account (ECDSA - first 20 bytes are the address, rest zeros)
                // Address: 0xf39Fd6e51aad88F6F4ce6aB8827279cffFb92266
                (
                    PublicKey::new([
                        0xf3, 0x9f, 0xd6, 0xe5, 0x1a, 0xad, 0x88, 0xf6, 0xf4, 0xce, 0x6a, 0xb8,
                        0x82, 0x72, 0x79, 0xcf, 0xff, 0xb9, 0x22, 0x66, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ]),
                    10_000_000_000_000_000_000_000,
                ), // 10000 ETH for testing
                // Recovered deployer from failed transaction
                // Address: 0xfcad0b19bb29d4674531d6f115237e16afce377c
                (
                    PublicKey::new([
                        0xfc, 0xad, 0x0b, 0x19, 0xbb, 0x29, 0xd4, 0x67, 0x45, 0x31, 0xd6, 0xf1,
                        0x15, 0x23, 0x7e, 0x16, 0xaf, 0xce, 0x37, 0x7c, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ]),
                    10_000_000_000_000_000_000_000,
                ), // 10000 ETH for testing
                // Faucet signing key account (0x6680b43af09d9b351332bf5378eb580e3b390182)
                // Deterministic key from "citrate-faucet-testnet-v1". 10M SALT.
                (
                    PublicKey::new([
                        0x66, 0x80, 0xb4, 0x3a, 0xf0, 0x9d, 0x9b, 0x35, 0x13, 0x32, 0xbf, 0x53,
                        0x78, 0xeb, 0x58, 0x0e, 0x3b, 0x39, 0x01, 0x82, 0x00, 0x00, 0x00, 0x00,
                        0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
                    ]),
                    10_000_000_000_000_000_000_000_000,
                ), // 10M SALT for faucet
            ],
        }
    }
}

/// The genesis profiles this build compiles. The TOK1B profile
/// (`citrate_economics::tok1b::PROFILE`) is compiled by the network cut
/// (`citrate_consensus::tok1b_cut`), after the pool-debit emission (crosswalk X17; see the
/// `tok1b_is_compiled_only_after_emission_debits_the_pool` test).
/// The 1T-era profiles (testnet_beta, r1006, r1007) and the legacy `mainnet` layout are
/// refused by this build (`citrate_economics::genesis::profile_refusal`); `default` and
/// `team_testnet` build on a devnet chain id only.
pub const COMPILED_GENESIS_PROFILES: &[&str] = &["default", "team_testnet", "tok1b"];

/// The genesis profile whose block 0 holds the ceremony's contracts (r1006).
pub const R1006_PROFILE: &str = "r1006";

/// The block 0 a genesis profile is compiled to produce, if this release pins one
/// (r1006 today). The genesis-keyed rules a genesis BUILD runs under are resolved
/// for it (`publish_mpt_rule_for_genesis_build` in main.rs, and the manifest
/// command); `None` is an unknown genesis (devnets, rehearsals), where the env or
/// config value decides, as start_node later decides for the block 0 it loads.
///
/// The r1007 genesis lane (S3-6) adds its profile here with the ceremony's
/// block-0 hash, next to its `GENESIS_ACTIVATIONS` entry (`mpt_state_root:
/// Some(0)`), so the r1007 block 0 is built and re-built under the MPT rule.
///
/// `tok1b` (N1-4): the rehearsal block 0 this process built and registered
/// (`crate::tok1b_genesis::prepare_rehearsal`), if any; otherwise the network cut's compiled
/// TOK1B genesis (`citrate_consensus::tok1b_cut::GENESIS`).
pub fn compiled_genesis_for_profile(profile: Option<&str>) -> Option<[u8; 32]> {
    match profile {
        Some(R1006_PROFILE) => Some(citrate_consensus::hardening::R1006_GENESIS),
        Some(R1007_PROFILE) => Some(citrate_consensus::hardening::R1007_GENESIS),
        Some(p) if p == citrate_economics::tok1b::PROFILE => Some(
            citrate_consensus::tok1b_hardening::registered_rehearsal()
                .map_or(citrate_consensus::tok1b_cut::GENESIS, |r| r.genesis_hash),
        ),
        _ => None,
    }
}

/// N1-4: a node configured for the `tok1b` profile runs only on a TOK1B block 0 (a compiled
/// TOK1B genesis, or the rehearsal this process built and registered), per `is_tok1b`
/// (`citrate_consensus::tok1b_hardening::is_tok1b_genesis`). Any other block 0 under that
/// profile (a data directory from another chain, a rehearsal started without its opt-in) is
/// refused before a component is built: it would run the TOK1B profile without the TOK1B rules.
pub fn tok1b_boot_guard(
    chain_id: u64,
    profile: Option<&str>,
    running_genesis: Option<&[u8; 32]>,
    is_tok1b: impl Fn(u64, Option<&[u8; 32]>) -> bool,
) -> anyhow::Result<()> {
    if profile != Some(citrate_economics::tok1b::PROFILE) || is_tok1b(chain_id, running_genesis) {
        return Ok(());
    }
    anyhow::bail!(
        "[chain] genesis_profile = \"{}\" but the loaded block 0 ({}) on chain {chain_id} is not \
         a TOK1B genesis of this build: none is compiled before the network cut (X17), and a \
         rehearsal needs its [chain.tok1b_rehearsal] section and {}=1 to rebuild and register it",
        citrate_economics::tok1b::PROFILE,
        running_genesis
            .map(|g| format!("0x{}", hex::encode(g)))
            .unwrap_or_else(|| "none".into()),
        citrate_consensus::tok1b_hardening::REHEARSAL_OPT_IN_ENV
    )
}

/// The r1007 genesis profile (ADR-2026-11-03 CV-2, S3-6): the r1006 ceremony state with
/// its own note, block 0 rooted under the MPT state root rule. Its block 0 is
/// `citrate_consensus::hardening::R1007_GENESIS`; its rules and chain parameters are the
/// genesis-keyed entries for that hash (docs/consensus/R1007_GENESIS.md).
pub const R1007_PROFILE: &str = "r1007";

/// The ValidatorRegistry binding compiled for the genesis a node runs: r1006 and r1007
/// (block 0 holds the same registry state and producer set) compile it once their
/// producer set is final; any other genesis gets `None` and the env decides
/// ([`resolve_validator_registry`]). Data source: `citrate_economics::r1006` /
/// `citrate_economics::r1007::validator_set_binding` (the compiled validators file).
pub fn compiled_validator_set(
    running_genesis: Option<&[u8; 32]>,
) -> anyhow::Result<Option<([u8; 20], u64)>> {
    use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS};
    match running_genesis {
        Some(g) if *g == R1006_GENESIS => citrate_economics::r1006::validator_set_binding()
            .map_err(|e| anyhow::anyhow!("invalid r1006 genesis: {e}")),
        Some(g) if *g == R1007_GENESIS => citrate_economics::r1007::validator_set_binding()
            .map_err(|e| anyhow::anyhow!("invalid r1007 genesis: {e}")),
        _ => Ok(None),
    }
}

/// On a genesis with compiled chain parameters (r1007), the node's `[checkpoint]`
/// interval, committee size and vote depth may only repeat them: a per-node value would
/// make this node propose, select and vote on other checkpoints than the fleet. `None`
/// (any other genesis): the config decides, as before. Data source: the compiled table
/// `citrate_consensus::genesis_params::GENESIS_CHAIN_PARAMS`.
pub fn check_checkpoint_params(
    params: Option<&citrate_consensus::genesis_params::GenesisChainParams>,
    checkpoint: &crate::config::CheckpointNodeConfig,
) -> anyhow::Result<()> {
    let Some(p) = params else {
        return Ok(());
    };
    let mut bad = Vec::new();
    if checkpoint.interval != p.checkpoint_interval {
        bad.push(format!(
            "interval = {} (compiled {})",
            checkpoint.interval, p.checkpoint_interval
        ));
    }
    if checkpoint.committee_size != p.committee_size {
        bad.push(format!(
            "committee_size = {} (compiled {})",
            checkpoint.committee_size, p.committee_size
        ));
    }
    if checkpoint.vote_depth != p.checkpoint_vote_depth {
        bad.push(format!(
            "vote_depth = {} (compiled {})",
            checkpoint.vote_depth, p.checkpoint_vote_depth
        ));
    }
    if bad.is_empty() {
        return Ok(());
    }
    anyhow::bail!(
        "[checkpoint] {} differs from the chain parameters this genesis compiles; remove the \
         setting (a per-node value would split the fleet's checkpoints)",
        bad.join(", ")
    )
}

/// The start-up guard for the r1007 genesis (pure, unit tested), like
/// [`r1006_boot_guard`]: `running` is the data directory's block 0.
///
/// * profile `r1007` with another (or no) block 0: refused (a fresh data directory is
///   needed);
/// * the r1007 block 0 on another chain id: refused;
/// * the r1007 block 0 while the r1006 ceremony inputs it is built from are not
///   release-ready: refused unless `rehearsal` (`CITRATE_R1006_REHEARSAL=1`);
/// * any other genesis: not this guard's concern.
pub fn r1007_boot_guard(
    chain_id: u64,
    profile: Option<&str>,
    running: Option<&[u8; 32]>,
    readiness: &citrate_economics::r1006::Readiness,
    rehearsal: bool,
) -> anyhow::Result<()> {
    let r1007 = citrate_consensus::hardening::R1007_GENESIS;
    let is_r1007 = running == Some(&r1007);
    if profile == Some(R1007_PROFILE) && !is_r1007 {
        anyhow::bail!(
            "[chain] genesis_profile = \"r1007\" but this data directory's block 0 ({}) is not \
             the r1007 genesis this build compiles ({}). Use a fresh data directory.",
            running.map(hex::encode).unwrap_or_else(|| "missing".into()),
            hex::encode(r1007)
        );
    }
    if !is_r1007 {
        return Ok(());
    }
    if chain_id != 40204 {
        anyhow::bail!("the r1007 genesis runs only on chain 40204 (configured: {chain_id})");
    }
    if readiness.is_release_ready() {
        return Ok(());
    }
    let missing = readiness.missing().join("; ");
    if rehearsal {
        tracing::warn!(
            "r1007 genesis built from a REHEARSAL r1006 state ({R1006_REHEARSAL_ENV}=1): not \
             release-ready: {missing}"
        );
        return Ok(());
    }
    anyhow::bail!(
        "the r1007 genesis in this build is not release-ready: {missing}. It must not start a \
         network. For a local rehearsal only, set {R1006_REHEARSAL_ENV}=1."
    )
}

/// Rehearsal opt-in: lets a node create or run an r1006 genesis that still has
/// placeholders (ceremony inputs, producer set, OrangeSeed). Never set on a network node.
pub const R1006_REHEARSAL_ENV: &str = "CITRATE_R1006_REHEARSAL";

/// Fail closed on an r1006 genesis that is not release-ready. `allow_rehearsal` is the
/// explicit opt-in (`CITRATE_R1006_REHEARSAL=1`); without it every missing piece is named
/// and the node refuses to start.
pub fn check_r1006_bootable(allow_rehearsal: bool) -> anyhow::Result<()> {
    let r = citrate_economics::r1006::readiness()
        .map_err(|e| anyhow::anyhow!("invalid r1006 genesis: {e}"))?;
    if r.is_release_ready() {
        return Ok(());
    }
    let missing = r.missing().join("; ");
    if allow_rehearsal {
        tracing::warn!(
            "r1006 REHEARSAL genesis ({R1006_REHEARSAL_ENV}=1): not release-ready: {missing}"
        );
        return Ok(());
    }
    anyhow::bail!(
        "the r1006 genesis in this build is not release-ready: {missing}. It must not start a \
         network. For a local rehearsal only, set {R1006_REHEARSAL_ENV}=1."
    )
}

/// The start-up guard for the genesis a node is about to run (pure, so it is unit
/// tested): `running` is the data directory's block 0.
///
/// * profile `r1006` with another (or no) block 0: refused (a fresh data directory is
///   needed; the r1006 rules would not apply to that genesis);
/// * the r1006 block 0 on another chain id: refused;
/// * the r1006 block 0 that is not release-ready: refused unless `rehearsal`;
/// * any other genesis: not this guard's concern (an unknown genesis gets no
///   genesis-keyed rule, see `citrate_consensus::hardening::genesis_rule_pin`).
pub fn r1006_boot_guard(
    chain_id: u64,
    profile: Option<&str>,
    running: Option<&[u8; 32]>,
    readiness: &citrate_economics::r1006::Readiness,
    rehearsal: bool,
) -> anyhow::Result<()> {
    let r1006 = citrate_consensus::hardening::R1006_GENESIS;
    let is_r1006 = running == Some(&r1006);
    if profile == Some(R1006_PROFILE) && !is_r1006 {
        anyhow::bail!(
            "[chain] genesis_profile = \"r1006\" but this data directory's block 0 ({}) is not \
             the r1006 genesis this build compiles ({}). Use a fresh data directory.",
            running.map(hex::encode).unwrap_or_else(|| "missing".into()),
            hex::encode(r1006)
        );
    }
    if !is_r1006 {
        return Ok(());
    }
    if chain_id != 40204 {
        anyhow::bail!("the r1006 genesis runs only on chain 40204 (configured: {chain_id})");
    }
    if readiness.is_release_ready() {
        return Ok(());
    }
    let missing = readiness.missing().join("; ");
    if rehearsal {
        tracing::warn!(
            "r1006 REHEARSAL genesis ({R1006_REHEARSAL_ENV}=1): not release-ready: {missing}"
        );
        return Ok(());
    }
    anyhow::bail!(
        "the r1006 genesis in this build is not release-ready: {missing}. It must not start a \
         network. For a local rehearsal only, set {R1006_REHEARSAL_ENV}=1."
    )
}

/// The ValidatorRegistry and activation height a node enforces. On the r1006 genesis with
/// its producer set filled, both are compiled (`compiled`): the env values
/// `CITRATE_VALIDATOR_REGISTRY` / `CITRATE_VALIDATOR_ACTIVATION_HEIGHT` may only repeat
/// them, and anything else refuses to start (a per-node value would split the fleet's
/// view of who may propose). Otherwise (`compiled` = None) the env decides, as before.
pub fn resolve_validator_registry(
    compiled: Option<([u8; 20], u64)>,
    env_registry: Option<&str>,
    env_activation: Option<&str>,
) -> anyhow::Result<Option<([u8; 20], u64)>> {
    let parse_reg = |raw: &str| -> anyhow::Result<[u8; 20]> {
        let b = hex::decode(raw.trim().trim_start_matches("0x"))
            .map_err(|e| anyhow::anyhow!("CITRATE_VALIDATOR_REGISTRY {raw}: {e}"))?;
        <[u8; 20]>::try_from(b.as_slice())
            .map_err(|_| anyhow::anyhow!("CITRATE_VALIDATOR_REGISTRY {raw}: not 20 bytes"))
    };
    let parse_act = |raw: &str| -> anyhow::Result<u64> {
        raw.trim()
            .parse::<u64>()
            .map_err(|e| anyhow::anyhow!("CITRATE_VALIDATOR_ACTIVATION_HEIGHT {raw}: {e}"))
    };
    match compiled {
        Some((reg, act)) => {
            if let Some(raw) = env_registry {
                if parse_reg(raw)? != reg {
                    anyhow::bail!(
                        "CITRATE_VALIDATOR_REGISTRY={raw} is not the ValidatorRegistry the r1006 \
                         ceremony registered (0x{}), the compiled ValidatorRegistry of this \
                         genesis (r1006 and r1007 both compile it); remove it",
                        hex::encode(reg)
                    );
                }
            }
            if let Some(raw) = env_activation {
                if parse_act(raw)? != act {
                    anyhow::bail!(
                        "CITRATE_VALIDATOR_ACTIVATION_HEIGHT={raw} is not this genesis's \
                         compiled activation height {act}; remove it"
                    );
                }
            }
            Ok(Some((reg, act)))
        }
        None => match env_registry {
            None => Ok(None),
            Some(raw) => {
                let reg = parse_reg(raw)?;
                let act = env_activation.map(parse_act).transpose()?.unwrap_or(0);
                Ok(Some((reg, act)))
            }
        },
    }
}

/// A genesis validator set: `(proposer consensus key, stake)` per validator.
pub type GenesisCommittee = Vec<(PublicKey, u128)>;

/// The genesis validator set of the chain whose block 0 is `running_genesis`, as
/// `(proposer consensus key, stake)`: the epoch-0 checkpoint committee's input (spec 06
/// §7). It is compiled with the genesis, never read from config or env, so every node on
/// the same block 0 derives the same epoch-0 committee.
///
/// - r1006: the producer set `validators.json` registers in the ValidatorRegistry at
///   block 0 (`citrate_economics::r1006::genesis_validator_set`); `None` while that set
///   is a placeholder.
/// - r1007: the same set. Its block 0 registers the r1006 producers from the shared
///   validators file (R1007_GENESIS.md §3.3; producer keys are unchanged at r1007).
/// - Any other genesis (or none known): `None`. Such a chain's committees come only from
///   registry snapshots, from S(1) on. A new genesis adds its own arm here from its own
///   compiled validator file.
pub fn genesis_committee_set(
    running_genesis: Option<&[u8; 32]>,
) -> anyhow::Result<Option<GenesisCommittee>> {
    // r1007 registers the r1006 producers in its block 0 (the validators file
    // is shared, R1007_GENESIS.md §3.3), so both geneses compile the same set.
    let compiled = [
        citrate_consensus::hardening::R1006_GENESIS,
        citrate_consensus::hardening::R1007_GENESIS,
    ];
    if !running_genesis.is_some_and(|g| compiled.contains(g)) {
        return Ok(None);
    }
    let set = citrate_economics::r1006::genesis_validator_set()
        .map_err(|e| anyhow::anyhow!("invalid r1006 genesis validator set: {e}"))?;
    Ok(set.map(|v| {
        v.into_iter()
            .map(|(key, stake)| (PublicKey::new(key), stake))
            .collect()
    }))
}

/// Whether the rehearsal opt-in is set in the environment (exactly `1`).
pub fn r1006_rehearsal_from_env() -> bool {
    parse_r1006_rehearsal(std::env::var(R1006_REHEARSAL_ENV).ok().as_deref())
}

/// The opt-in value: exactly `1`; anything else (unset, empty, `true`, ` 1`) is off.
pub fn parse_r1006_rehearsal(v: Option<&str>) -> bool {
    v == Some("1")
}

/// Create genesis block
pub fn create_genesis_block(config: &GenesisConfig) -> Block {
    shared_genesis::create_canonical_genesis_block(config.timestamp)
}

/// Initialize genesis state
pub async fn initialize_genesis_state(
    storage: Arc<StorageManager>,
    executor: Arc<Executor>,
    config: &GenesisConfig,
) -> anyhow::Result<Hash> {
    initialize_genesis_state_with_profile(storage, executor, config, None).await
}

/// Initialize genesis state with an explicit genesis profile selector.
///
/// The `genesis_profile` chooses which economics genesis configuration to use
/// ([`COMPILED_GENESIS_PROFILES`]), on a devnet chain id only:
/// - `Some("team_testnet")`: team testnet with 10 pre-funded validators
/// - `Some("default")` or `None`: devnet accounts
///
/// Refused before any block 0 is built (`citrate_economics::genesis::profile_refusal`,
/// crosswalk X4/X19): every profile, and no profile, on the TOK1B chain id until the TOK1B
/// profile is compiled (N1-3/N1-4, after X17); the 1T-era profiles (testnet_beta, r1006,
/// r1007) and the legacy `mainnet` layout on every chain id.
///
/// Any other name is refused. A profile this build does not compile (a typo, or a
/// network whose genesis is not in this release) must never fall back to the chain-id
/// default: on 40204 that default is another network's release genesis.
pub async fn initialize_genesis_state_with_profile(
    storage: Arc<StorageManager>,
    executor: Arc<Executor>,
    config: &GenesisConfig,
    genesis_profile: Option<&str>,
) -> anyhow::Result<Hash> {
    // A profile this build refuses (crosswalk X4) is refused before any block 0 is built.
    if let Some(why) = citrate_economics::genesis::profile_refusal(config.chain_id, genesis_profile)
    {
        anyhow::bail!(
            "[chain] genesis_profile = {genesis_profile:?} is refused by this build: {why}"
        );
    }

    // N1-4: the `tok1b` profile builds the rehearsal block 0 this process built from the
    // ceremony outputs and registered (`crate::tok1b_genesis::prepare_rehearsal`), else the
    // network cut's compiled TOK1B genesis (`crate::tok1b_genesis::compiled`), on its chain id
    // only.
    let tok1b_built = if genesis_profile == Some(citrate_economics::tok1b::PROFILE) {
        match crate::tok1b_genesis::built_for(config.chain_id) {
            Some(b) => Some(b),
            None if config.chain_id == citrate_consensus::tok1b_cut::CHAIN_ID => {
                Some(crate::tok1b_genesis::compiled()?)
            }
            None => anyhow::bail!(
                "[chain] genesis_profile = \"{}\" compiles the TOK1B genesis of chain {} only \
                 (this config names chain {}). A local rehearsal on another chain builds its \
                 block 0 from the ceremony allocation with [chain.tok1b_rehearsal] and {}=1.",
                citrate_economics::tok1b::PROFILE,
                citrate_consensus::tok1b_cut::CHAIN_ID,
                config.chain_id,
                citrate_consensus::tok1b_hardening::REHEARSAL_OPT_IN_ENV
            ),
        }
    } else {
        None
    };

    // Create genesis block. r1007 is stamped at ceremony time
    // (`citrate_economics::r1007::GENESIS_TIMESTAMP`), not at the canonical timestamp; a TOK1B
    // block 0 at the ceremony's genesis timestamp.
    let mut genesis = if genesis_profile == Some(R1007_PROFILE) {
        shared_genesis::create_canonical_genesis_block(citrate_economics::r1007::GENESIS_TIMESTAMP)
    } else if let Some(b) = tok1b_built {
        shared_genesis::create_canonical_genesis_block(b.timestamp)
    } else {
        create_genesis_block(config)
    };

    // Select economics genesis config based on explicit profile or chain_id fallback
    let economics_config = match genesis_profile {
        Some("default") => {
            tracing::info!("Using default devnet genesis profile");
            EconomicsGenesisConfig::default()
        }
        Some("team_testnet") => {
            tracing::info!("Using team_testnet genesis profile (10 pre-funded validators)");
            EconomicsGenesisConfig::team_testnet_genesis()
        }
        Some("testnet_beta") => {
            tracing::info!("Using testnet_beta genesis profile");
            EconomicsGenesisConfig::testnet_beta()
        }
        Some("mainnet") => {
            tracing::info!("Using mainnet genesis profile");
            EconomicsGenesisConfig::mainnet()
                .map_err(|e| anyhow::anyhow!("invalid mainnet genesis: {e}"))?
        }
        Some(R1006_PROFILE) => {
            tracing::info!("Using r1006 genesis profile (genesis from ceremony state)");
            EconomicsGenesisConfig::r1006()
                .map_err(|e| anyhow::anyhow!("invalid r1006 genesis: {e}"))?
        }
        Some(R1007_PROFILE) => {
            tracing::info!(
                "Using r1007 genesis profile (r1006 ceremony state, MPT state root from block 0)"
            );
            EconomicsGenesisConfig::r1007()
                .map_err(|e| anyhow::anyhow!("invalid r1007 genesis: {e}"))?
        }
        Some(_) if tok1b_built.is_some() => {
            tracing::info!("Using the TOK1B genesis built from the ceremony allocation");
            tok1b_built
                .map(|b| b.config.clone())
                .ok_or_else(|| anyhow::anyhow!("TOK1B rehearsal block 0 vanished"))?
        }
        Some(other) => {
            anyhow::bail!(
                "[chain] genesis_profile = {other:?} is not compiled into this build (known: \
                 {}); refusing to build a genesis instead of falling back to the chain-id \
                 default",
                COMPILED_GENESIS_PROFILES.join(", ")
            );
        }
        // No profile: the devnet default. On the TOK1B chain id `profile_refusal` has
        // already refused it (the chain-id default was testnet_beta there).
        None => EconomicsGenesisConfig::default(),
    };

    // Use the SHARED genesis initialization function.
    // This is the single source of truth — both standalone node and GUI call
    // the same function to ensure identical state roots and genesis hashes.
    // Invariant: DeterministicGenesis (from GenesisSafetyAcrossNodes.tla)
    let state_root_bytes =
        citrate_economics::genesis::initialize_shared_genesis_state(&executor, &economics_config)
            .map_err(|e| anyhow::anyhow!("invalid shared genesis configuration: {e}"))?;

    // The shared genesis function initializes the configured account set.
    // Legacy initial_accounts are NOT applied because they would produce a
    // different state root than the GUI's shared genesis.
    // This satisfies the DeterministicGenesis invariant from GenesisSafetyAcrossNodes.tla.
    if !config.initial_accounts.is_empty() {
        tracing::info!(
            "Skipping {} legacy initial_accounts (shared genesis function handles all accounts)",
            config.initial_accounts.len()
        );
    }

    genesis.state_root = Hash::new(state_root_bytes);

    // Calculate block hash
    genesis.header.block_hash = calculate_block_hash(&genesis);
    // The stored block 0 is exactly the one the builder's hash names (and that the TOK1B
    // tables were registered for).
    if let Some(b) = tok1b_built {
        if *genesis.header.block_hash.as_bytes() != b.genesis_hash {
            anyhow::bail!(
                "TOK1B block 0 built here (0x{}) is not the registered rehearsal genesis (0x{})",
                hex::encode(genesis.header.block_hash.as_bytes()),
                hex::encode(b.genesis_hash)
            );
        }
    }

    // Store genesis block in persistent storage
    storage.blocks.put_block(&genesis)?;

    tracing::info!(
        "Genesis block created: {:?} at height 0",
        hex::encode(&genesis.header.block_hash.as_bytes()[..8])
    );

    Ok(genesis.header.block_hash)
}

/// Initialize genesis state with DAG tracking
///
/// This variant also stores the genesis block in the DAG store for consensus tracking.
/// The DagStore maintains the DAG structure for GhostDAG consensus.
#[allow(dead_code)]
pub async fn initialize_genesis_with_dag(
    storage: Arc<StorageManager>,
    executor: Arc<Executor>,
    dag_store: Arc<DagStore>,
    config: &GenesisConfig,
) -> anyhow::Result<Hash> {
    // Use the base initialization
    let genesis_hash = initialize_genesis_state(storage.clone(), executor, config).await?;

    // Retrieve genesis block and add to DAG store
    if let Ok(Some(genesis_block)) = storage.blocks.get_block(&genesis_hash) {
        dag_store.store_block(genesis_block.clone()).await?;
        tracing::info!(
            "Genesis block added to DAG store: {:?}",
            hex::encode(&genesis_hash.as_bytes()[..8])
        );
    } else {
        tracing::warn!("Failed to retrieve genesis block for DAG store");
    }

    Ok(genesis_hash)
}

/// The MPT state root rule is process-wide, so the r1007 genesis builds in tests run in a
/// child process (the split_heal pattern): the parent's tests keep the legacy root. Any
/// test that needs the r1007 block 0 built by the node path runs
/// `genesis::tests::r1007_child_build_after_publication` with this set.
#[cfg(test)]
pub(crate) const R1007_CHILD_ENV: &str = "CITRATE_R1007_GENESIS_CHILD";

/// The compiled TOK1B genesis (network cut) builds under the MPT rule, which is process-wide, so
/// its node-path tests run in a child process too (as the r1007 ones): [`tok1b_cut_child`].
#[cfg(test)]
pub(crate) const TOK1B_CUT_CHILD_ENV: &str = "CITRATE_TOK1B_CUT_CHILD";

/// Run the test `test` of this binary alone in a child process with [`TOK1B_CUT_CHILD_ENV`] set
/// (the child returns at once without it) and require that it passed.
#[cfg(test)]
pub(crate) fn tok1b_cut_child(test: &str) {
    let exe = std::env::current_exe().expect("exe");
    let out = std::process::Command::new(exe)
        .args([test, "--exact", "--nocapture", "--test-threads=1"])
        .env(TOK1B_CUT_CHILD_ENV, "1")
        .env_remove(citrate_execution::mpt_state_root::MPT_STATE_ROOT_ENV)
        .output()
        .expect("spawn child");
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(
        out.status.success() && stdout.contains("1 passed"),
        "child {test} failed:\n{stdout}\n{}",
        String::from_utf8_lossy(&out.stderr)
    );
}

#[cfg(test)]
mod tests {
    use super::*;

    async fn build_profile(chain_id: u64, profile: Option<&str>) -> anyhow::Result<[u8; 32]> {
        use citrate_execution::StateDB;
        use citrate_storage::pruning::PruningConfig;
        let dir = tempfile::tempdir()?;
        let st = Arc::new(StorageManager::new(dir.path(), PruningConfig::default())?);
        let ex = Arc::new(Executor::with_storage_and_chain_id(
            Arc::new(StateDB::new()),
            Some(st.state.clone()),
            chain_id,
        ));
        let cfg = GenesisConfig {
            chain_id,
            ..Default::default()
        };
        let h = initialize_genesis_state_with_profile(st, ex, &cfg, profile).await?;
        Ok(*h.as_bytes())
    }

    async fn build_with_profile(chain_id: u64, profile: Option<&str>) -> anyhow::Result<Hash> {
        build_profile(chain_id, profile).await.map(Hash::new)
    }

    #[test]
    fn r1006_boot_guard_cases() {
        use citrate_economics::r1006::Readiness;
        let r1006 = citrate_consensus::hardening::R1006_GENESIS;
        let r1005 = citrate_consensus::hardening::RELEASE_GENESIS[0].1;
        let unknown = [0x42u8; 32];
        let ready = Readiness {
            inputs_final: true,
            validators_final: true,
            orangeseed_present: true,
        };
        let not_ready = Readiness {
            validators_final: false,
            ..ready.clone()
        };
        let g =
            |p, run: Option<&[u8; 32]>, r: &Readiness, reh| r1006_boot_guard(40204, p, run, r, reh);
        // Release-ready r1006: boots without the opt-in.
        assert!(g(Some("r1006"), Some(&r1006), &ready, false).is_ok());
        // Not release-ready: refused, naming what is missing, unless it is a rehearsal.
        let e = g(Some("r1006"), Some(&r1006), &not_ready, false)
            .unwrap_err()
            .to_string();
        assert!(
            e.contains("not release-ready") && e.contains("producer set"),
            "{e}"
        );
        assert!(g(Some("r1006"), Some(&r1006), &not_ready, true).is_ok());
        // The r1006 block 0 is guarded whatever the configured profile says.
        assert!(g(None, Some(&r1006), &not_ready, false).is_err());
        // Profile r1006 on another genesis (r1005's, an unknown one, none): refused.
        for run in [Some(&r1005), Some(&unknown), None] {
            let e = g(Some("r1006"), run, &ready, true).unwrap_err().to_string();
            assert!(e.contains("is not the r1006 genesis"), "{e}");
        }
        // Another profile on another genesis: not this guard's concern.
        assert!(g(Some("testnet_beta"), Some(&r1005), &not_ready, false).is_ok());
        assert!(g(Some("default"), Some(&unknown), &not_ready, false).is_ok());
        // The r1006 block 0 on another chain id: refused.
        assert!(r1006_boot_guard(1337, Some("r1006"), Some(&r1006), &ready, false).is_err());
    }

    #[test]
    fn the_r1006_validator_set_is_compiled_not_per_node() {
        let reg = [0xAB; 20];
        let hex_reg = format!("0x{}", hex::encode(reg));
        let c = Some((reg, 1_000));
        assert_eq!(resolve_validator_registry(c, None, None).unwrap(), c);
        assert_eq!(
            resolve_validator_registry(c, Some(&hex_reg), Some("1000")).unwrap(),
            c
        );
        assert!(resolve_validator_registry(c, Some("0x".to_owned().as_str()), None).is_err());
        let other = format!("0x{}", hex::encode([0xCD; 20]));
        let e = resolve_validator_registry(c, Some(&other), None)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not the ValidatorRegistry the r1006"), "{e}");
        let e = resolve_validator_registry(c, None, Some("800"))
            .unwrap_err()
            .to_string();
        assert!(e.contains("compiled activation height 1000"), "{e}");
        // Not compiled (another genesis, or a placeholder set): the env decides.
        assert_eq!(resolve_validator_registry(None, None, None).unwrap(), None);
        assert_eq!(
            resolve_validator_registry(None, Some(&other), Some("2000")).unwrap(),
            Some(([0xCD; 20], 2000))
        );
        assert!(resolve_validator_registry(None, Some("zz"), None).is_err());
    }

    #[test]
    fn the_rehearsal_opt_in_is_exactly_one() {
        assert!(parse_r1006_rehearsal(Some("1")));
        for v in [
            None,
            Some(""),
            Some("0"),
            Some("true"),
            Some("yes"),
            Some(" 1"),
            Some("1 "),
        ] {
            assert!(!parse_r1006_rehearsal(v), "{v:?}");
        }
    }

    /// r1006 must not reproduce r1005's block 0: the two networks are told apart by
    /// genesis hash (K6, the UI truth contract, the handshake), and r1005's compiled
    /// checkpoints are keyed by r1005's genesis, so they must not reach r1006.
    #[tokio::test]
    async fn the_1t_era_profiles_are_refused_under_the_tok1b_cap() {
        // TOK1B E0-5 / crosswalk X4: testnet_beta (r1005), r1006 and r1007 allocate 1T SALT;
        // this build carries the 1B cap and refuses them by name (and the chain-id
        // fallback on 40204, which was testnet_beta), before any block 0 is built.
        for p in [
            Some("testnet_beta"),
            Some(R1006_PROFILE),
            Some(R1007_PROFILE),
            None,
        ] {
            let e = match build_with_profile(40204, p).await {
                Ok(h) => panic!(
                    "genesis_profile {p:?} built block 0 {} instead of being refused",
                    hex::encode(h.as_bytes())
                ),
                Err(e) => format!("{e:#}"),
            };
            assert!(e.contains("refused by this build"), "{p:?}: {e}");
            assert!(e.contains("TOK1B"), "{p:?}: {e}");
        }
        // Off 40204 the chain-id fallback is the devnet default, which still builds.
        build_with_profile(1337, None)
            .await
            .expect("the devnet default builds");
    }

    /// A profile this build does not compile (for example `r1006` before its genesis
    /// lands, or a typo) is refused. It must never fall back to the chain-id default,
    /// which on 40204 is the release genesis of another network.
    #[tokio::test]
    async fn an_unknown_genesis_profile_is_refused_not_inferred() {
        for p in ["R1006", "testnet-beta", "TESTNET_BETA", "", "default "] {
            let e = match build_with_profile(40204, Some(p)).await {
                Ok(h) => panic!(
                    "genesis_profile {p:?} built block 0 {} instead of being refused",
                    hex::encode(h.as_bytes())
                ),
                Err(e) => format!("{e:#}"),
            };
            assert!(e.contains("genesis_profile"), "{e}");
        }
    }

    /// Crosswalk X4/X19 (lead decision 2026-11-30, chain#541 TOK-REV-5 finding 1): on the
    /// TOK1B chain id this build builds the `tok1b` profile and nothing else, so one release
    /// has exactly one buildable 40204 block 0: the network cut's compiled TOK1B genesis. The
    /// legacy `mainnet` layout is refused on every chain id.
    #[tokio::test]
    async fn only_the_tok1b_profile_may_build_on_the_tok1b_chain_id() {
        let tok1b = citrate_economics::tok1b::PROFILE;
        for p in [None, Some("default"), Some("team_testnet"), Some("mainnet")] {
            let e = match build_with_profile(40204, p).await {
                Ok(h) => panic!(
                    "genesis_profile {p:?} built a 40204 block 0 {} that is not the TOK1B one",
                    hex::encode(h.as_bytes())
                ),
                Err(e) => format!("{e:#}"),
            };
            assert!(e.contains("genesis_profile"), "{p:?}: {e}");
        }
        let e = build_with_profile(crate::config::DEV_CHAIN_ID, Some("mainnet"))
            .await
            .expect_err("the legacy mainnet layout is refused on every chain id");
        assert!(format!("{e:#}").contains("refused by this build"), "{e:#}");
        assert!(!COMPILED_GENESIS_PROFILES.contains(&"mainnet"));
        assert!(COMPILED_GENESIS_PROFILES.contains(&tok1b));
        // The tok1b build itself (MPT rule, process-wide) runs in a child:
        // the_tok1b_profile_builds_the_compiled_cut_genesis_on_its_chain_only.
    }

    /// The network cut (B-2): with no rehearsal registered (a production build, and this test
    /// binary), the `tok1b` profile builds exactly the compiled TOK1B genesis under the rule
    /// main.rs publishes for it, on its chain id only, and the compiled hash is the one the node
    /// resolves its rules for. In a child process (the MPT rule is process-wide).
    #[test]
    fn the_tok1b_profile_builds_the_compiled_cut_genesis_on_its_chain_only() {
        super::tok1b_cut_child("genesis::tests::tok1b_cut_child_builds_the_compiled_genesis");
    }

    #[test]
    fn tok1b_cut_child_builds_the_compiled_genesis() {
        if std::env::var(super::TOK1B_CUT_CHILD_ENV).is_err() {
            return;
        }
        let tok1b = citrate_economics::tok1b::PROFILE;
        crate::publish_mpt_rule_for_genesis_build(40204, Some(tok1b), None)
            .expect("the TOK1B rule publishes");
        assert_eq!(
            citrate_execution::mpt_state_root::mpt_state_root_height(),
            Some(0)
        );
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let h = rt
            .block_on(build_with_profile(40204, Some(tok1b)))
            .expect("the compiled TOK1B genesis builds on 40204");
        assert_eq!(*h.as_bytes(), citrate_consensus::tok1b_cut::GENESIS);
        assert!(citrate_consensus::hardening::check_genesis_chain(
            40204,
            &citrate_consensus::tok1b_cut::GENESIS
        )
        .is_ok());
        let e = rt
            .block_on(build_with_profile(crate::config::DEV_CHAIN_ID, Some(tok1b)))
            .expect_err("the compiled TOK1B genesis is chain 40204's only");
        assert!(format!("{e:#}").contains("chain 40204 only"), "{e:#}");
        assert_eq!(
            compiled_genesis_for_profile(Some(tok1b)),
            Some(citrate_consensus::tok1b_cut::GENESIS)
        );
        let built = crate::tok1b_genesis::compiled().expect("the compiled genesis builds");
        assert_eq!(built.genesis_hash, citrate_consensus::tok1b_cut::GENESIS);
        assert_eq!(
            built.timestamp,
            citrate_consensus::tok1b_cut::GENESIS_TIMESTAMP
        );
        assert!(citrate_consensus::tok1b_hardening::is_tok1b_genesis(
            40204,
            Some(&citrate_consensus::tok1b_cut::GENESIS)
        ));
    }

    /// N1-4 (GENESIS-NODE): a node configured for the `tok1b` profile runs only on a TOK1B
    /// block 0 (compiled, or the rehearsal this process built and registered); any other
    /// block 0 under that profile is refused before a component is built. Other profiles are
    /// not this guard's concern.
    #[test]
    fn tok1b_boot_guard_cases() {
        let tok1b = Some(citrate_economics::tok1b::PROFILE);
        let mine = [0x5a; 32];
        let is_tok1b = |c: u64, g: Option<&[u8; 32]>| c == 40204 && g == Some(&mine);
        assert!(tok1b_boot_guard(40204, tok1b, Some(&mine), is_tok1b).is_ok());
        for run in [
            Some(&citrate_consensus::hardening::R1007_GENESIS),
            Some(&[0x5b; 32]),
            None,
        ] {
            let e = tok1b_boot_guard(40204, tok1b, run, is_tok1b)
                .expect_err("tok1b profile on a non-TOK1B block 0")
                .to_string();
            assert!(e.contains("not a TOK1B genesis"), "{e}");
        }
        assert!(tok1b_boot_guard(1337, tok1b, Some(&mine), is_tok1b).is_err());
        assert!(tok1b_boot_guard(1337, Some("default"), Some(&[0x5b; 32]), is_tok1b).is_ok());
        assert!(tok1b_boot_guard(40204, None, None, is_tok1b).is_ok());
    }

    /// Negative control: the dev profiles, and no profile at all, still build on a devnet
    /// chain id (X19).
    #[tokio::test]
    async fn known_genesis_profiles_still_build() {
        for p in [None, Some("default"), Some("team_testnet")] {
            build_with_profile(crate::config::DEV_CHAIN_ID, p)
                .await
                .expect("dev profile builds on the devnet chain id");
        }
    }

    /// The node's default genesis config (what tests and `init` start from) is a devnet
    /// one, never the TOK1B chain id (X19).
    #[test]
    fn the_default_genesis_config_is_a_devnet_one() {
        assert_eq!(
            GenesisConfig::default().chain_id,
            crate::config::DEV_CHAIN_ID
        );
        assert_eq!(
            crate::config::DEV_CHAIN_ID,
            citrate_economics::genesis::DEVNET_CHAIN_ID
        );
    }

    /// Crosswalk X17 merge order (chain#541 review note; first lead 06:05Z): the TOK1B
    /// block 0 already holds the whole 1e27-grain cap, so a node that MINTS emission would
    /// exceed MAX_SUPPLY at its first reward. The `tok1b` profile may be compiled only once
    /// emission debits the EMISSION_POOL account (TOK-EMIT chain#535 plus the E1 wiring).
    /// Probe: one accepting block's settlement through the node's ONE emission rule
    /// (`canonical_emission`, shared by the producer and every applier) on a state where
    /// the EMISSION_POOL account holds its bucket; if the total of the touched accounts
    /// grows, emission mints. The E1 wiring changes what this probe sees (or the probe must
    /// move with it to the live path, under the TOK1B genesis): it fails closed.
    ///
    /// The network cut compiles `tok1b` with the pool-debit rule (chain#645): the compiled TOK1B
    /// genesis must resolve that rule (its emission profile is compiled and the rule accepts it),
    /// so its settlement never takes the legacy minting path; the rule's no-mint property under
    /// the real executor is citrate-economics `tests/tok1b_supply_cap.rs` (process-wide rule, so
    /// it runs there under its lock, not in this binary). The legacy probe stays as the negative
    /// control: the legacy settlement still mints, so a TOK1B genesis without the rule would.
    #[tokio::test]
    async fn tok1b_is_compiled_only_after_emission_debits_the_pool() {
        let mints = emission_mints_on_a_settled_block().await;
        assert!(
            mints,
            "the probe no longer sees the legacy minting emission (X17: see above)"
        );
        if COMPILED_GENESIS_PROFILES.contains(&citrate_economics::tok1b::PROFILE) {
            let (chain, genesis) = (
                citrate_consensus::tok1b_cut::CHAIN_ID,
                citrate_consensus::tok1b_cut::GENESIS,
            );
            let profile =
                citrate_consensus::tok1b_profile::emission_profile_for_genesis(chain, &genesis);
            assert!(
                profile.is_some(),
                "the tok1b profile is compiled without an emission profile (X17): block 0 holds \
                 the 1e27 cap, so a minting settlement would exceed MAX_SUPPLY"
            );
            let rule = citrate_economics::tok1b_emission::resolve_rule(profile, true)
                .expect("the compiled emission profile resolves the pool-debit rule");
            assert!(
                rule.is_some(),
                "the compiled TOK1B genesis runs the pool-debit rule"
            );
        }
    }

    /// Whether settling one accepting block with a blue member creates SALT (see
    /// [`tok1b_is_compiled_only_after_emission_debits_the_pool`]).
    async fn emission_mints_on_a_settled_block() -> bool {
        use citrate_consensus::acceptance::InclusionColor;
        use citrate_consensus::types::BlockBuilder;
        use citrate_execution::acceptance::AcceptedBlock;
        use citrate_execution::types::Address;
        use citrate_execution::StateDB;
        use primitive_types::U256;
        let ex = Executor::with_chain_id(Arc::new(StateDB::new()), crate::config::DEV_CHAIN_ID);
        let pool = citrate_economics::tok1b::EMISSION_POOL_ADDRESS;
        let pool_grains =
            citrate_economics::tok1b::bucket_grains(citrate_economics::tok1b::EMISSION_BUCKET)
                .expect("the EMISSION_POOL bucket");
        ex.set_balance(&Address(pool.0), U256::from(pool_grains));
        let coinbase = [0x77u8; 20];
        let blue = BlockBuilder::new()
            .height(1)
            .coinbase(coinbase)
            .proposer(PublicKey::new([0x55; 32]))
            .build_unhashed();
        let header = BlockBuilder::new().height(2).build_unhashed().header;
        let calc = citrate_economics::RewardCalculator::new(
            crate::canonical_apply::canonical_reward_config(),
        );
        let emission = |h: u64,
                        t: &[citrate_consensus::types::Transaction],
                        r: &[citrate_execution::types::TransactionReceipt]| {
            crate::canonical_apply::canonical_emission(&calc, h, t, r)
        };
        let treasury = crate::canonical_apply::canonical_reward_config().treasury_address;
        let touched = |ex: &Executor| {
            [Address(pool.0), Address(coinbase), treasury]
                .iter()
                .fold(U256::zero(), |acc, a| acc + ex.get_balance(a))
        };
        let before = touched(&ex);
        ex.execute_mergeset(
            &header,
            &[AcceptedBlock {
                block: &blue,
                color: InclusionColor::Blue,
            }],
            &emission,
            std::collections::HashMap::new(),
        )
        .await
        .expect("settles");
        touched(&ex) > before
    }

    #[test]
    fn test_genesis_block_height_zero() {
        let config = GenesisConfig::default();
        let block = create_genesis_block(&config);

        assert_eq!(block.header.height, 0);
    }

    #[test]
    fn test_genesis_block_deterministic_hash() {
        let config = GenesisConfig::default();
        let block_a = create_genesis_block(&config);
        let block_b = create_genesis_block(&config);

        // calculate_block_hash is deterministic for identical inputs
        let hash_a = calculate_block_hash(&block_a);
        let hash_b = calculate_block_hash(&block_b);

        assert_eq!(
            hash_a, hash_b,
            "Same GenesisConfig must produce same block hash"
        );
    }

    #[test]
    fn test_genesis_canonical_timestamp() {
        // 2026-01-01T00:00:00Z
        assert_eq!(CANONICAL_GENESIS_TIMESTAMP, 1_767_225_600);

        // Verify default config uses this timestamp
        let config = GenesisConfig::default();
        assert_eq!(config.timestamp, CANONICAL_GENESIS_TIMESTAMP);
    }

    #[test]
    fn test_genesis_block_no_parents() {
        let config = GenesisConfig::default();
        let block = create_genesis_block(&config);

        assert!(
            block.header.merge_parent_hashes.is_empty(),
            "Genesis block must have no merge parents"
        );
        assert_eq!(
            block.header.selected_parent_hash,
            Hash::default(),
            "Genesis block must have zero selected parent"
        );
    }

    /// The canonical genesis as `initialize_genesis_state_with_profile` stores it:
    /// state root set, block hash from `calculate_block_hash` (the canonical
    /// genesis encoding).
    fn stored_genesis() -> Block {
        let mut g = create_genesis_block(&GenesisConfig::default());
        g.state_root = Hash::new([0x5A; 32]);
        g.header.block_hash = calculate_block_hash(&g);
        g
    }

    /// CV-9 / H5: at startup the node re-offers the genesis it stored to the
    /// strict production DAG store (`seed_genesis`, and the eager load when
    /// nothing is pruned). Configured by its hash, genesis is exempt from the
    /// proposer/VRF admission checks. Before the fix the exemption also
    /// required `verify_hash()`, which recomputes the hash with the block-hash
    /// encoding, while genesis is hashed with the canonical genesis encoding,
    /// so the exemption never held and the store refused genesis with "zero
    /// proposer public key".
    #[tokio::test]
    async fn genesis_reoffered_to_strict_store_is_exempt() {
        let genesis = stored_genesis();
        assert!(
            !genesis.verify_hash(),
            "fixture: the stored genesis is hashed with the canonical genesis encoding"
        );
        let dag = DagStore::new(); // strict VRF, as start_node builds it
        dag.set_configured_genesis(genesis.header.block_hash);
        dag.set_slot_origin(&genesis.header)
            .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
        dag.store_block(genesis.clone())
            .await
            .expect("the configured genesis must be admitted by the strict store");
        // Re-offered again (a second startup pass): already present, not invalid.
        let again = dag.store_block(genesis).await;
        assert!(
            matches!(again, Err(citrate_consensus::DagStoreError::BlockExists(_))),
            "a re-offered genesis must be BlockExists, got {again:?}"
        );
    }

    /// The exemption is by identity, not by the hash field: a height-0 block
    /// that names the configured hash but carries other content is not genesis.
    #[tokio::test]
    async fn a_block_that_only_names_the_genesis_hash_is_not_exempt() {
        let genesis = stored_genesis();
        // Content the canonical genesis hash binds, changed.
        let mut forged_root = genesis.clone();
        forged_root.state_root = Hash::new([0x6B; 32]);
        // Content it does not bind (the proposer), changed: a non-inert genesis.
        let mut forged_proposer = genesis.clone();
        forged_proposer.header.proposer_pubkey = PublicKey::new([0x77; 32]);
        for (name, forged) in [("state root", forged_root), ("proposer", forged_proposer)] {
            assert!(
                !forged.is_configured_genesis(Some(genesis.header.block_hash)),
                "a genesis with a forged {name} passed as the configured genesis"
            );
            let dag = DagStore::new();
            dag.set_configured_genesis(genesis.header.block_hash);
            dag.set_slot_origin(&genesis.header)
                .expect("r1007 G9: bind the slot origin from genesis, as start_node does");
            assert!(
                dag.store_block(forged).await.is_err(),
                "the strict store admitted a genesis with a forged {name}"
            );
        }
    }

    // ---- r1007 (ADR-2026-11-03 CV-2, S3-6; docs/consensus/R1007_GENESIS.md) ----

    use super::R1007_CHILD_ENV;

    fn r1007_child(test: &str) {
        let exe = std::env::current_exe().expect("exe");
        let out = std::process::Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(R1007_CHILD_ENV, "1")
            .env_remove(citrate_execution::mpt_state_root::MPT_STATE_ROOT_ENV)
            .output()
            .expect("spawn child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "child {test} failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    #[test]
    fn the_r1007_profile_is_compiled_to_its_block_0() {
        use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS};
        assert_eq!(
            compiled_genesis_for_profile(Some(R1007_PROFILE)),
            Some(R1007_GENESIS)
        );
        assert_eq!(
            compiled_genesis_for_profile(Some(R1006_PROFILE)),
            Some(R1006_GENESIS)
        );
        for p in [None, Some("default"), Some("testnet_beta"), Some("R1007")] {
            assert_eq!(compiled_genesis_for_profile(p), None, "{p:?}");
        }
    }

    /// The node's genesis build for profile `r1007`: the MPT rule is published for the
    /// block 0 the profile compiles (main.rs `publish_mpt_rule_for_genesis_build`), and the
    /// build then produces exactly `R1007_GENESIS` (the fresh-keys alloc, D-K3 done).
    #[test]
    fn r1007_profile_builds_the_pinned_block_0_under_the_published_rule() {
        r1007_child("genesis::tests::r1007_child_build_after_publication");
    }

    #[test]
    fn r1007_child_build_after_publication() {
        if std::env::var(R1007_CHILD_ENV).is_err() {
            return;
        }
        crate::publish_mpt_rule_for_genesis_build(40204, Some(R1007_PROFILE), None)
            .expect("the r1007 rule publishes");
        assert_eq!(
            citrate_execution::mpt_state_root::mpt_state_root_height(),
            Some(0)
        );
        let rt = tokio::runtime::Runtime::new().expect("rt");
        // TOK1B E0-5: with the rule published, the r1007 build is still refused by the
        // 1B cap; R1007_GENESIS stays pinned as a prior genesis only.
        let e = rt
            .block_on(build_profile(40204, Some(R1007_PROFILE)))
            .expect_err("r1007 is refused under the TOK1B cap")
            .to_string();
        assert!(e.contains("refused by this build"), "{e}");
        // A configured per-node height that disagrees with the compiled one is refused.
        assert!(
            crate::publish_mpt_rule_for_genesis_build(40204, Some(R1007_PROFILE), Some(5)).is_err()
        );
    }

    /// Without the rule published (a caller that skipped the publication) the r1007 build
    /// is refused, never built under the legacy root. Under D-K3 the pending keys refuse
    /// it first; the MPT guard on the layout itself is
    /// `r1007_genesis_state_refuses_to_build_without_the_mpt_rule` (economics).
    #[test]
    fn r1007_profile_build_refuses_without_the_published_rule() {
        r1007_child("genesis::tests::r1007_child_build_without_publication");
    }

    #[test]
    fn r1007_child_build_without_publication() {
        if std::env::var(R1007_CHILD_ENV).is_err() {
            return;
        }
        citrate_execution::mpt_state_root::set_mpt_state_root_height(None);
        let rt = tokio::runtime::Runtime::new().expect("rt");
        let e = rt
            .block_on(build_profile(40204, Some(R1007_PROFILE)))
            .expect_err("refused")
            .to_string();
        assert!(e.contains("refused by this build"), "{e}");
    }

    /// S3-6 genesis tripwire (fed#465 §7.1), retired with r1007: the r1007 block-0 state
    /// can no longer be built under the TOK1B cap, so its `activeSet()` cannot be read.
    /// The TOK1B block-0 committee check moves to ValidatorRegistryV2 with GEN-S1 N1-3.
    /// What stays checkable: the compiled r1007 epoch-0 committee is still the seven
    /// producers of the validators file, and the r1007 profile is refused.
    #[test]
    fn r1007_block0_active_set_is_the_genesis_committee() {
        assert!(matches!(
            EconomicsGenesisConfig::r1007(),
            Err(citrate_economics::genesis::GenesisError::Retired(_))
        ));
        let compiled = genesis_committee_set(Some(&citrate_consensus::hardening::R1007_GENESIS))
            .expect("validators file")
            .expect("the r1007 epoch-0 committee");
        assert_eq!(compiled.len(), 7, "the seven producers");
    }

    /// The node builds the r1007 block 0 at the r1007 genesis timestamp (the ceremony
    /// stamps it), not at the shared canonical one its GenesisConfig carries.
    #[test]
    fn the_r1007_profile_stamps_block_0_with_the_r1007_genesis_timestamp() {
        let src = include_str!("genesis.rs");
        let build = src
            .find("pub async fn initialize_genesis_state_with_profile(")
            .expect("the profile build");
        let rest = &src[build..];
        let body = &rest[..rest.find("\n}\n").expect("the function ends")];
        assert!(
            body.contains("citrate_economics::r1007::GENESIS_TIMESTAMP"),
            "the r1007 profile must use r1007::GENESIS_TIMESTAMP for block 0"
        );
    }

    #[test]
    fn r1007_boot_guard_cases() {
        use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS, RELEASE_GENESIS};
        use citrate_economics::r1006::Readiness;
        let r1005 = RELEASE_GENESIS[0].1;
        let ready = Readiness {
            inputs_final: true,
            validators_final: true,
            orangeseed_present: true,
        };
        let not_ready = Readiness {
            validators_final: false,
            ..ready.clone()
        };
        let g =
            |p, run: Option<&[u8; 32]>, r: &Readiness, reh| r1007_boot_guard(40204, p, run, r, reh);
        assert!(g(Some("r1007"), Some(&R1007_GENESIS), &ready, false).is_ok());
        let e = g(Some("r1007"), Some(&R1007_GENESIS), &not_ready, false)
            .unwrap_err()
            .to_string();
        assert!(e.contains("not release-ready"), "{e}");
        assert!(g(Some("r1007"), Some(&R1007_GENESIS), &not_ready, true).is_ok());
        assert!(g(None, Some(&R1007_GENESIS), &not_ready, false).is_err());
        // Profile r1007 on another block 0 (r1006's, r1005's, unknown, none): refused.
        for run in [Some(&R1006_GENESIS), Some(&r1005), Some(&[0x42; 32]), None] {
            let e = g(Some("r1007"), run, &ready, true).unwrap_err().to_string();
            assert!(e.contains("is not the r1007 genesis"), "{e}");
        }
        // The r1007 block 0 under another profile name still runs (the name is display).
        assert!(g(Some("r1006"), Some(&R1007_GENESIS), &ready, false).is_ok());
        assert!(g(Some("testnet_beta"), Some(&r1005), &not_ready, false).is_ok());
        assert!(
            r1007_boot_guard(1337, Some("r1007"), Some(&R1007_GENESIS), &ready, false).is_err()
        );
        // And the r1006 guard leaves the r1007 block 0 alone.
        assert!(r1006_boot_guard(40204, None, Some(&R1007_GENESIS), &not_ready, false).is_ok());
    }

    /// The same producer set, the same ValidatorRegistry, compiled: on r1007 the env may
    /// only repeat it, as on r1006, so registry snapshots and the finality committee form
    /// from the same set on every node.
    #[test]
    fn the_r1007_validator_set_is_compiled_like_r1006() {
        use citrate_consensus::hardening::{R1006_GENESIS, R1007_GENESIS};
        let r7 = compiled_validator_set(Some(&R1007_GENESIS)).expect("binding");
        let r6 = compiled_validator_set(Some(&R1006_GENESIS)).expect("binding");
        assert!(r7.is_some(), "r1007 compiles its registry binding");
        assert_eq!(r7, r6, "same registry, same activation height");
        assert_eq!(
            compiled_validator_set(Some(&[0x42; 32])).expect("none"),
            None
        );
        assert_eq!(compiled_validator_set(None).expect("none"), None);
        let (reg, act) = r7.expect("some");
        let e =
            resolve_validator_registry(r7, Some(&format!("0x{}", hex::encode([0xCD; 20]))), None)
                .unwrap_err()
                .to_string();
        assert!(e.contains("compiled ValidatorRegistry"), "{e}");
        assert_eq!(
            resolve_validator_registry(
                r7,
                Some(&format!("0x{}", hex::encode(reg))),
                Some(&act.to_string())
            )
            .expect("repeat ok"),
            r7
        );
    }

    /// The undo window is the prune retention (CV-7a), and the r1007 chain parameters
    /// name exactly the constants the node and storage run with.
    #[test]
    fn r1007_undo_window_is_the_compiled_retention() {
        let p = citrate_consensus::genesis_params::R1007_CHAIN_PARAMS;
        assert_eq!(p.undo_window, crate::canonical_apply::MAX_REORG_DEPTH);
        assert_eq!(
            p.undo_window,
            citrate_storage::state::state_store::REORG_UNDO_DEPTH
        );
        assert_eq!(p.pruning_depth, crate::dag_prune::MIN_RETAIN_BLOCKS);
        assert_eq!(p.pruning_depth, crate::dag_prune::DEFAULT_RETAIN_BLOCKS);
        assert_eq!(
            p.validator_activation_height,
            citrate_economics::r1006::R1006_VALIDATOR_ACTIVATION_HEIGHT
        );
        assert_eq!(
            p.include_gas_limit,
            crate::producer::PRODUCER_BLOCK_GAS_LIMIT,
            "INCLUDE_GAS_LIMIT"
        );
    }

    /// On a genesis with compiled chain parameters the node's `[checkpoint]` section may
    /// only repeat them: a per-node interval, committee size or vote depth would split
    /// the fleet's checkpoints. Elsewhere the config decides, as before.
    #[test]
    fn r1007_checkpoint_config_must_match_the_compiled_params() {
        use crate::config::CheckpointNodeConfig;
        let p = citrate_consensus::genesis_params::R1007_CHAIN_PARAMS;
        let ok = CheckpointNodeConfig::default();
        assert!(check_checkpoint_params(Some(&p), &ok).is_ok());
        for (name, bad) in [
            (
                "interval",
                CheckpointNodeConfig {
                    interval: 2,
                    ..ok.clone()
                },
            ),
            (
                "committee_size",
                CheckpointNodeConfig {
                    committee_size: 10,
                    ..ok.clone()
                },
            ),
            (
                "vote_depth",
                CheckpointNodeConfig {
                    vote_depth: 1,
                    ..ok.clone()
                },
            ),
        ] {
            let e = check_checkpoint_params(Some(&p), &bad)
                .unwrap_err()
                .to_string();
            assert!(e.contains(name), "{name}: {e}");
        }
        assert!(check_checkpoint_params(None, &CheckpointNodeConfig { interval: 2, ..ok }).is_ok());
    }

    #[test]
    fn test_standalone_genesis_matches_shared_canonical_block() {
        let config = GenesisConfig::default();
        let standalone = create_genesis_block(&config);
        let shared = shared_genesis::create_canonical_genesis_block(
            shared_genesis::CANONICAL_GENESIS_TIMESTAMP,
        );

        assert_eq!(standalone.header.timestamp, shared.header.timestamp);
        assert_eq!(standalone.header.height, shared.header.height);
        assert_eq!(
            standalone.embedded_models.len(),
            shared.embedded_models.len()
        );
        assert_eq!(standalone.required_pins.len(), shared.required_pins.len());
        assert_eq!(
            calculate_block_hash(&standalone),
            shared_genesis::calculate_canonical_block_hash(&shared)
        );
    }

    /// Epoch 0 (lead decision 1, 2026-11-09): the checkpoint committee below the
    /// first registry snapshot S(1) comes from the genesis validator set, which
    /// is compiled with the genesis (no config). On r1006 it is exactly the
    /// producer set `validators.json` registers in the ValidatorRegistry at
    /// block 0: each proposer key with its stake. Any other genesis compiles
    /// none (its committees come only from registry snapshots).
    #[test]
    fn genesis_committee_is_the_block_0_validator_set() {
        let r1006 = citrate_consensus::hardening::R1006_GENESIS;
        let set = genesis_committee_set(Some(&r1006))
            .expect("the r1006 validator file parses")
            .expect("r1006 compiles a final producer set");
        let file: serde_json::Value =
            serde_json::from_str(citrate_economics::r1006::R1006_VALIDATORS_JSON)
                .expect("validators.json is JSON");
        let want: Vec<(PublicKey, u128)> = file["validators"]
            .as_array()
            .expect("a validators array")
            .iter()
            .map(|v| {
                let pk = hex::decode(
                    v["proposer_pubkey"]
                        .as_str()
                        .expect("proposer_pubkey")
                        .trim_start_matches("0x"),
                )
                .expect("hex proposer key");
                let pk: [u8; 32] = pk.as_slice().try_into().expect("32-byte proposer key");
                let stake: u128 = v["stake_wei"]
                    .as_str()
                    .expect("stake_wei")
                    .parse()
                    .expect("stake fits u128");
                (PublicKey::new(pk), stake)
            })
            .collect();
        assert_eq!(want.len(), 7, "the r1006 producer set");
        assert_eq!(set, want);
        assert!(set.iter().all(|(_, s)| *s > 0));
        assert_eq!(
            genesis_committee_set(Some(&[0x42; 32])).expect("unknown genesis"),
            None
        );
        assert_eq!(genesis_committee_set(None).expect("no genesis"), None);
    }

    /// r1007 (R1007_GENESIS.md §3.3, integration item §5.2): the r1007 block 0
    /// registers the same producers as r1006 (the validators file is shared),
    /// so its epoch-0 committee is the same set. Without this arm r1007 votes
    /// form only from the first registry snapshot S(1) = 800.
    #[test]
    fn r1007_genesis_committee_is_the_shared_validator_set() {
        let r1006 = citrate_consensus::hardening::R1006_GENESIS;
        let r1007 = citrate_consensus::hardening::R1007_GENESIS;
        let want = genesis_committee_set(Some(&r1006))
            .expect("the r1006 validator file parses")
            .expect("r1006 compiles a final producer set");
        let got = genesis_committee_set(Some(&r1007))
            .expect("the shared validator file parses")
            .expect("r1007 compiles its epoch-0 committee");
        assert_eq!(got, want);
    }
}
