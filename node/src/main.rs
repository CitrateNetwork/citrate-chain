// PANIC-S1 G2: production code in this crate may not panic (tests excepted).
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

use anyhow::Result;
use citrate_api::{EthSubscriptionServer, RpcConfig, RpcServer};
use citrate_consensus::crypto;
use citrate_economics::{StakeholderType, UnifiedEconomicsConfig, UnifiedEconomicsManager};
use citrate_execution::{Executor, StateDB};
use citrate_network::peer::PeerId;
use citrate_network::peer::{PeerManager, PeerManagerConfig};
use citrate_network::{
    Discovery, DiscoveryConfig, GossipConfig, GossipProtocol, NetworkTransport, SyncConfig,
    SyncManager,
};
use citrate_sequencer::mempool::{Mempool, MempoolConfig};
use citrate_storage::crypto::at_rest::EncryptionAtRestConfig;
use citrate_storage::{pruning::PruningConfig, StorageConfig, StorageManager};
use clap::{Parser, Subcommand};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::time::Duration;
use tracing::{error, info, warn};
use tracing_subscriber::EnvFilter;

mod adapters;
mod admission;
mod artifact;
mod block_serve;
mod boot_state;
pub mod bundled_model;
mod canonical_apply;
mod cold_resync;
mod commands;
mod config;
mod consensus_manifest;
mod dead_branch;

// PBA-L1a-003: consensus-affecting cargo features are fixed to the crate's
// DEFAULT feature set on every node build.
#[cfg(not(feature = "commd-fold-verify"))]
compile_error!(
    "citrate-node must be built with the `commd-fold-verify` feature (it is in the default \
     feature set) (PBA-L1a-003)."
);
// The same checks against the execution crate's ACTUAL feature set, which a
// `--features citrate-execution/<feature>` build changes without touching this
// crate's features.
const _: () = assert!(
    citrate_execution::build_features::COMMD_FOLD_VERIFY
        && !citrate_execution::build_features::HALO2_SUBSTRATE,
    "citrate-node consensus feature set: citrate-execution must have commd-fold-verify on and \
     halo2-substrate off (PBA-L1a-003)"
);
#[cfg(feature = "halo2-verifier")]
compile_error!(
    "`halo2-verifier` changes the 0x0108 precompile result and is not activated on any Citrate \
     network. Enabling it requires a scheduled fleet-wide activation, not a build flag \
     (PBA-L1a-003)."
);
mod ancestor_sync;
mod contribution_recorder;
mod dag_prune;
#[cfg(test)]
mod finality_adversarial_tests;
mod finality_driver;
mod finality_floor;
mod finality_sync;
#[cfg(test)]
mod g11_test_seal;
mod genesis;
mod gossip_hold;
mod hardening_rejoin;
mod host_identity;
mod inference;
pub mod logging;
mod memory_bounds;
mod mergeset;
#[cfg(test)]
mod mergeset_tests;
pub mod metrics;
mod model_manager;
mod model_verifier;
mod network_inference;
mod panic_hook;
mod persistent_dag;
mod pq_keygen;
mod prior_snapshot;
mod producer;
mod registration_proof;
mod registry_sync;
mod rollback;
mod serve_plane;
#[cfg(test)]
mod serve_plane_tests;
mod shutdown;
mod slot_stats;
#[cfg(test)]
mod split_heal_tests;
mod startup_guards;
mod sync_peer;
mod sync_recovery;
mod sync_rejoin;
mod timing;
mod tok1b_genesis;
#[cfg(test)]
mod tx_inclusion_tests;

use citrate_consensus::dag_store::DagStore;
use citrate_consensus::ghostdag::GhostDag;
use citrate_consensus::types::GhostDagParams;
use config::NodeConfig;
use genesis::{initialize_genesis_state, GenesisConfig};
use producer::BlockProducer;

/// The canonical public testnet config, embedded at compile time so a fresh
/// install joins the testnet without install.sh having to drop a file
/// (turnkey onboarding, workstream D). On first run with no config present the
/// node materialises this to ~/.citrate/node.toml after the network choice.
const TESTNET_BETA_CONFIG: &str = include_str!("../config/testnet-beta.toml");

/// First-run network selection. Returns the chosen [`NodeConfig`] and persists
/// it to `~/.citrate/node.toml` so the choice is sticky on subsequent launches.
///
/// Selection precedence: explicit `--network`, else an interactive prompt when
/// stdin is a TTY, else a testnet default for non-interactive (service) starts.
fn first_run_select_config(network_flag: Option<&str>) -> anyhow::Result<NodeConfig> {
    use std::io::IsTerminal;

    let join_testnet = match network_flag.map(|s| s.trim().to_ascii_lowercase()) {
        Some(s) if s == "testnet" => true,
        Some(s) if s == "local" || s == "devnet" => false,
        Some(other) => {
            anyhow::bail!("--network must be 'testnet' or 'local', got '{}'", other);
        }
        None => {
            if std::io::stdin().is_terminal() {
                prompt_join_testnet()
            } else {
                tracing::info!(
                    "First run, no config, non-interactive — defaulting to the public testnet. \
                     Pass --network local for an isolated devnet."
                );
                true
            }
        }
    };

    let config = if join_testnet {
        toml::from_str::<NodeConfig>(TESTNET_BETA_CONFIG)
            .map_err(|e| anyhow::anyhow!("embedded testnet config is invalid: {}", e))?
    } else {
        // A local devnet runs on the dev chain id with the devnet genesis.
        let mut local = NodeConfig::default();
        local.chain.chain_id = config::DEV_CHAIN_ID;
        local.chain.genesis_profile = Some("default".to_string());
        local
    };

    // Persist the choice so the next launch auto-loads it (and the user can edit it).
    if let Some(home) = dirs::home_dir() {
        let path = home.join(".citrate").join("node.toml");
        match config.save(&path) {
            Ok(()) => tracing::info!(
                "First-run setup: wrote {} config to {}",
                if join_testnet {
                    "testnet"
                } else {
                    "local devnet"
                },
                path.display()
            ),
            Err(e) => tracing::warn!(
                "Could not persist first-run config to {}: {}",
                path.display(),
                e
            ),
        }
    }
    Ok(config)
}

/// Interactive testnet-vs-local prompt for first run on a TTY.
fn prompt_join_testnet() -> bool {
    use std::io::Write;
    print!(
        "\nWelcome to Citrate. This looks like a first run.\n\
         Join the public Citrate testnet, or run an isolated local devnet?\n\
         \n  [T] Join testnet  (connect to the live network and sync)  (default)\n  \
         [L] Local devnet  (a private chain on this machine)\n\nChoice [T/L]: "
    );
    let _ = std::io::stdout().flush();
    let mut line = String::new();
    if std::io::stdin().read_line(&mut line).is_err() {
        return true; // default to testnet on read error
    }
    !matches!(
        line.trim().to_ascii_lowercase().as_str(),
        "l" | "local" | "devnet"
    )
}

#[derive(Parser)]
#[command(name = "citrate")]
#[command(about = "Citrate blockchain node")]
// PBA-L1a-003: `--version` reports the consensus feature set so operators can
// diff fleet binaries without running `citrate consensus`.
#[command(version = concat!(
    env!("CARGO_PKG_VERSION"),
    " (consensus features: ",
    env!("CITRATE_CONSENSUS_FEATURES"),
    ")"
))]
struct Cli {
    /// Configuration file path
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Network to join on first run when no config exists: "testnet" or "local".
    /// Skips the interactive prompt. If unset and stdin is a TTY the node asks;
    /// non-interactively (service/daemon) it defaults to testnet.
    #[arg(long, value_name = "testnet|local")]
    network: Option<String>,

    /// Data directory
    #[arg(short, long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Enable mining
    #[arg(long)]
    mine: bool,

    /// P2P listen address (e.g., 0.0.0.0:30303)
    #[arg(long, value_name = "ADDR")]
    p2p_addr: Option<String>,

    /// Bootstrap nodes (can be specified multiple times)
    /// Format: peer_id@ip:port or ip:port
    #[arg(long, value_name = "NODE")]
    bootstrap_nodes: Vec<String>,

    /// RPC listen address (e.g., 127.0.0.1:8545)
    #[arg(long, value_name = "ADDR")]
    rpc_addr: Option<String>,

    /// Maximum number of peers
    #[arg(long, default_value = "50")]
    max_peers: usize,

    /// Chain ID. Unset: the config's chain id (40204 when no config exists).
    #[arg(long)]
    chain_id: Option<u64>,

    /// Coinbase address for mining rewards (hex)
    #[arg(long)]
    coinbase: Option<String>,

    /// API key for JSON-RPC authentication (overrides config file and CITRATE_API_KEY env)
    #[arg(long, value_name = "KEY")]
    api_key: Option<String>,

    /// Disable RPC server
    #[arg(long)]
    no_rpc: bool,

    /// Run as bootstrap node (no active connections)
    #[arg(long)]
    bootstrap: bool,

    /// Force start even with state root mismatch (WP-K.6)
    #[arg(long)]
    force_start: bool,

    /// Subcommands
    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Initialize a new chain with genesis block
    Init {
        /// Chain ID (default: 40204 testnet beta; pass explicit value for other networks)
        #[arg(long, default_value = "40204")]
        chain_id: u64,
    },

    /// Run devnet with default configuration
    Devnet,

    /// Generate a new keypair for signing
    Keygen {
        /// Generate ed25519 keypair (for P2P identity). Default is secp256k1 (EVM/MetaMask compatible).
        #[arg(long)]
        ed25519: bool,
    },

    /// Manage AI models (download, pin, list)
    Model {
        #[command(subcommand)]
        command: ModelCommands,
    },

    /// Show genesis block information
    GenesisInfo,

    /// TOK1B genesis tools (N1-4).
    Genesis {
        #[command(subcommand)]
        command: GenesisCommands,
    },

    /// Print this binary's consensus-alignment manifest (git SHA + features +
    /// consensus constants + a stable fingerprint). Diff the fingerprint against
    /// the fleet binary before a reroll to prove app↔fleet package alignment.
    Consensus {
        /// Emit the manifest as JSON.
        #[arg(long)]
        json: bool,
    },

    /// Print this host's proof of key control for the r1006 genesis producer set: the
    /// proposer key's signature over the ValidatorRegistry registration digest (chain id,
    /// registry, staker, nonce 0). Public values only; the key is never printed.
    RegistrationProof {
        /// The ValidatorRegistry the genesis registers producers in.
        #[arg(long)]
        registry: String,
        /// The staker (must be this node's coinbase; defaults to it).
        #[arg(long)]
        staker: Option<String>,
    },

    /// Validator key operations (TOK1B post-quantum consensus).
    Validator {
        #[command(subcommand)]
        command: ValidatorCommands,
    },

    /// Delete every disqualified-from-chain root mark (spec 06 §3.10) from
    /// this node's DAG store. Run it with the node stopped. Safe: a block that
    /// is still bad is disqualified again when the applied chain reaches it and
    /// its commitments fail again; marks a local fault wrote (state corruption)
    /// are gone. Prints the number of marks removed.
    ClearDisqualified,

    /// Roll this node's stored chain back to a height. Run it with the node
    /// stopped. Removes every block above --to-height and any other block at
    /// it, keeps --keep there, and refuses the removed branch from peers from
    /// then on. See node/src/rollback.rs.
    Rollback {
        /// Keep blocks up to and including this height.
        #[arg(long, value_name = "HEIGHT")]
        to_height: u64,
        /// Hash of the block to keep at --to-height (hex).
        #[arg(long, value_name = "HASH")]
        keep: String,
        /// Also refuse this block, and blocks built on it, from peers (hex;
        /// repeatable).
        #[arg(long, value_name = "HASH")]
        withdraw: Vec<String>,
        /// Print what would be removed and change nothing.
        #[arg(long)]
        dry_run: bool,
        /// Allow the rollback when the applied state is above the cut: the
        /// node then rebuilds its state from genesis at the next start.
        #[arg(long)]
        rebuild_state: bool,
    },

    /// Producer bring-up: mint (with --mint) or read this host's identity and print
    /// ONLY its public parts as JSON: Noise peer id, proposer (ed25519) and VRF
    /// (P-256) public keys, and the staker = coinbase address from a v3 keystore.
    /// The noise and proposer keys are minted by the node's own loaders (0600);
    /// nothing secret is printed. See node/src/host_identity.rs.
    HostIdentity {
        /// The node's data dir (where noise.key and proposer.key live).
        #[arg(long, value_name = "DIR")]
        identity_dir: PathBuf,
        /// Staker (= coinbase) Web3 v3 keystore path.
        #[arg(long, value_name = "PATH")]
        staker_keystore: PathBuf,
        /// Keystore password file (made with a random password when minting).
        #[arg(long, value_name = "PATH")]
        staker_password_file: PathBuf,
        /// Create whatever is missing. Without it, a missing file is an error.
        #[arg(long)]
        mint: bool,
        /// Also write the public identity to this file (mode 0644).
        #[arg(long, value_name = "PATH")]
        out: Option<PathBuf>,
    },

    /// Wallet management (accounts, balances, transfers)
    Wallet {
        /// Wallet keystore path
        #[arg(short, long)]
        keystore: Option<PathBuf>,

        /// RPC URL
        #[arg(short, long, default_value = "http://localhost:8545")]
        rpc: String,

        /// Chain ID (default: 40204 testnet beta)
        #[arg(long, default_value = "40204")]
        wallet_chain_id: u64,

        #[command(subcommand)]
        command: commands::wallet::WalletCommands,
    },

    /// Account management (CLI tools)
    #[command(subcommand)]
    Account(citrate_cli::commands::account::AccountCommands),

    /// Smart contract deployment and interaction
    #[command(subcommand)]
    Contract(Box<citrate_cli::commands::contract::ContractCommands>),

    /// Network and node operations
    #[command(subcommand)]
    Network(citrate_cli::commands::network::NetworkCommands),

    /// Governance parameter management
    #[command(subcommand)]
    Governance(citrate_cli::commands::governance::GovernanceCommands),

    /// Advanced network monitoring and debugging
    #[command(subcommand)]
    Advanced(citrate_cli::commands::advanced::AdvancedCommands),

    /// Interactive wizards for setup and deployment
    #[command(subcommand)]
    Wizard(citrate_cli::commands::wizard::WizardCommands),
}

#[derive(Subcommand)]
enum GenesisCommands {
    /// Build the TOK1B block 0 from the ceremony outputs through the genesis builder (which
    /// refuses on any check failure) and print its hash, state root and the
    /// `tok1b-genesis-tables/1` rows for the activation tables. Offline: opens no data
    /// directory and starts nothing. The ceremony inputs are read from the env, as the
    /// builder reads them.
    Hash {
        /// The ceremony allocation (`tok1b-genesis-alloc/4`).
        #[arg(long)]
        alloc: PathBuf,
        /// The GenesisCheck PASS file.
        #[arg(long)]
        genesis_check: PathBuf,
        /// The code-account value-transfer suite's PASS file.
        #[arg(long)]
        transfers_result: PathBuf,
        /// A prior-genesis nonce-floor snapshot (repeat for each earlier 40204 genesis).
        #[arg(long, required = true)]
        prior: Vec<PathBuf>,
        /// `rehearsal` (allocation inputs_status = rehearsal; block 0 carries the rehearsal
        /// note) or `ceremony` (final).
        #[arg(long, value_enum)]
        mode: GenesisBuildMode,
    },
    /// B-3: write the nonce-floor snapshot (`tok1b-nonce-floor-snapshot/1`, the PRIOR file of
    /// `genesis hash --prior` and gf.sh) of an earlier 40204 genesis from a STOPPED node's data
    /// directory (opened read-only; run it on a copy), plus the senders of that node's D3b
    /// mempool dump(s). Deterministic; prints the file's sha256. Refuses a data dir whose
    /// block 0 is not `--expect-genesis` and an existing `--out`.
    PriorSnapshot {
        /// The stopped node's data directory (its `[storage] data_dir`).
        #[arg(long)]
        data_dir: PathBuf,
        /// The block-0 hash this data dir must hold (r1007:
        /// 0xcf68634502b4fca1e977ac8dd35aa006bb40c04208d5cd55f1c2b508bba96631).
        #[arg(long)]
        expect_genesis: String,
        /// A D3b mempool dump: saved `citrate_getMempoolSnapshot` result page(s) covering the
        /// whole pool (repeat per node).
        #[arg(long)]
        pending: Vec<PathBuf>,
        /// The snapshot file to create (never overwritten).
        #[arg(long)]
        out: PathBuf,
    },
}

#[derive(Clone, Copy, Debug, clap::ValueEnum)]
enum GenesisBuildMode {
    Rehearsal,
    Ceremony,
}

#[derive(Subcommand)]
enum ValidatorCommands {
    /// K2 (TOK1B): create once, or load, this validator's ML-DSA-65 consensus key at
    /// <data_dir>/proposer.mldsa.key (0600) and print its public key and its proof of
    /// possession over the ValidatorRegistryV2 bind digest of this host's keys. Public
    /// values only; the key is never printed.
    PqKeygen {
        /// The ValidatorRegistryV2 address.
        #[arg(long)]
        registry: String,
        /// The membership token id the key set binds to (decimal or 0x-hex; bindKeys).
        #[arg(
            long,
            conflicts_with = "owner_group",
            required_unless_present = "owner_group"
        )]
        token_id: Option<String>,
        /// The institution owner group (0x 32 bytes; bindInstitutionKeys).
        #[arg(long)]
        owner_group: Option<String>,
        /// The registered node id (0x 32 bytes).
        #[arg(long)]
        node_id: String,
        /// The registry's bind nonce for this holder (0 for the first bind).
        #[arg(long, default_value_t = 0)]
        nonce: u64,
        /// Create the key when it does not exist. Without it, a missing key is an error.
        #[arg(long)]
        mint: bool,
    },
}

#[derive(Subcommand)]
enum ModelCommands {
    /// List all pinned models
    List,

    /// Show status of a specific model
    Status {
        /// IPFS CID of the model
        cid: String,
    },

    /// Manually pin a model by CID
    Pin {
        /// IPFS CID of the model to pin
        cid: String,
    },

    /// Unpin a model by CID
    Unpin {
        /// IPFS CID of the model to unpin
        cid: String,
    },

    /// Automatically pin all required models from genesis
    AutoPin {
        /// Data directory
        #[arg(short, long, value_name = "DIR")]
        data_dir: Option<PathBuf>,
    },
}

/// The config file the node loads: `--config`, else `$CITRATE_CONFIG`, else
/// `~/.citrate/node.toml`, else `/etc/citrate/node.toml`.
/// Mempool size from `CITRATE_MEMPOOL_MAX_SIZE` (default 10,000), capped at
/// the number of candidates the producer considers per block.
fn mempool_max_size_from(value: Option<&str>) -> usize {
    value
        .and_then(|v| v.parse().ok())
        .unwrap_or(10_000usize)
        .min(producer::MAX_BLOCK_CANDIDATES)
}

fn resolve_config_path(cli_config: Option<PathBuf>) -> Option<PathBuf> {
    cli_config.or_else(|| {
        if let Ok(env_path) = std::env::var("CITRATE_CONFIG") {
            let p = PathBuf::from(env_path);
            if p.exists() {
                tracing::info!("config: using $CITRATE_CONFIG → {}", p.display());
                return Some(p);
            }
        }
        if let Some(home) = dirs::home_dir() {
            let p = home.join(".citrate").join("node.toml");
            if p.exists() {
                tracing::info!("config: auto-loading {}", p.display());
                return Some(p);
            }
        }
        let p = PathBuf::from("/etc/citrate/node.toml");
        if p.exists() {
            tracing::info!("config: auto-loading {}", p.display());
            return Some(p);
        }
        None
    })
}

fn main() -> Result<()> {
    // The open-file limit before anything opens a file: a node launched from a
    // macOS GUI app inherits a soft RLIMIT_NOFILE of 256, below the SST count of
    // a synced chain database. Raised toward 65536 within the hard limit and
    // kern.maxfilesperproc; never fails start-up (fd_limit.rs). Logged in
    // node_main once logging is up.
    citrate_storage::fd_limit::raise_nofile_limit();
    // The panic hook next, before the runtime and its worker threads exist, so
    // every panic in any task leaves a timestamped PANIC line in the node log
    // (panic_hook.rs; it logs and runs the default hook, it does not abort).
    panic_hook::install();
    tokio::runtime::Builder::new_multi_thread()
        .enable_all()
        .build()?
        .block_on(node_main())
}

/// TOK1B zero-fee class: the ingress source of a transaction from peer `pid`, with its
/// connection address (for the per-peer and per-/24|/48 limits); `ip: None` (refused for the
/// zero-fee class) when the peer is no longer connected.
async fn peer_source(
    pm: &citrate_network::PeerManager,
    pid: &citrate_network::PeerId,
) -> citrate_sequencer::fee_exempt_guard::TxSource {
    let ip = match pm.get_peer(pid) {
        Some(peer) => Some(peer.info.read().await.addr.ip()),
        None => None,
    };
    citrate_sequencer::fee_exempt_guard::TxSource::Peer {
        id: pid.to_string(),
        ip,
    }
}

async fn node_main() -> Result<()> {
    // Initialize structured logging
    // Uses LOG_FORMAT env var (json, pretty, compact) and RUST_LOG for levels
    let log_config = logging::LogConfig::from_env();
    let _logging_guard = match logging::init_logging(&log_config) {
        Ok(guard) => Some(guard),
        Err(e) => {
            // Fallback to basic logging if structured logging fails
            eprintln!("Warning: Failed to initialize structured logging: {}", e);
            if let Err(fallback_error) = tracing_subscriber::fmt()
                .with_env_filter(
                    EnvFilter::from_default_env().add_directive("citrate=info".parse()?),
                )
                .try_init()
            {
                eprintln!(
                    "Warning: Failed to initialize fallback logging: {}",
                    fallback_error
                );
            }
            None
        }
    };

    // The open-file limit `main` raised: before and after, and any refusal.
    citrate_storage::fd_limit::raise_nofile_limit().log();

    let cli = Cli::parse();

    // Handle subcommands
    match cli.command {
        Some(Commands::Init { chain_id }) => {
            init_chain(chain_id).await?;
            return Ok(());
        }
        Some(Commands::Devnet) => {
            run_devnet(
                cli.coinbase.clone(),
                cli.data_dir.clone(),
                cli.p2p_addr.clone(),
                cli.rpc_addr.clone(),
            )
            .await?;
            return Ok(());
        }
        Some(Commands::RegistrationProof { registry, staker }) => {
            let cfg_path = resolve_config_path(cli.config.clone()).ok_or_else(|| {
                anyhow::anyhow!("registration-proof needs the node config (--config)")
            })?;
            let cfg = NodeConfig::from_file(&cfg_path)?;
            let coinbase = format!(
                "0x{}",
                cfg.mining
                    .coinbase
                    .trim()
                    .trim_start_matches("0x")
                    .to_lowercase()
            );
            let staker = staker.unwrap_or_else(|| coinbase.clone());
            if staker.to_lowercase() != coinbase {
                anyhow::bail!("the staker must be this node's coinbase {coinbase} (consensus requires coinbase == staker)");
            }
            let data_dir = cli.data_dir.clone().unwrap_or(cfg.storage.data_dir.clone());
            let key = registration_proof::load_proposer_key(&data_dir.join("proposer.key"))?;
            let p = registration_proof::proof(cfg.chain.chain_id, &registry, &staker, &key)?;
            println!("{}", serde_json::to_string_pretty(&p)?);
            return Ok(());
        }
        Some(Commands::Keygen { ed25519 }) => {
            generate_keypair(ed25519);
            return Ok(());
        }
        Some(Commands::Validator {
            command:
                ValidatorCommands::PqKeygen {
                    registry,
                    token_id,
                    owner_group,
                    node_id,
                    nonce,
                    mint,
                },
        }) => {
            let cfg_path = resolve_config_path(cli.config.clone()).ok_or_else(|| {
                anyhow::anyhow!("validator pq-keygen needs the node config (--config)")
            })?;
            let cfg = NodeConfig::from_file(&cfg_path)?;
            let holder = match (token_id, owner_group) {
                (Some(id), None) => pq_keygen::Holder::Token(pq_keygen::parse_token_id(&id)?),
                (None, Some(g)) => {
                    pq_keygen::Holder::Institution(pq_keygen::parse_word(&g, "owner group")?)
                }
                _ => anyhow::bail!("pass exactly one of --token-id and --owner-group"),
            };
            let target = pq_keygen::BindTarget {
                chain_id: cli.chain_id.unwrap_or(cfg.chain.chain_id),
                registry: pq_keygen::parse_address(&registry, "registry")?,
                holder,
                node_id: pq_keygen::parse_word(&node_id, "node id")?,
                nonce,
            };
            let data_dir = cli.data_dir.clone().unwrap_or(cfg.storage.data_dir.clone());
            let out = pq_keygen::run(&data_dir, &target, mint)?;
            println!("{}", serde_json::to_string_pretty(&out)?);
            return Ok(());
        }
        Some(Commands::Consensus { json }) => {
            // Same resolution as start_node: the release pin for the chain, the
            // env override and the config file's `[chain].pba_hardening_height`.
            let file_cfg = resolve_config_path(cli.config.clone())
                .and_then(|p| NodeConfig::from_file(&p).ok());
            let (
                cfg_chain_id,
                configured,
                dev_profile,
                agent_configured,
                exact_configured,
                supply_configured,
                storage_root_configured,
            ) = match &file_cfg {
                Some(c) => (
                    c.chain.chain_id,
                    c.chain.pba_hardening_height,
                    c.chain.dev_profile,
                    c.chain.agent_precompiles_height,
                    c.chain.exact_create_code_height,
                    c.chain.supply_hardening_height,
                    c.chain.storage_root_hardening_height,
                ),
                None => (40204, None, false, None, None, None, None),
            };
            let chain_id = cli.chain_id.unwrap_or(cfg_chain_id);
            // The genesis this node runs: the data directory's block 0 when it can be read
            // (not while the node holds the database), else the compiled r1006 genesis for
            // an r1006 config, else unknown (a release chain id then resolves as its
            // release genesis, every rule unset).
            let profile = file_cfg
                .as_ref()
                .and_then(|c| c.chain.genesis_profile.clone());
            let from_data_dir: Option<[u8; 32]> = file_cfg.as_ref().and_then(|c| {
                StorageManager::new(&c.storage.data_dir, PruningConfig::default())
                    .ok()
                    .and_then(|st| st.blocks.get_block_by_height(0).ok().flatten())
                    .map(|h| *h.as_bytes())
            });
            // N1-4: a TOK1B rehearsal config rebuilds and registers its block 0 here too, so
            // the manifest reports the rules the node runs (refused exactly as the node is).
            if let Some(c) = file_cfg.as_ref() {
                tok1b_genesis::prepare_rehearsal(
                    chain_id,
                    c.chain.genesis_profile.as_deref(),
                    c.chain.tok1b_rehearsal.as_ref(),
                )?;
            }
            let cmd_genesis: Option<[u8; 32]> =
                from_data_dir.or_else(|| genesis::compiled_genesis_for_profile(profile.as_deref()));
            let g = cmd_genesis.as_ref();
            // Publish every height exactly as start_node does, then report the ONE
            // manifest a node reports (ConsensusManifest::for_node).
            let acts = g.and_then(|g| citrate_consensus::hardening::rules_for_genesis(chain_id, g));
            citrate_consensus::hardening::init_pba_hardening_for_genesis(
                chain_id,
                acts.as_ref(),
                configured,
                dev_profile,
            )
            .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_execution::agent_fork::init_for_chain(chain_id, agent_configured)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_execution::exact_code::init_for_genesis(chain_id, g, exact_configured)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_consensus::vrf_encoding::init_for_genesis(
                chain_id,
                g,
                file_cfg
                    .as_ref()
                    .and_then(|c| c.chain.vrf_canonical_encoding_height),
            )
            .map_err(|e| anyhow::anyhow!("{}", e))?;
            // TOK1B consensus hardening: on only for a listed TOK1B genesis.
            citrate_consensus::tok1b_hardening::init_for_genesis(chain_id, g);
            // TOK1B bootstrap-only EOA rule: the genesis system table (factory, EntryPoint).
            citrate_consensus::tok1b_eoa::init_for_genesis(chain_id, g);
            citrate_execution::supply_hardening::init_for_genesis(chain_id, g, supply_configured)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_execution::tok1b_exec::init_for_genesis(chain_id, g);
            citrate_economics::tok1b_emission::init_for_genesis(chain_id, g)
                .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_execution::storage_root_hardening::init_for_genesis(
                chain_id,
                g,
                storage_root_configured,
            )
            .map_err(|e| anyhow::anyhow!("{}", e))?;
            citrate_execution::mpt_state_root::init_for_genesis(
                chain_id,
                g,
                file_cfg
                    .as_ref()
                    .and_then(|c| c.chain.mpt_state_root_height),
            )
            .map_err(|e| anyhow::anyhow!("{}", e))?;
            let manifest = consensus_manifest::ConsensusManifest::for_node(profile.as_deref(), g);
            // The activation heights compiled into this release (a node on a
            // pinned chain runs that height; see the start-up banner for the
            // height a configured node resolved).
            let pins: Vec<serde_json::Value> = citrate_consensus::hardening::PINNED_ACTIVATIONS
                .iter()
                .map(|(id, h)| serde_json::json!({ "chain_id": id, "pba_hardening_height": h }))
                .collect();
            if json {
                let mut v = serde_json::to_value(&manifest).unwrap_or_default();
                if let Some(obj) = v.as_object_mut() {
                    obj.insert("pba_hardening_pins".into(), serde_json::Value::Array(pins));
                    obj.insert(
                        "r1006_genesis".into(),
                        serde_json::Value::String(format!(
                            "0x{}",
                            hex::encode(citrate_consensus::hardening::R1006_GENESIS)
                        )),
                    );
                    obj.insert(
                        "r1007_genesis".into(),
                        serde_json::Value::String(format!(
                            "0x{}",
                            hex::encode(citrate_consensus::hardening::R1007_GENESIS)
                        )),
                    );
                }
                println!(
                    "{}",
                    serde_json::to_string_pretty(&v).unwrap_or_else(|_| manifest.to_json())
                );
            } else {
                manifest.print_human();
                for (id, h) in citrate_consensus::hardening::PINNED_ACTIVATIONS {
                    match h {
                        Some(h) => println!("  pba pin            chain {id}: height {h}"),
                        None => println!("  pba pin            chain {id}: unset"),
                    }
                }
            }
            return Ok(());
        }
        Some(Commands::Model { command }) => {
            handle_model_command(command, cli.data_dir.clone()).await?;
            return Ok(());
        }
        Some(Commands::GenesisInfo) => {
            show_genesis_info()?;
            return Ok(());
        }
        Some(Commands::Genesis {
            command:
                GenesisCommands::Hash {
                    alloc,
                    genesis_check,
                    transfers_result,
                    prior,
                    mode,
                },
        }) => {
            let mode = match mode {
                GenesisBuildMode::Rehearsal => citrate_economics::tok1b::BuildMode::Rehearsal,
                GenesisBuildMode::Ceremony => citrate_economics::tok1b::BuildMode::Ceremony,
            };
            let src = tok1b_genesis::Tok1bRehearsalConfig {
                alloc,
                genesis_check,
                transfers_result,
                prior,
                producer: None,
            };
            let built = tok1b_genesis::build(&src, mode)?;
            print!("{}", tok1b_genesis::hash_report(&built));
            return Ok(());
        }
        Some(Commands::Genesis {
            command:
                GenesisCommands::PriorSnapshot {
                    data_dir,
                    expect_genesis,
                    pending,
                    out,
                },
        }) => {
            let expect = prior_snapshot::parse_hash(&expect_genesis)?;
            let docs = pending
                .iter()
                .map(|p| {
                    std::fs::read_to_string(p)
                        .map_err(|e| anyhow::anyhow!("mempool dump {}: {e}", p.display()))
                })
                .collect::<Result<Vec<_>>>()?;
            {
                let encryption = at_rest_encryption_from_env()?;
                let report = prior_snapshot::take(&data_dir, encryption.as_ref(), &expect, &docs)?;
                prior_snapshot::write_new(&out, &report.json)?;
            }
            // Only the output path and the sha256 of the file's bytes as written (re-read from
            // disk). The counts are in the file itself (see the go-day runbook B4 jq line).
            println!("PRIOR_SNAPSHOT_FILE={}", out.display());
            println!(
                "PRIOR_SNAPSHOT_SHA256={}",
                prior_snapshot::file_sha256(&out)?
            );
            return Ok(());
        }
        Some(Commands::ClearDisqualified) => {
            let data_dir = match cli.data_dir.clone() {
                Some(d) => d,
                None => {
                    let path = resolve_config_path(cli.config.clone()).ok_or_else(|| {
                        anyhow::anyhow!("no node config found; pass --config or --data-dir")
                    })?;
                    NodeConfig::from_file(&path)?.storage.data_dir
                }
            };
            // Opening the data directory fails while the node runs (RocksDB LOCK).
            let storage = StorageManager::with_config(
                &data_dir,
                StorageConfig {
                    pruning: PruningConfig {
                        auto_prune: false,
                        ..PruningConfig::default()
                    },
                    encryption: at_rest_encryption_from_env()?,
                },
            )?;
            let removed = clear_disqualified_marks(&storage)?;
            println!(
                "removed {removed} disqualified-from-chain mark(s) from {}",
                data_dir.display()
            );
            return Ok(());
        }
        Some(Commands::Rollback {
            to_height,
            keep,
            withdraw,
            dry_run,
            rebuild_state,
        }) => {
            let data_dir = match cli.data_dir.clone() {
                Some(d) => d,
                None => {
                    let path = resolve_config_path(cli.config.clone()).ok_or_else(|| {
                        anyhow::anyhow!("no node config found; pass --config or --data-dir")
                    })?;
                    NodeConfig::from_file(&path)?.storage.data_dir
                }
            };
            // Opening the data directory fails while the node runs (RocksDB LOCK).
            let storage = StorageManager::with_config(
                &data_dir,
                StorageConfig {
                    pruning: PruningConfig {
                        auto_prune: false,
                        ..PruningConfig::default()
                    },
                    encryption: at_rest_encryption_from_env()?,
                },
            )?;
            rollback::run(
                &storage,
                &data_dir,
                to_height,
                &keep,
                &withdraw,
                dry_run,
                rebuild_state,
            )?;
            return Ok(());
        }
        Some(Commands::HostIdentity {
            identity_dir,
            staker_keystore,
            staker_password_file,
            mint,
            out,
        }) => {
            let id = host_identity::run(
                &host_identity::IdentityPaths {
                    data_dir: identity_dir,
                    staker_keystore,
                    staker_password_file,
                },
                mint,
            )?;
            if let Some(out) = out {
                host_identity::write_public(&out, &id)?;
            }
            println!("{}", serde_json::to_string_pretty(&id)?);
            return Ok(());
        }
        Some(Commands::Wallet {
            keystore,
            rpc,
            wallet_chain_id,
            command,
        }) => {
            commands::wallet::execute(command, keystore, rpc, wallet_chain_id).await?;
            return Ok(());
        }
        Some(Commands::Account(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::account::execute(cmd, &config).await?;
            return Ok(());
        }
        Some(Commands::Contract(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::contract::execute(*cmd, &config).await?;
            return Ok(());
        }
        Some(Commands::Network(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::network::execute(cmd, &config).await?;
            return Ok(());
        }
        Some(Commands::Governance(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::governance::execute(cmd, &config).await?;
            return Ok(());
        }
        Some(Commands::Advanced(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::advanced::execute(cmd, &config).await?;
            return Ok(());
        }
        Some(Commands::Wizard(cmd)) => {
            let config = citrate_cli::config::Config::load(None, cli.rpc_addr.as_deref())?;
            citrate_cli::commands::wizard::execute(cmd, &config).await?;
            return Ok(());
        }
        None => {
            // Run normal node
        }
    }

    // Load or create config.
    //
    // Resolution order (first match wins):
    //   1. --config <path>                         (explicit CLI flag)
    //   2. $CITRATE_CONFIG                          (environment override)
    //   3. ~/.citrate/node.toml                     (per-user default)
    //   4. /etc/citrate/node.toml                   (system-wide default)
    //   5. NodeConfig::default() (dev/empty)        (final fallback)
    //
    // Steps 3-4 are the "2-click install" path: the installer drops
    // testnet-beta.toml at ~/.citrate/node.toml so the bare
    // `citrate-node` invocation auto-joins the testnet mesh via the
    // baked-in bootnodes.
    let has_config_file = cli.config.is_some();
    let resolved_config_path: Option<std::path::PathBuf> = resolve_config_path(cli.config.clone());
    let config = if let Some(config_path) = resolved_config_path {
        NodeConfig::from_file(&config_path)?
    } else {
        // First run: no config anywhere. Ask the operator whether to join the
        // public testnet or run a local devnet (honoring --network / TTY /
        // non-interactive-default), then persist the choice to
        // ~/.citrate/node.toml so it's a one-time decision. This is what makes
        // a double-clicked install auto-join + sync without manual setup.
        first_run_select_config(cli.network.as_deref())?
    };

    // Override with CLI args
    let mut config = config;
    if let Some(data_dir) = cli.data_dir {
        config.storage.data_dir = data_dir;
    }
    if cli.mine {
        config.mining.enabled = true;
    }

    // Network configuration overrides
    if let Some(p2p_addr) = cli.p2p_addr {
        config.network.listen_addr = p2p_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid P2P address: {}", e))?;
    }
    if !cli.bootstrap_nodes.is_empty() {
        config.network.bootstrap_nodes = cli.bootstrap_nodes;
    }
    if let Some(rpc_addr) = cli.rpc_addr {
        config.rpc.listen_addr = rpc_addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid RPC address: {}", e))?;
    }
    config.network.max_peers = cli.max_peers;

    // Only override chain_id if no config file was provided, and only when
    // --chain-id is given: a config found through CITRATE_CONFIG or
    // ~/.citrate/node.toml keeps its own chain id (a dev profile's 1337 must
    // not be forced onto a release network's id).
    if !has_config_file {
        if let Some(chain_id) = cli.chain_id {
            config.chain.chain_id = chain_id;
        }
    }

    if let Some(coinbase) = cli.coinbase {
        config.mining.coinbase = coinbase;
    }
    if cli.no_rpc {
        config.rpc.enabled = false;
    }
    if let Some(api_key) = cli.api_key {
        config.rpc.api_key = Some(api_key);
    }

    // If running as bootstrap node, clear bootstrap_nodes list
    if cli.bootstrap {
        config.network.bootstrap_nodes.clear();
        info!(
            "Running as bootstrap node on {}",
            config.network.listen_addr
        );
    }

    // Validate configuration (fail-closed for production mode)
    // This catches production_mode=true with empty validators early
    if let Err(e) = config.validate() {
        error!("{}", e);
        return Err(anyhow::anyhow!("{}", e));
    }
    // PBA-L1a-008 / PBA-L1a-012: RPC exposure policy (see startup_guards).
    if let Err(e) = startup_guards::check_rpc_exposure(
        config.rpc.enabled,
        &config.rpc.listen_addr,
        config.rpc.allow_eth_send_transaction,
        &config.rpc.trusted_proxies,
        config.chain.genesis_profile.as_deref(),
    ) {
        error!("{}", e);
        return Err(anyhow::anyhow!("{}", e));
    }

    // Start node: the chain database is prepared (a pending cold resync carried
    // out, genesis written or loaded) and checked before anything else opens it.
    let prepared = boot_chain_database(&config, cli.force_start).await?;
    start_node(config, prepared).await
}

async fn handle_model_command(command: ModelCommands, data_dir: Option<PathBuf>) -> Result<()> {
    use model_manager::{ModelManager, ModelManagerConfig};

    let models_dir = data_dir
        .clone()
        .unwrap_or_else(|| {
            dirs::home_dir()
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".citrate")
        })
        .join("models");

    let config = ModelManagerConfig {
        models_dir: models_dir.clone(),
        ..Default::default()
    };

    let manager = ModelManager::new(config)
        .await
        .map_err(|e| anyhow::anyhow!("Failed to create model manager: {}", e))?;

    match command {
        ModelCommands::List => {
            info!("Fetching list of pinned models...");
            let models = manager.list_pinned_models().await;

            if models.is_empty() {
                println!("No models currently pinned.");
                println!("Run 'citrate model auto-pin' to automatically pin required models.");
            } else {
                println!("\nPinned Models:");
                println!("{:-<100}", "");
                for model in models {
                    println!("Model ID: {}", model.model_id);
                    println!("CID:      {}", model.cid);
                    println!("Size:     {} MB", model.size_bytes / 1_000_000);
                    println!("Path:     {}", model.file_path.display());
                    println!("Status:   {:?}", model.status);
                    println!("{:-<100}", "");
                }
            }
        }

        ModelCommands::Status { cid } => {
            info!("Checking status of model: {}", cid);
            match manager.get_model_status(&cid).await {
                Some(status) => {
                    println!("Model CID: {}", cid);
                    println!("Status: {:?}", status);

                    if let Some(path) = manager.get_model_path(&cid).await {
                        println!("Path: {}", path.display());
                    }
                }
                None => {
                    println!("Model {} is not pinned.", cid);
                    println!("Run 'citrate model pin {}' to pin it.", cid);
                }
            }
        }

        ModelCommands::Pin { cid } => {
            println!("Pinning model from IPFS: {}", cid);

            // Check IPFS daemon first
            if let Err(e) = manager.check_ipfs_daemon().await {
                eprintln!("Error: {}", e);
                println!("\nPlease ensure IPFS is running: ipfs daemon");
                return Err(anyhow::anyhow!("IPFS daemon not available"));
            }

            // Create a RequiredModel entry for the manual pin (unknown size, no hash verification)
            let model = citrate_consensus::types::RequiredModel::new(
                citrate_consensus::types::ModelId(format!(
                    "manual-pin-{}",
                    cid.get(..8).unwrap_or(&cid)
                )),
                cid.clone(),
                citrate_consensus::types::Hash::new([0u8; 32]), // skip hash verification
                0,                                              // unknown size
                0,                                              // no slash penalty
            );

            match manager.download_and_pin_model(&model).await {
                Ok(()) => println!("Successfully pinned model {}", cid),
                Err(e) => {
                    eprintln!("Failed to pin model: {}", e);
                    return Err(anyhow::anyhow!("Pin failed: {}", e));
                }
            }
        }

        ModelCommands::Unpin { cid } => {
            info!("Unpinning model: {}", cid);
            manager
                .unpin_model(&cid)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to unpin model: {}", e))?;
            println!("Successfully unpinned model {}", cid);
        }

        ModelCommands::AutoPin {
            data_dir: cmd_data_dir,
        } => {
            let _data_dir = cmd_data_dir.or(data_dir).unwrap_or_else(|| {
                dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".citrate")
            });

            info!("Initializing genesis to get required models...");

            // Load genesis config to get required models
            let genesis_config = GenesisConfig {
                timestamp: 0,
                chain_id: 40204,
                initial_accounts: vec![],
            };

            let genesis_block = genesis::create_genesis_block(&genesis_config);

            if genesis_block.required_pins.is_empty() {
                println!("No required models found in genesis block.");
                return Ok(());
            }

            println!("\nRequired Models from Genesis:");
            for model in &genesis_block.required_pins {
                println!(
                    "  - {} (CID: {}, Size: {} MB)",
                    model.model_id.0,
                    model.ipfs_cid,
                    model.size_bytes / 1_000_000
                );
            }

            println!("\nChecking IPFS daemon...");
            if let Err(e) = manager.check_ipfs_daemon().await {
                eprintln!("Error: {}", e);
                println!("\nPlease ensure IPFS is installed and running:");
                println!("  1. Install IPFS: https://docs.ipfs.tech/install/");
                println!("  2. Start daemon: ipfs daemon");
                return Err(anyhow::anyhow!("IPFS daemon not available"));
            }

            println!("IPFS daemon is running ✓\n");
            println!("Starting automatic model pinning...");
            println!(
                "This may take a while for large models (up to {} MB total)\n",
                genesis_block
                    .required_pins
                    .iter()
                    .map(|m| m.size_bytes)
                    .sum::<u64>()
                    / 1_000_000
            );

            manager
                .auto_pin_required_models(&genesis_block.required_pins)
                .await
                .map_err(|e| anyhow::anyhow!("Failed to auto-pin models: {}", e))?;

            println!("\n✓ All required models have been pinned successfully!");
            println!("Models stored in: {}", models_dir.display());
        }
    }

    Ok(())
}

/// Whether `storage` holds a genesis: a block indexed at height 0 whose body
/// is stored. Source: `BlockStore::get_block_by_height(0)`, `BlockStore::get_block`.
fn stored_genesis_present(storage: &StorageManager) -> bool {
    storage
        .blocks
        .get_block_by_height(0)
        .ok()
        .flatten()
        .and_then(|hash| storage.blocks.get_block(&hash).ok().flatten())
        .is_some()
}

/// Writes block 0 (and its world state) into `storage` when it holds none: a
/// fresh data dir, or the empty chain database a cold resync leaves behind
/// (`cold_resync::apply_pending`). Returns whether a genesis was built.
///
/// Every component that binds the genesis (the handshake, gossip, checkpoint
/// votes, the DAG store, the genesis-pinned rules) reads block 0 from the chain
/// store, so this runs before any of them is built. Before this, the cold resync
/// moved the database aside inside `start_node` after `main` had built genesis,
/// and the node started with no block 0: it handshook with the zero genesis
/// hash, every peer refused it ("network mismatch"), and it sat isolated at
/// height 0 until restarted.
async fn ensure_genesis_block(
    storage: Arc<StorageManager>,
    chain_id: u64,
    genesis_profile: Option<&str>,
    mpt_state_root_height: Option<u64>,
) -> Result<bool> {
    if stored_genesis_present(&storage) {
        return Ok(false);
    }
    info!("No genesis block found, initializing genesis...");
    let state_db = Arc::new(StateDB::new());
    let executor = Arc::new(Executor::with_storage_and_chain_id(
        state_db,
        Some(storage.state.clone()),
        chain_id,
    ));
    let genesis_config = genesis::GenesisConfig {
        chain_id,
        ..Default::default()
    };
    // r1007 is built from the r1006 ceremony state, so it is bootable exactly when r1006 is.
    if genesis_profile == Some(genesis::R1006_PROFILE)
        || genesis_profile == Some(genesis::R1007_PROFILE)
    {
        genesis::check_r1006_bootable(genesis::r1006_rehearsal_from_env())?;
    }
    publish_mpt_rule_for_genesis_build(chain_id, genesis_profile, mpt_state_root_height)?;
    genesis::initialize_genesis_state_with_profile(
        storage,
        executor,
        &genesis_config,
        genesis_profile,
    )
    .await?;
    info!("Genesis state initialized for chain ID {}", chain_id);
    Ok(true)
}

/// The genesis hash a component binds (handshake, gossip, checkpoint votes, DAG
/// store), read from the chain store. Refuses a missing block 0 and the zero
/// hash: a node that binds the zero genesis is refused by every peer and votes
/// nothing the network can verify. Source: `BlockStore::get_block_by_height(0)`.
///
/// Always called after [`prepare_chain_database`] (run by `node_main` and
/// `run_devnet` before `start_node`), which has written or loaded block 0.
fn bound_genesis_hash(storage: &StorageManager) -> Result<citrate_consensus::types::Hash> {
    match storage.blocks.get_block_by_height(0) {
        Ok(Some(g)) if g != citrate_consensus::types::Hash::default() => Ok(g),
        Ok(Some(_)) => Err(anyhow::anyhow!(
            "genesis at height 0 is the zero hash; refusing to start the network with it"
        )),
        Ok(None) => Err(anyhow::anyhow!(
            "no genesis block at height 0 in the chain database; refusing to start the network \
             with the zero genesis hash"
        )),
        Err(e) => Err(anyhow::anyhow!("genesis at height 0 unreadable: {e}")),
    }
}

/// CV-14, r1007 genesis rule (lead decision 2026-11-09): activation 0 roots
/// block 0 itself under the MPT state root, so the rule is published before a
/// genesis is BUILT. It is resolved exactly as start_node resolves it, for the
/// block 0 the build is meant to produce: the profile's compiled genesis when
/// this release pins one (`genesis::compiled_genesis_for_profile`), else an
/// unknown genesis (the env or config value decides; on a release chain id with
/// no genesis known a per-node height is refused). start_node then re-resolves
/// for the block 0 it loads and publishes the same value.
fn publish_mpt_rule_for_genesis_build(
    chain_id: u64,
    profile: Option<&str>,
    configured: Option<u64>,
) -> Result<()> {
    let genesis = genesis::compiled_genesis_for_profile(profile);
    let (height, source) =
        citrate_execution::mpt_state_root::init_for_genesis(chain_id, genesis.as_ref(), configured)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
    match height {
        Some(h) => info!("Genesis build: MPT state root active from height {h} (source: {source})"),
        None => info!("Genesis build: MPT state root not scheduled (source: {source})"),
    }
    Ok(())
}

async fn init_chain(chain_id: u64) -> Result<()> {
    info!("Initializing new chain with ID {}", chain_id);

    let temp_dir = PathBuf::from(".citrate");
    std::fs::create_dir_all(&temp_dir)?;

    // Create storage
    let storage = Arc::new(StorageManager::new(&temp_dir, PruningConfig::default())?);

    // Create executor with persistent storage
    let state_db = Arc::new(StateDB::new());
    let executor = Arc::new(Executor::with_storage_and_chain_id(
        state_db,
        Some(storage.state.clone()),
        chain_id,
    ));

    // Initialize genesis
    let genesis_config = GenesisConfig {
        chain_id,
        ..Default::default()
    };

    publish_mpt_rule_for_genesis_build(chain_id, None, None)?;
    let genesis_hash = initialize_genesis_state(storage.clone(), executor, &genesis_config).await?;

    info!(
        "Genesis block created: {:?}",
        hex::encode(&genesis_hash.as_bytes()[..8])
    );
    info!("Chain initialized in {:?}", temp_dir);

    Ok(())
}

async fn run_devnet(
    coinbase: Option<String>,
    data_dir: Option<PathBuf>,
    p2p_addr: Option<String>,
    rpc_addr: Option<String>,
) -> Result<()> {
    info!("Starting devnet...");

    let mut config = NodeConfig::devnet();
    config.storage.data_dir = data_dir.unwrap_or_else(|| PathBuf::from(".citrate-devnet"));
    config.chain.genesis_profile = Some("default".to_string());

    // Apply CLI coinbase if provided
    if let Some(cb) = coinbase {
        config.mining.coinbase = cb;
    }
    if let Some(addr) = p2p_addr {
        config.network.listen_addr = addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid P2P address: {}", e))?;
    }
    if let Some(addr) = rpc_addr {
        config.rpc.listen_addr = addr
            .parse()
            .map_err(|e| anyhow::anyhow!("Invalid RPC address: {}", e))?;
    }

    // Initialize chain if needed (an existing but empty dir still bootstraps
    // genesis), after any pending cold resync, as node_main does.
    std::fs::create_dir_all(&config.storage.data_dir)?;
    let prepared = prepare_chain_database(&config).await?;

    // Start node with devnet config
    start_node(config, prepared).await
}

fn generate_keypair(use_ed25519: bool) {
    if use_ed25519 {
        // Ed25519 — for P2P Noise identity and native Citrate operations
        let signing_key = crypto::generate_keypair();
        let verifying_key = signing_key.verifying_key();

        println!("Ed25519 keypair generated (for P2P / native Citrate):");
        println!("Private key: {}", hex::encode(signing_key.to_bytes()));
        println!("Public key:  {}", hex::encode(verifying_key.to_bytes()));
    } else {
        // Secp256k1 — MetaMask / Foundry / EVM compatible (default)
        use k256::ecdsa::SigningKey as K256SigningKey;
        use sha3::{Digest, Keccak256};

        let secret_key = K256SigningKey::random(&mut rand::thread_rng());
        let public_key = secret_key.verifying_key();

        // Uncompressed public key (65 bytes: 0x04 || x || y)
        let pubkey_bytes = public_key.to_encoded_point(false);
        // Ethereum address = last 20 bytes of Keccak256(pubkey_xy)
        // Skip the 0x04 prefix byte
        let mut hasher = Keccak256::new();
        hasher.update(pubkey_bytes.as_bytes().get(1..).unwrap_or_default());
        let hash: [u8; 32] = hasher.finalize().into();
        let [_, _, _, _, _, _, _, _, _, _, _, _, address @ ..] = hash;

        let private_key_hex = hex::encode(secret_key.to_bytes());

        println!("Secp256k1 keypair generated (EVM / MetaMask compatible):");
        println!("Private key: 0x{}", private_key_hex);
        println!("Address:     0x{}", hex::encode(address));
        println!();
        println!("Import the private key into MetaMask to use this account.");
        println!("The address above will match what MetaMask displays.");
    }
}

fn show_genesis_info() -> Result<()> {
    println!("=========================================");
    println!("Genesis Block Information");
    println!("=========================================");
    println!();

    info!("Creating genesis block...");
    let genesis_config = genesis::GenesisConfig {
        timestamp: 0,
        chain_id: 40204,
        initial_accounts: vec![],
    };

    let genesis = genesis::create_genesis_block(&genesis_config);

    println!("Block Details:");
    println!("  Height: {}", genesis.header.height);
    println!("  Timestamp: {}", genesis.header.timestamp);
    println!("  Chain ID: {}", genesis_config.chain_id);
    println!(
        "  Block Hash: {}",
        hex::encode(genesis.header.block_hash.as_bytes())
    );
    println!();

    // Embedded models
    println!("Embedded Models ({}):", genesis.embedded_models.len());
    let mut total_embedded_size = 0u64;
    for model in &genesis.embedded_models {
        let size_bytes = model.size_bytes();
        let size_mb = size_bytes as f64 / (1024.0 * 1024.0);
        total_embedded_size = total_embedded_size.saturating_add(size_bytes as u64);
        println!("  - Model ID: {}", model.model_id);
        println!("    Type: {:?}", model.model_type);
        println!("    Size: {:.2} MB ({} bytes)", size_mb, size_bytes);
        println!(
            "    Metadata: {} v{}",
            model.metadata.name, model.metadata.version
        );
        println!();
    }

    let total_embedded_mb = total_embedded_size as f64 / (1024.0 * 1024.0);
    println!(
        "Total Embedded Size: {:.2} MB ({} bytes)",
        total_embedded_mb, total_embedded_size
    );
    println!();

    // Required pins (IPFS models)
    println!("Required IPFS Pins ({}):", genesis.required_pins.len());
    let mut total_ipfs_size = 0u64;
    for pin in &genesis.required_pins {
        let size_mb = pin.size_bytes as f64 / (1024.0 * 1024.0);
        let size_gb = size_mb / 1024.0;
        total_ipfs_size = total_ipfs_size.saturating_add(pin.size_bytes);

        println!("  - Model ID: {}", pin.model_id);
        println!("    IPFS CID: {}", pin.ipfs_cid);
        println!("    Size: {:.2} GB ({:.2} MB)", size_gb, size_mb);
        println!("    SHA256: {}", hex::encode(pin.sha256_hash.as_bytes()));
        println!();
    }

    let total_ipfs_gb = total_ipfs_size as f64 / (1024.0 * 1024.0 * 1024.0);
    println!("Total IPFS Required: {:.2} GB", total_ipfs_gb);
    println!();

    // Overall summary
    println!("=========================================");
    println!("Summary:");
    println!("  Embedded in genesis: {:.2} MB", total_embedded_mb);
    println!("  Required to pin: {:.2} GB", total_ipfs_gb);
    println!(
        "  Total AI models: {} embedded + {} IPFS",
        genesis.embedded_models.len(),
        genesis.required_pins.len()
    );
    println!("=========================================");

    Ok(())
}

/// Encryption-at-rest key sourcing for a light-node / desktop deployment.
///
/// The node itself is key-source-agnostic (`core/storage` was built so "the
/// desktop GUI supplies the bytes, typically from the OS keyring"). Two inputs:
///
/// - `CITRATE_STORAGE_KEY_FILE` (preferred): the path of an owner-only file that
///   holds the key as 64 hex chars. Only the path is in the environment, so the
///   environment of this process (and of anything it starts) discloses nothing.
///   On Unix the file must not be readable or writable by group or others.
/// - `CITRATE_STORAGE_KEY`: the key itself as 64 hex chars. Kept for operator
///   scripts and older desktop builds.
///
/// Setting both is an error. When neither is set the node keeps the default
/// plaintext path (servers / bootnodes / sequencers are unaffected). A malformed
/// value, an unreadable file or a loosely-permissioned file is a hard error (fail
/// closed) rather than a silent downgrade to plaintext.
///
/// The commitment in `<data_dir>/encryption.meta` lets a wrong key fail fast on
/// the next open.
///
/// The inputs are read once per process and the result is kept, so the inline
/// key is removed from this process's environment right after it is read
/// (nothing this node starts later inherits it) and every caller sees the same
/// key.
fn at_rest_encryption_from_env() -> Result<Option<EncryptionAtRestConfig>> {
    static KEY: std::sync::OnceLock<
        std::result::Result<Option<zeroize::Zeroizing<[u8; 32]>>, String>,
    > = std::sync::OnceLock::new();
    let key = KEY.get_or_init(|| {
        let file = std::env::var_os(STORAGE_KEY_FILE_ENV);
        let inline = take_env(STORAGE_KEY_ENV).map(|v| v.to_string());
        storage_key_from(file, inline).map_err(|e| e.to_string())
    });
    match key {
        Ok(k) => Ok(k
            .as_ref()
            .map(|k| EncryptionAtRestConfig::with_raw_key(**k))),
        Err(e) => Err(anyhow::anyhow!("{e}")),
    }
}

/// Read `name` from the environment and remove it, so the value is not left
/// for anything this process reads or starts later. `None` when unset or not
/// valid UTF-8 (the variable is removed either way).
fn take_env(name: &str) -> Option<zeroize::Zeroizing<String>> {
    let value = std::env::var(name).ok().map(zeroize::Zeroizing::new);
    // `remove_var` races with a concurrent environment read in another thread.
    // This runs once, during start-up, before the node spawns anything that
    // reads the environment, and this crate is edition 2021 (where the call is
    // not `unsafe`).
    std::env::remove_var(name);
    value
}

/// The env var holding the storage key inline (hex).
const STORAGE_KEY_ENV: &str = "CITRATE_STORAGE_KEY";
/// The env var naming an owner-only file that holds the storage key (hex).
const STORAGE_KEY_FILE_ENV: &str = "CITRATE_STORAGE_KEY_FILE";

/// The storage key from a key file path or an inline hex value (see
/// [`at_rest_encryption_from_env`]). `None` when neither is set.
fn storage_key_from(
    file: Option<std::ffi::OsString>,
    inline: Option<String>,
) -> Result<Option<zeroize::Zeroizing<[u8; 32]>>> {
    let inline = inline
        .filter(|v| !v.trim().is_empty())
        .map(zeroize::Zeroizing::new);
    let Some(path) = file.filter(|p| !p.is_empty()).map(PathBuf::from) else {
        let Some(raw) = inline else {
            return Ok(None);
        };
        let key = parse_storage_key_hex(raw.trim(), STORAGE_KEY_ENV)?;
        info!("Storage encryption-at-rest ENABLED (key from {STORAGE_KEY_ENV} env)");
        return Ok(Some(key));
    };
    if inline.is_some() {
        anyhow::bail!("set only one of {STORAGE_KEY_FILE_ENV} and {STORAGE_KEY_ENV}");
    }
    let raw = read_key_file(&path)?;
    let key = parse_storage_key_hex(raw.trim(), STORAGE_KEY_FILE_ENV)?;
    info!("Storage encryption-at-rest ENABLED (key from {STORAGE_KEY_FILE_ENV})");
    Ok(Some(key))
}

/// Largest key file read (the key is 64 hex chars plus whitespace).
const MAX_KEY_FILE_BYTES: u64 = 4096;

/// Read the key file. On Unix it is opened once without following a symbolic
/// link, and every check (regular file, owner-only mode, owned by this process's
/// effective user) is made on the open handle, so the file checked is the file
/// read.
#[cfg(unix)]
fn read_key_file(path: &std::path::Path) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read;
    use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
    let err = |e: std::io::Error| anyhow::anyhow!("{STORAGE_KEY_FILE_ENV} {}: {e}", path.display());
    // O_NONBLOCK: opening a FIFO must not block start-up; it fails the
    // regular-file check below instead.
    let file = std::fs::OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .map_err(|e| {
            if e.raw_os_error() == Some(libc::ELOOP) {
                anyhow::anyhow!(
                    "{STORAGE_KEY_FILE_ENV} {} is a symbolic link; name the key file itself",
                    path.display()
                )
            } else {
                err(e)
            }
        })?;
    let meta = file.metadata().map_err(err)?;
    // SAFETY: geteuid has no preconditions and cannot fail.
    let euid = unsafe { libc::geteuid() };
    check_key_file(meta.is_file(), meta.permissions().mode(), meta.uid(), euid)
        .map_err(|e| anyhow::anyhow!("{STORAGE_KEY_FILE_ENV} {}: {e}", path.display()))?;
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_string(&mut raw)
        .map_err(err)?;
    Ok(raw)
}

#[cfg(not(unix))]
fn read_key_file(path: &std::path::Path) -> Result<zeroize::Zeroizing<String>> {
    use std::io::Read;
    let err = |e: std::io::Error| anyhow::anyhow!("{STORAGE_KEY_FILE_ENV} {}: {e}", path.display());
    let file = std::fs::File::open(path).map_err(err)?;
    if !file.metadata().map_err(err)?.is_file() {
        anyhow::bail!(
            "{STORAGE_KEY_FILE_ENV} {} is not a regular file",
            path.display()
        );
    }
    let mut raw = zeroize::Zeroizing::new(String::new());
    file.take(MAX_KEY_FILE_BYTES)
        .read_to_string(&mut raw)
        .map_err(err)?;
    Ok(raw)
}

/// The key file checks, on values taken from the open handle: a regular file,
/// no group or other permission bits, owned by the process's effective user.
#[cfg(unix)]
fn check_key_file(is_file: bool, mode: u32, owner: u32, euid: u32) -> Result<()> {
    if !is_file {
        anyhow::bail!("is not a regular file");
    }
    let mode = mode & 0o777;
    if mode & 0o077 != 0 {
        anyhow::bail!("must be owner-only (mode {mode:o}; expected 600)");
    }
    if owner != euid {
        anyhow::bail!("is owned by uid {owner}, not this process's user (uid {euid})");
    }
    Ok(())
}

/// 64 hex chars → the 32-byte storage key. `source` names the input in errors;
/// the value itself is never echoed.
fn parse_storage_key_hex(hex_str: &str, source: &str) -> Result<zeroize::Zeroizing<[u8; 32]>> {
    let bytes = zeroize::Zeroizing::new(
        hex::decode(hex_str)
            .map_err(|_| anyhow::anyhow!("{source} must be 64 hex chars (32 bytes)"))?,
    );
    if bytes.len() != 32 {
        anyhow::bail!(
            "{source} must decode to exactly 32 bytes, got {}",
            bytes.len()
        );
    }
    let mut key = zeroize::Zeroizing::new([0u8; 32]);
    key.copy_from_slice(&bytes);
    Ok(key)
}

/// `node_main`'s chain-database step: [`prepare_chain_database`] first (a
/// pending or interrupted cold resync is carried out before anything opens the
/// chain database), then the WP-K.6 genesis state-root check on the prepared
/// database.
///
/// Before this, `node_main` opened the chain database (and built genesis into
/// an empty one) BEFORE the resync ran. After a crash in the resync's `Moving`
/// phase that either opened a half-moved RocksDB (the start failed every time:
/// a crash loop) or, with every file already moved but the journal still at
/// `Moving`, built a fresh genesis database that the resumed move then renamed
/// over the moved-aside one, so the signed-vote carry read the new genesis
/// database instead of the old chain.
async fn boot_chain_database(config: &NodeConfig, force_start: bool) -> Result<PreparedChainDb> {
    std::fs::create_dir_all(&config.storage.data_dir)?;
    let prepared = prepare_chain_database(config).await?;
    // If a storage-at-rest key is supplied (CITRATE_STORAGE_KEY, from the parent
    // process's OS keyring), the probe MUST open the DB with the same encryption
    // config as the live `start_node` storage, or the mismatch guard in
    // `open_encrypted` would reject it.
    let probe_storage = StorageManager::with_config(
        &config.storage.data_dir,
        StorageConfig {
            pruning: PruningConfig::default(),
            encryption: prepared.storage_encryption.clone(),
        },
    )?;
    verify_genesis_state_root(
        &probe_storage,
        config.validator.production_mode,
        force_start,
    )?;
    drop(probe_storage);
    Ok(prepared)
}

/// WP-K.6: the persisted state root of block 0 must match the block's header
/// (a node would otherwise run on corrupted state). Production refuses a
/// mismatch unless `--force-start`; a devnet warns. Source: `CF_HEADERS` /
/// `CF_BLOCKS` block 0 and `StateStore::get_state_root`.
fn verify_genesis_state_root(
    storage: &StorageManager,
    production_mode: bool,
    force_start: bool,
) -> Result<()> {
    info!("Genesis block found in storage, verifying state root...");
    let genesis_block = storage
        .blocks
        .get_block_by_height(0)
        .ok()
        .flatten()
        .and_then(|hash| storage.blocks.get_block(&hash).ok().flatten())
        .ok_or_else(|| anyhow::anyhow!("Genesis block must exist (prepare_chain_database)"))?;
    let persisted_root = storage
        .state
        .get_state_root(&genesis_block.header.block_hash)
        .ok()
        .flatten();
    match persisted_root {
        Some(root) if root != genesis_block.state_root => {
            if production_mode && !force_start {
                error!(
                    "FATAL: State root mismatch! Persisted: {}, Expected: {}",
                    root, genesis_block.state_root
                );
                error!("Use --force-start to override (data may be corrupted)");
                return Err(anyhow::anyhow!("State root mismatch on startup"));
            }
            warn!(
                "State root mismatch (devnet mode, continuing): Persisted: {}, Expected: {}",
                root, genesis_block.state_root
            );
        }
        Some(root) => info!("State root verified: {}", root),
        None => {
            // No persisted state root entry for genesis (pre-K.6 data) — skip check
            info!(
                "No persisted state root for genesis block (pre-K.6 data), skipping verification"
            );
        }
    }
    Ok(())
}

/// What [`prepare_chain_database`] hands the rest of `start_node`.
struct PreparedChainDb {
    /// TOK1B rehearsal producer: its coinbase PQAccount from the ceremony book (owner round 7
    /// item 8a), set as the node's coinbase by `start_node`.
    tok1b_producer_coinbase: Option<[u8; 20]>,
    /// Block 0 of the chain database `start_node` opens next: the genesis every
    /// genesis-pinned rule and every genesis-bound component is resolved for.
    running_genesis: Option<[u8; 32]>,
    storage_encryption: Option<EncryptionAtRestConfig>,
    recovery_policy: cold_resync::Policy,
    resync_binding: citrate_storage::signed_votes::Binding,
}

/// Start-up, before any component exists: carry out a pending cold resync
/// (move the chain database aside), then make sure the chain database holds
/// block 0 (write it into the empty database a resync leaves), then read block 0.
/// The order is the point: a genesis read before the move, or a move with no
/// genesis written after it, leaves the node bound to the zero genesis.
async fn prepare_chain_database(config: &NodeConfig) -> Result<PreparedChainDb> {
    // Create storage. When CITRATE_STORAGE_KEY is set the data dir is opened
    // encrypted-at-rest (AES-256-GCM per value) with the raw key from the parent
    // process's OS keyring; absent, the default plaintext path is used.
    let storage_encryption = at_rest_encryption_from_env()?;
    // CV-7c: a cold resync the previous process requested (it was held on a
    // dead branch it could not switch from) moves the chain database aside
    // here, first, before anything reads it; genesis is then written into the
    // empty database below and the node syncs from genesis via its peers.
    let recovery_policy = cold_resync::Policy::from(&config.recovery);
    // the resync reads the moved database's signed-vote record
    // with this node's storage key, and binds the carry file to this chain,
    // genesis and validator.
    let resync_binding = citrate_storage::signed_votes::Binding {
        chain_id: Some(config.chain.chain_id),
        genesis: config
            .chain
            .genesis_hash
            .as_deref()
            .and_then(citrate_storage::signed_votes::Binding::normalize),
        validator: citrate_storage::signed_votes::Binding::normalize(&config.mining.coinbase),
    };
    cold_resync::apply_pending(
        &config.storage.data_dir,
        recovery_policy,
        &cold_resync::Carry {
            encryption: storage_encryption.clone(),
            binding: resync_binding.clone(),
        },
    )?;
    // N1-4: a TOK1B rehearsal config rebuilds its block 0 from the ceremony outputs through
    // the builder and registers it with the TOK1B tables BEFORE the genesis build and every
    // rule resolution below (a production config: nothing, and `tok1b` stays refused, X17).
    let tok1b_prepared = tok1b_genesis::prepare_rehearsal_node(
        config.chain.chain_id,
        config.chain.genesis_profile.as_deref(),
        config.chain.tok1b_rehearsal.as_ref(),
    )?;
    let tok1b_rehearsal = tok1b_prepared.map(|r| r.genesis_hash);
    // A data directory that already holds a rehearsal block 0 runs only with that rehearsal
    // rebuilt and registered (never under other rules).
    tok1b_genesis::check_data_dir_marker(&config.storage.data_dir, tok1b_rehearsal)?;
    // Rules compiled for THIS chain's block 0 (keyed by genesis hash, not chain id: r1005
    // and r1006 share 40204). Read before any consensus or execution component exists.
    // Block 0 is written first when the store has none (the empty database a cold
    // resync leaves), so every component below binds the real genesis, never zero.
    let running_genesis: Option<[u8; 32]> = {
        let probe = Arc::new(StorageManager::with_config(
            &config.storage.data_dir,
            StorageConfig {
                pruning: PruningConfig::default(),
                encryption: storage_encryption.clone(),
            },
        )?);
        // A rehearsal marks an EMPTY data directory before its block 0 is written, so a crash
        // between the two never leaves an unmarked rehearsal block 0 behind (a directory that
        // already holds a block 0 is never marked; the check below refuses a foreign one).
        if let Some(h) = tok1b_rehearsal {
            if !stored_genesis_present(&probe) {
                tok1b_genesis::write_data_dir_marker(&config.storage.data_dir, h)?;
            }
        }
        if ensure_genesis_block(
            probe.clone(),
            config.chain.chain_id,
            config.chain.genesis_profile.as_deref(),
            config.chain.mpt_state_root_height,
        )
        .await?
        {
            info!("Genesis written at start-up (empty chain database)");
        }
        let g = probe
            .blocks
            .get_block_by_height(0)
            .ok()
            .flatten()
            .map(|h| *h.as_bytes());
        drop(probe);
        g
    };
    // The data directory's block 0 must be the rehearsal block 0 just rebuilt (a directory
    // from another allocation or timestamp would run the TOK1B rules on a block 0 the builder
    // never accepted).
    if let Some(h) = tok1b_rehearsal {
        if running_genesis != Some(h) {
            anyhow::bail!(
                "the data directory's block 0 ({}) is not the TOK1B rehearsal genesis 0x{} the \
                 builder built from [chain.tok1b_rehearsal]; use a fresh data directory",
                running_genesis
                    .map(|g| format!("0x{}", hex::encode(g)))
                    .unwrap_or_else(|| "none".into()),
                hex::encode(h)
            );
        }
    }
    Ok(PreparedChainDb {
        tok1b_producer_coinbase: tok1b_prepared.and_then(|r| r.producer_coinbase),
        running_genesis,
        storage_encryption,
        recovery_policy,
        resync_binding,
    })
}

/// Runs the node on a chain database [`prepare_chain_database`] prepared (the
/// callers, `node_main` and `run_devnet`, run it before anything else opens the
/// database).
async fn start_node(config: NodeConfig, prepared: PreparedChainDb) -> Result<()> {
    info!("Starting Citrate node...");
    // The TOK1B producer coinbase may be set from the ceremony book below.
    let mut config = config;
    let PreparedChainDb {
        tok1b_producer_coinbase,
        running_genesis,
        storage_encryption,
        recovery_policy,
        resync_binding,
    } = prepared;
    let genesis_acts = running_genesis
        .and_then(|g| citrate_consensus::hardening::rules_for_genesis(config.chain.chain_id, &g));
    genesis::r1006_boot_guard(
        config.chain.chain_id,
        config.chain.genesis_profile.as_deref(),
        running_genesis.as_ref(),
        &citrate_economics::r1006::readiness()
            .map_err(|e| anyhow::anyhow!("invalid r1006 genesis: {e}"))?,
        genesis::r1006_rehearsal_from_env(),
    )?;
    genesis::r1007_boot_guard(
        config.chain.chain_id,
        config.chain.genesis_profile.as_deref(),
        running_genesis.as_ref(),
        &citrate_economics::r1007::readiness()
            .map_err(|e| anyhow::anyhow!("invalid r1007 genesis: {e}"))?,
        genesis::r1006_rehearsal_from_env(),
    )?;
    genesis::tok1b_boot_guard(
        config.chain.chain_id,
        config.chain.genesis_profile.as_deref(),
        running_genesis.as_ref(),
        citrate_consensus::tok1b_hardening::is_tok1b_genesis,
    )?;
    // Owner round 7 item 8a: a TOK1B rehearsal producer's coinbase is its PQAccount from the
    // ceremony book ([mining] coinbase may only repeat it).
    if let Some(cb) = tok1b_producer_coinbase {
        config.mining.coinbase = tok1b_genesis::coinbase_from_book(&config.mining.coinbase, cb)?;
        info!(
            "TOK1B producer coinbase from the ceremony book: 0x{}",
            config.mining.coinbase
        );
    }
    // r1007 (S3-6): the chain parameters compiled for this block 0; the node's
    // [checkpoint] section may only repeat them. Data source: GENESIS_CHAIN_PARAMS.
    let genesis_params = running_genesis.and_then(|g| {
        citrate_consensus::genesis_params::chain_params_for_genesis(config.chain.chain_id, &g)
    });
    genesis::check_checkpoint_params(genesis_params.as_ref(), &config.checkpoint)?;
    if let Some(p) = &genesis_params {
        info!("Genesis chain parameters: {}", p.render());
    }
    // fed#535: the slot length and chain-params fingerprint, one greppable line.
    info!(
        "{}",
        slot_config_line(
            config.mining.target_block_time,
            genesis_params.as_ref().map(|p| p.render()).as_deref()
        )
    );
    let on_demand = producer::check_mine_on_demand(
        std::env::var(producer::MINE_ON_DEMAND_ENV).ok().as_deref(),
        config.chain.genesis_profile.as_deref(),
        config.rpc.listen_addr.ip().is_loopback(),
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    producer::set_mine_on_demand(on_demand);
    if on_demand {
        warn!("Build devnet: blocks are produced only when a transaction is pending");
    }
    if let Some(a) = &genesis_acts {
        for (name, h) in a.entries() {
            let wired = citrate_consensus::hardening::GenesisActivations::WIRED.contains(&name);
            info!(
                "Genesis-pinned rule {name}: {} ({})",
                h.map(|h| format!("from height {h}"))
                    .unwrap_or_else(|| "not scheduled".into()),
                if wired {
                    "enforced by this build"
                } else {
                    "recorded; the rule is not in this build"
                }
            );
        }
    }
    // HUP-S7.2: the agent precompile fork height, published before any
    // execution component is built. 40204 pins it at genesis (active from
    // block 1); other chains are off unless env or config sets a height. On a
    // release network only the release pin sets it; a disagreeing env or config
    // value aborts start-up instead of forking this node at the height.
    let (agent_fork_height, agent_fork_source) = citrate_execution::agent_fork::init_for_chain(
        config.chain.chain_id,
        config.chain.agent_precompiles_height,
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    match agent_fork_height {
        Some(h) => info!(
            "Agent precompile fork ACTIVE from height {} (source: {}): 0x0112 LORA_APPLY, \
             0x0113 LORA_MERGE, 0x0121 MEMORY_ANCHOR_VERIFY, 0x0122 AGENT_OPS",
            h, agent_fork_source
        ),
        None => info!(
            "Agent precompile fork not scheduled (source: {}); precompile set unchanged",
            agent_fork_source
        ),
    }
    // The exact-created-code rule, published before any execution component is
    // built. Unset by default on every chain (the padded legacy form, as the
    // previous binary); a new genesis sets 0 through `[chain]
    // exact_create_code_height` or the env override.
    let (exact_code_height, exact_code_source) = citrate_execution::exact_code::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
        config.chain.exact_create_code_height,
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    match exact_code_height {
        Some(h) => info!(
            "Exact created-code rule ACTIVE from height {} (source: {}): contracts created \
             inside a call store their original code bytes",
            h, exact_code_source
        ),
        None => info!(
            "Exact created-code rule not scheduled (source: {}); created code stored as before",
            exact_code_source
        ),
    }
    // Canonical ECVRF proof encoding height, published before the DAG store
    // (whose VRF selector captures it) is built. 40204 leaves it unscheduled
    // in this release; a disagreeing env or config value on a release network
    // aborts start-up instead of forking this node at the height.
    let (vrf_encoding_height, vrf_encoding_source) =
        citrate_consensus::vrf_encoding::init_for_genesis(
            config.chain.chain_id,
            running_genesis.as_ref(),
            config.chain.vrf_canonical_encoding_height,
        )
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    match vrf_encoding_height {
        Some(h) => info!(
            "Canonical ECVRF proof encoding required from height {} (source: {})",
            h, vrf_encoding_source
        ),
        None => info!(
            "Canonical ECVRF proof encoding not scheduled (source: {}); proof decoding unchanged",
            vrf_encoding_source
        ),
    }
    // TOK1B consensus hardening (strict ed25519 for block signatures and 0x0120, and the
    // registry-bound RFC 9381 block VRF), published before the DAG store and the executor
    // are built. On only for a genesis listed in `tok1b_hardening::TOK1B_HARDENED_GENESES`;
    // every other genesis keeps its rules.
    if citrate_consensus::tok1b_hardening::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
    ) {
        info!("TOK1B consensus hardening active for this genesis");
        // Bootstrap-only EOA rule: publish the genesis system table before the
        // mempool and the executor are built. No table = no transaction admitted.
        match citrate_consensus::tok1b_eoa::init_for_genesis(
            config.chain.chain_id,
            running_genesis.as_ref(),
        ) {
            Some(_) => info!("TOK1B bootstrap-only EOA rule active (system table found)"),
            None => warn!(
                "TOK1B genesis has no system table: the bootstrap-only EOA rule admits no transaction"
            ),
        }
    }
    // Supply-accounting hardening fork height, published before any execution
    // component is built. Not scheduled on 40204 until a release pins it; on a
    // release network a disagreeing env or config value aborts start-up.
    let (supply_height, supply_source) = citrate_execution::supply_hardening::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
        config.chain.supply_hardening_height,
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    match supply_height {
        Some(h) => info!(
            "Supply hardening fork ACTIVE from height {} (source: {})",
            h, supply_source
        ),
        None => info!(
            "Supply hardening fork not scheduled (source: {}); legacy rules",
            supply_source
        ),
    }
    // TOK1B execution rule (plain transfers to code accounts run the EVM call
    // path), keyed to the loaded genesis; off on r1006/r1007 and every genesis
    // without an entry in `tok1b_exec::TOK1B_EXEC_GENESES`.
    if citrate_execution::tok1b_exec::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
    ) {
        info!(
            "TOK1B execution rule ACTIVE: plain transfers to code accounts run the EVM call path"
        );
    }
    // TOK1B emission settlement (pool debit, payout rule, runtime supply cap), keyed to
    // the loaded genesis through `tok1b_profile::TOK1B_EMISSION_PROFILES`; nothing is
    // installed on r1005..r1007 or any genesis without a profile. A profile the rule
    // refuses aborts start-up.
    if citrate_economics::tok1b_emission::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?
    {
        info!("TOK1B emission settlement ACTIVE: emission is debited from the emission pool");
    }
    // Storage-root hardening fork height, published before state is hydrated
    // and before any execution component is built. Not scheduled on 40204 until
    // a release pins it; on a release network a disagreeing env or config value
    // aborts start-up.
    let (storage_root_height, storage_root_source) =
        citrate_execution::storage_root_hardening::init_for_genesis(
            config.chain.chain_id,
            running_genesis.as_ref(),
            config.chain.storage_root_hardening_height,
        )
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    match storage_root_height {
        Some(h) => info!(
            "Storage root hardening fork ACTIVE from height {} (source: {})",
            h, storage_root_source
        ),
        None => info!(
            "Storage root hardening fork not scheduled (source: {}); legacy rules",
            storage_root_source
        ),
    }
    // CV-14: the standard, incremental MPT state root (an r1007 genesis rule),
    // published before state is hydrated and before any root is computed.
    let (mpt_root_height, mpt_root_source) = citrate_execution::mpt_state_root::init_for_genesis(
        config.chain.chain_id,
        running_genesis.as_ref(),
        config.chain.mpt_state_root_height,
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    match mpt_root_height {
        Some(h) => info!(
            "MPT state root ACTIVE from height {} (source: {})",
            h, mpt_root_source
        ),
        None => info!(
            "MPT state root not scheduled (source: {}); legacy state root",
            mpt_root_source
        ),
    }

    info!("Chain ID: {}", config.chain.chain_id);
    info!("Data directory: {:?}", config.storage.data_dir);

    // PBA-R2: fix the block-validity hardening activation height BEFORE any
    // consensus component (GhostDag, Executor, SyncManager, GossipProtocol) is
    // constructed; each captures it at construction. A consensus parameter:
    // an unparseable override, or one that disagrees with the height pinned
    // in this release for the chain, aborts start-up rather than being ignored.
    //
    // The chain id is the CONFIGURED one. `CITRATE_CHAIN_ID`, which older
    // execution constructors read on their own, must agree with it.
    citrate_consensus::hardening::check_chain_id_env(
        config.chain.chain_id,
        std::env::var("CITRATE_CHAIN_ID").ok().as_deref(),
    )
    .map_err(|e| anyhow::anyhow!("{}", e))?;
    let node_manifest: Option<consensus_manifest::ConsensusManifest>;
    let pba_activation = {
        // ONE store, ONE resolution order (release pin for the chain, then
        // env override, then [chain] key): consensus, network and execution
        // (`citrate_execution::activation`) all read what this publishes.
        let pba = citrate_consensus::hardening::init_pba_hardening_for_genesis(
            config.chain.chain_id,
            genesis_acts.as_ref(),
            config.chain.pba_hardening_height,
            config.chain.dev_profile,
        )
        .map_err(|e| anyhow::anyhow!("{}", e))?;
        // Consensus-alignment stamp. ONE manifest for the boot log, the node-identity RPC
        // and `citrate consensus` (ConsensusManifest::for_node): every height is read from
        // its process store, all published above, and it is bound to the loaded genesis.
        let manifest = consensus_manifest::ConsensusManifest::for_node(
            config.chain.genesis_profile.as_deref(),
            running_genesis.as_ref(),
        );
        info!(
            "Consensus manifest: git={}{} halo2={} pba_hardening_height={:?} fingerprint={}",
            manifest.git_sha,
            if manifest.git_dirty { "(DIRTY)" } else { "" },
            manifest.feat_halo2_verifier,
            manifest.pba_hardening_height,
            manifest.fingerprint
        );
        if manifest.git_dirty {
            warn!("Node built from a DIRTY tree — not reproducibly aligned with the fleet");
        }
        let fp = manifest.fingerprint.clone();
        node_manifest = Some(manifest);
        match pba.height {
            Some(h) => info!(
                "Block-validity hardening ACTIVE from height {} [{}] (tx signature + \
                 canonical id on import, content-bound tx_root, timestamp bound)",
                h,
                pba.describe()
            ),
            None => info!(
                "Block-validity hardening not scheduled: {}; legacy validity rules apply",
                pba.describe()
            ),
        }
        info!(
            "Consensus fingerprint {} with activation {} = {}",
            fp,
            pba.describe(),
            pba.fingerprint(&fp)
        );
        pba
    };
    // Initialize metrics server
    let metrics_addr =
        std::env::var("CITRATE_METRICS_ADDR").unwrap_or_else(|_| "127.0.0.1:9090".to_string());
    if let Err(e) = metrics::init_metrics(&metrics_addr) {
        warn!("Failed to initialize metrics server: {}", e);
    } else {
        info!("Metrics server started on http://{}/metrics", metrics_addr);
    }

    // Record node start time for uptime tracking, and sample uptime + process
    // RSS every 15s. The RSS gauge (`process_resident_memory_bytes`) feeds the
    // PIL-13 ProducerMemoryHigh alert (>3 GB sustained 2m) — at a 15s cadence
    // the alert's `for: 2m` window always has fresh samples.
    let node_start_time = std::time::Instant::now();
    tokio::spawn(async move {
        let mut tick = tokio::time::interval(Duration::from_secs(15));
        loop {
            tick.tick().await;
            metrics::record_uptime(node_start_time);
            metrics::record_process_rss();
        }
    });

    // Create storage (the cold resync above already moved a dead branch's
    // database aside and wrote genesis into the empty one).
    let storage = Arc::new(StorageManager::with_config(
        &config.storage.data_dir,
        StorageConfig {
            pruning: PruningConfig {
                keep_blocks: config.storage.keep_blocks,
                keep_states: config.storage.keep_blocks,
                interval: Duration::from_secs(3600),
                batch_size: 1000,
                auto_prune: config.storage.pruning,
            },
            encryption: storage_encryption,
        },
    )?);
    // a voting validator's signed-vote record carried across that
    // resync goes back into the new database now, before anything that can
    // sign is built. A record that cannot be imported stops the start.
    cold_resync::import_carried_votes_bound(&storage, &config.storage.data_dir, &resync_binding)?;
    // The genesis every component below binds: the block 0 written or loaded at
    // the top of start_node, the one the genesis-pinned rules were resolved for.
    // Never the zero hash (a node bound to it is refused by every peer).
    let stored_genesis = bound_genesis_hash(&storage)?;
    if running_genesis != Some(*stored_genesis.as_bytes()) {
        anyhow::bail!(
            "genesis changed during start-up (rules resolved for {:?}, chain database holds {})",
            running_genesis.map(hex::encode),
            stored_genesis
        );
    }

    // A release network's genesis only runs under that network's chain id: the
    // genesis block does not commit to the chain id, so otherwise a node could
    // escape the chain's release pin by changing [chain] chain_id alone.
    if let Some(g0) = storage.blocks.get_block_by_height(0)? {
        citrate_consensus::hardening::check_genesis_chain(config.chain.chain_id, g0.as_bytes())
            .map_err(|e| anyhow::anyhow!("{}", e))?;
    }

    // Rejoin after activation: remove stored blocks at or above the activation
    // height that are invalid under the rules (a node that kept running an
    // older release past it holds such blocks), before the DAG store, GhostDAG
    // or the applier load anything. See node/src/hardening_rejoin.rs.
    let rejoin = hardening_rejoin::purge_invalid_post_activation(
        &storage,
        citrate_consensus::hardening::PbaHardening::from_process(),
        config.chain.chain_id,
    )
    .map_err(|e| {
        let h = pba_activation.height.unwrap_or_default();
        anyhow::anyhow!(
            "{}\n(start-up check failed: {})",
            hardening_rejoin::manual_resync_instructions(&config.storage.data_dir, h),
            e
        )
    })?;
    // Blocks stored from here on have passed the rules, so the next start-up
    // check need not verify them again (see hardening_rejoin).
    if let Some(h) = pba_activation.height {
        let storage = storage.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(30));
            loop {
                tick.tick().await;
                if let Ok(latest) = storage.blocks.get_latest_height() {
                    if let Err(e) = hardening_rejoin::mark_verified_through(&storage, h, latest) {
                        warn!("start-up check marker: {}", e);
                    }
                }
            }
        });
    }
    // Without execute-on-receive the node has no path to rebuild state from
    // genesis, so a purged applied tip needs a manual resync.
    // (Also when an earlier start removed the blocks but stopped before the
    // rebuild: the applied-tip pointer then names a block that is gone.)
    let applied_tip_gone = storage
        .blocks
        .get_applied_tip()?
        .is_some_and(|(h, _)| !storage.blocks.has_block(&h).unwrap_or(true));
    if (rejoin.applied_tip_purged || applied_tip_gone)
        && std::env::var("CITRATE_BLOCK_V2")
            .map(|v| !(v == "1" || v.eq_ignore_ascii_case("true")))
            .unwrap_or(false)
    {
        return Err(anyhow::anyhow!(
            "{}",
            hardening_rejoin::manual_resync_instructions(
                &config.storage.data_dir,
                pba_activation.height.unwrap_or_default()
            )
        ));
    }

    // Create state DB and executor with persistent storage
    let state_db = Arc::new(StateDB::new());
    let state_manager = Arc::new(citrate_storage::state_manager::StateManager::new(
        storage.db.clone(),
    ));

    // Load existing state from storage into memory and verify it against the
    // applied tip's committed root (boot_state.rs; the split-heal harness's
    // disk-reload restart runs the same function).
    boot_state::hydrate_state_db(&storage, &state_db)?;

    // Spec review D4 (start-up check, not a consensus rule): a release whose compiled TOK1B
    // mainnet T0 is earlier than the emission clock this chain has already reached would skip
    // the base schedule between them. Read the clock from the pool holder's state and refuse.
    if let Some(profile) = running_genesis.as_ref().and_then(|g| {
        citrate_consensus::tok1b_profile::emission_profile_for_genesis(config.chain.chain_id, g)
    }) {
        let pool = citrate_execution::types::Address(profile.emission_pool_holder);
        let key = citrate_execution::tok1b_settlement::slot_key(
            citrate_execution::tok1b_settlement::slot::CLOCK,
        );
        let clock_word = match state_db.get_storage(&pool, &key) {
            Some(w) => Some(w),
            None => storage
                .state
                .get_storage(&pool, &key)
                .map_err(|e| anyhow::anyhow!("TOK1B emission clock unreadable: {e}"))?,
        };
        citrate_economics::tok1b_emission::check_mainnet_t0_against_clock(
            profile.mainnet_t0_secs,
            clock_word.as_deref(),
        )
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    }

    // MCP + inference service
    let mcp = Arc::new(citrate_mcp::MCPService::new(storage.clone()));
    // Provider address from config.mining.coinbase (hex 0x...)
    let provider_addr = {
        let mut a = [0u8; 20];
        let s = config.mining.coinbase.trim_start_matches("0x");
        if let Ok(bytes) = hex::decode(s) {
            if let Some(first) = bytes.first_chunk::<20>() {
                a = *first;
            }
        }
        citrate_execution::types::Address(a)
    };
    // Flat provider fee = 0.01 SALT (1e16 wei)
    let provider_fee = primitive_types::U256::from(10u128.pow(16));
    let inf_svc = Arc::new(crate::inference::NodeInferenceService::new(
        mcp.clone(),
        provider_addr,
        provider_fee,
    ));

    // Artifact service with governance provider list override
    let gov_addr = {
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = 0x03;
        citrate_execution::types::Address(a)
    };
    let providers_from_gov: Option<Vec<String>> = state_db
        .get_storage(&gov_addr, b"PARAM:ipfs_providers")
        .and_then(|bytes| String::from_utf8(bytes).ok())
        .map(|s| {
            s.split(',')
                .map(|x| x.trim().to_string())
                .filter(|x| !x.is_empty())
                .collect()
        });
    let art_svc = if let Some(providers) = providers_from_gov {
        Arc::new(crate::artifact::NodeArtifactService::new_with_providers(
            providers,
        ))
    } else {
        let ipfs_api = std::env::var("CITRATE_IPFS_API").ok();
        Arc::new(crate::artifact::NodeArtifactService::new(ipfs_api))
    };

    let storage_bridge: Arc<dyn citrate_execution::executor::AIModelStorage> =
        Arc::new(adapters::StorageAdapter::new(state_manager.clone()));
    let registry_bridge: Arc<dyn citrate_execution::executor::ModelRegistryAdapter> =
        Arc::new(adapters::MCPRegistryBridge::new(mcp.clone()));

    // The configured chain id, not `CITRATE_CHAIN_ID` (checked equal above).
    let exec_base = Executor::with_storage_and_chain_id(
        state_db,
        Some(storage.state.clone()),
        config.chain.chain_id,
    );
    let executor = Arc::new(
        exec_base
            .with_ai_storage_adapter(storage_bridge)
            .with_model_registry_adapter(registry_bridge)
            .with_inference_service(inf_svc)
            .with_artifact_service(art_svc),
    );

    // Governance params: read min_gas_price override
    let governance_addr = {
        let mut a = [0u8; 20];
        a[18] = 0x10;
        a[19] = 0x03;
        citrate_execution::types::Address(a)
    };
    let mut min_gas_price_override: Option<u64> = None;
    if let Some(bytes) = executor
        .state_db()
        .get_storage(&governance_addr, b"PARAM:min_gas_price")
    {
        if let Some(arr) = bytes.first_chunk::<8>() {
            min_gas_price_override = Some(u64::from_le_bytes(*arr));
        } else if let Some(arr) = bytes.first_chunk::<4>() {
            // support 32-bit little endian as fallback
            min_gas_price_override = Some(u32::from_le_bytes(*arr) as u64);
        }
    }

    // Mempool config from env overrides.
    // PBA-L1a-007: a production (non-devnet) build refuses to MINE with
    // signature verification disabled; unrecognised values fail closed.
    let require_valid_signature = startup_guards::resolve_require_valid_signature(
        std::env::var("CITRATE_REQUIRE_VALID_SIGNATURE")
            .ok()
            .as_deref(),
        config.mining.enabled,
        cfg!(feature = "devnet"),
    )
    .map_err(|e| anyhow::anyhow!(e))?;
    if !require_valid_signature {
        warn!(
            "Mempool signature verification is DISABLED (CITRATE_REQUIRE_VALID_SIGNATURE). \
             Never run this on a public network."
        );
    }

    // Create mempool
    // Per-sender cap is overridable via CITRATE_MEMPOOL_MAX_PER_SENDER. The
    // default of 100 is the production value; benchmark and load-test runs
    // raise it (e.g., 10000) to characterize throughput at the block builder
    // level rather than being capped at the per-sender admission gate.
    // Mempool max_size is also overridable via CITRATE_MEMPOOL_MAX_SIZE so a
    // raised per-sender cap can actually be exercised.
    let mempool_max_per_sender: usize = std::env::var("CITRATE_MEMPOOL_MAX_PER_SENDER")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(100);
    let mempool_max_size =
        mempool_max_size_from(std::env::var("CITRATE_MEMPOOL_MAX_SIZE").ok().as_deref());
    if mempool_max_per_sender != 100 || mempool_max_size != 10000 {
        tracing::info!(
            "Mempool overrides active: max_size={} max_per_sender={}",
            mempool_max_size,
            mempool_max_per_sender
        );
    }
    // TOK1B wrapped re-proof (owner decision 2026-12-20): the mempool and transaction gossip
    // admit a large wrapped reprove only once the next block (applied tip + 1) is at or above
    // its activation height, read from the same applied tip as the native-signature policy.
    // The block rule reads each block's own height. Unreadable tip: refused (fails closed).
    citrate_consensus::tx_size::set_policy_tip_reader({
        let st = storage.clone();
        Arc::new(move || st.blocks.get_latest_height().ok())
    });
    match citrate_consensus::tx_size::membership_reprove_activation() {
        Some(h) => info!("TOK1B wrapped membership re-proof: large input from height {h}"),
        None if citrate_consensus::tok1b_hardening::active() => {
            info!("TOK1B wrapped membership re-proof: not scheduled for this genesis")
        }
        None => {}
    }
    let mempool = Arc::new(
        Mempool::new(MempoolConfig {
            max_size: mempool_max_size,
            max_per_sender: mempool_max_per_sender,
            min_gas_price: min_gas_price_override.unwrap_or(config.mining.min_gas_price),
            tx_expiry_secs: 3600,
            allow_replacement: true,
            replacement_factor: 110,
            require_valid_signature,
            chain_id: config.chain.chain_id,
            max_nonce_gap: 16, // RM-B1 / WP-C4.1 (audit M-SEQ-01): Geth default
        })
        // PBA-L1a-001: bound admitted nonces against the sender's COMMITTED nonce
        // (stale and far-future nonces rejected on every ingress, new senders too).
        .with_state_nonce_reader({
            let exec = executor.clone();
            Arc::new(move |pk: &citrate_consensus::types::PublicKey| {
                exec.get_nonce(&citrate_execution::address_utils::normalize_address(pk))
            })
        })
        // r1007 (spec 06 D6): the window counts from the sender's run included on
        // the applied chain but not yet executed, so a steady sender is not
        // refused while its txs wait one block for acceptance. Same bound (16).
        .with_included_nonce_reader(crate::mergeset::included_nonce_reader(storage.clone()))
        // PBA-N9 (security#134): reject a transaction on every ingress path when the
        // sender's committed balance cannot cover it together with its already-pooled
        // transactions. Without this the pool admits unfunded floods that evict honest
        // txs and yield empty blocks at zero cost. Balances are far below u128::MAX
        // (supply is 1e30 wei), so the U256->u128 saturation never loses precision.
        .with_state_balance_reader({
            let exec = executor.clone();
            Arc::new(move |pk: &citrate_consensus::types::PublicKey| {
                let bal =
                    exec.get_balance(&citrate_execution::address_utils::normalize_address(pk));
                let cap = primitive_types::U256::from(u128::MAX);
                (if bal > cap { cap } else { bal }).low_u128()
            })
        })
        // TOK1B zero-fee class (owner R6.8, ADR 5.3): drop a call that reverts
        // against the latest state, on the executor's isolated simulation (no
        // shared state touched), bounded in time. Never called off TOK1B.
        .with_fee_exempt_simulator(citrate_sequencer::fee_exempt_guard::executor_simulator(
            executor.clone(),
            {
                let storage = storage.clone();
                Arc::new(move || storage.blocks.get_latest_height().unwrap_or(0))
            },
            std::time::Duration::from_secs(2),
        ))
        // Native signatures: from tip H - 1 the pool admits only the chain-bound
        // (v2) digest and evicts legacy ones (`citrate_consensus::native_sig`).
        .with_native_sig_policy(
            citrate_consensus::hardening::PbaHardening::from_process(),
            {
                let st = storage.clone();
                Arc::new(move || st.blocks.get_latest_height().ok())
            },
        ),
    );

    // PBA-L1a-017: apply `tx_expiry_secs` with a periodic
    // `Mempool::clear_expired` sweep (once a minute).
    {
        let mempool_expiry = mempool.clone();
        tokio::spawn(async move {
            let mut tick = tokio::time::interval(std::time::Duration::from_secs(60));
            loop {
                tick.tick().await;
                mempool_expiry.clear_expired().await;
            }
        });
    }

    // Create peer manager
    let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig {
        max_peers: config.network.max_peers,
        max_inbound: config.network.max_peers / 2,
        max_outbound: config.network.max_peers / 2,
        peer_timeout: std::time::Duration::from_secs(30),
        ban_duration: std::time::Duration::from_secs(3600),
        score_threshold: -100,
    }));

    // Optionally start Prometheus metrics server
    let metrics_enabled = std::env::var("CITRATE_METRICS")
        .map(|v| matches!(v.to_lowercase().as_str(), "1" | "true" | "yes" | "on"))
        .unwrap_or(false);
    // PBA-L1a-024: default to loopback, and an unparsable address disables the
    // metrics server instead of silently binding 0.0.0.0.
    let metrics_addr = if metrics_enabled {
        let raw = std::env::var("CITRATE_METRICS_ADDR").ok();
        let resolved = startup_guards::resolve_metrics_addr(raw.as_deref());
        if resolved.is_none() {
            tracing::error!(
                "Invalid CITRATE_METRICS_ADDR '{}', skipping metrics server",
                raw.unwrap_or_default()
            );
        }
        resolved
    } else {
        None
    };
    if let Some(addr) = metrics_addr {
        // VERIFY-255-O1 (INFO): the metrics endpoint serves read-only status gauges
        // (including the F2 catch-up gauges) and defaults to loopback. If an operator has
        // pointed CITRATE_METRICS_ADDR at a non-loopback interface, those gauges become
        // reachable off-box. That is read-only data, so this is a startup WARN (not a
        // refusal); the operator-gated catch-up OVERRIDE RPC stays loopback-gated regardless.
        if !addr.ip().is_loopback() {
            tracing::warn!(
                "CITRATE_METRICS_ADDR binds the metrics/status gauges to non-loopback {} — \
                 these read-only gauges will be reachable off-box. Bind 127.0.0.1 (the default) \
                 and expose metrics via a trusted scraper/proxy if you need remote access.",
                addr
            );
        }
        tokio::spawn(async move {
            if let Err(e) = citrate_api::metrics_server::MetricsServer::new(addr)
                .start()
                .await
            {
                tracing::warn!("Metrics server failed: {}", e);
            }
        });
        info!("Metrics server enabled at {}", addr);
    }

    // WP-K.2: Create shared DAG store and GhostDag BEFORE spawning the network
    // handler, so both the producer and network handler operate on the same DAG.
    // This ensures network-received blocks feed into the live fork-choice.
    // WP-S.1: Use persistent RocksDB-backed DAG store for restart survivability.
    // WP-W.2: Wire VRF strictness from config to DAG store
    let strict_vrf = config.vrf.strict_vrf;
    // VALIDATOR-S1 (v5): parse the ValidatorRegistry config once. When set, the node
    // enforces stake-gated proposer membership — a shared selector is attached to the DAG
    // store (admission gate) and rebuilt each epoch from the registry (registry_sync).
    // OFF by default (env unset) → no selector, no behavior change.
    // On the r1006 genesis with its producer set filled, the registry and the activation
    // height are compiled into the genesis profile (genesis::resolve_validator_registry);
    // the env may only repeat them. On any other chain the env decides, as before.
    let compiled_validator_set = genesis::compiled_validator_set(running_genesis.as_ref())?;
    let validator_registry: Option<([u8; 20], u64)> = genesis::resolve_validator_registry(
        compiled_validator_set,
        std::env::var("CITRATE_VALIDATOR_REGISTRY").ok().as_deref(),
        std::env::var("CITRATE_VALIDATOR_ACTIVATION_HEIGHT")
            .ok()
            .as_deref(),
    )?;
    // VALIDATOR-S1 §R': fail fast if the activation height is below the FIRST
    // materialized snapshot S(1) = EPOCH - SNAPSHOT_LAG (= 800). Below S(1) no epoch
    // policy is ever materialized, so — with the §R' hard-reject — every block at/above
    // activation but below 800 would be rejected (a node brick). Refuse to start rather
    // than silently misconfigure the fleet.
    if let Some((_, activation)) = &validator_registry {
        let s1 = registry_sync::EPOCH - registry_sync::SNAPSHOT_LAG;
        if *activation < s1 {
            return Err(anyhow::anyhow!(
                "CITRATE_VALIDATOR_ACTIVATION_HEIGHT {} is below the first snapshot S(1)={}; \
                 §R' vesting cannot be enforced before an epoch policy exists",
                activation,
                s1
            ));
        }
        // §R' hard-reject: teach the executor the activation height INDEPENDENTLY of the
        // (initially-None) policy cell, so a None policy at/above activation is a rejectable
        // fault rather than a silent skip (which would fork this node from the fleet).
        executor.set_validator_activation_height(*activation);
    }
    // The shared proposer selector — the SAME Arc the DAG store admits against and the
    // snapshot-sync rebuilds. production() disables the forgeable legacy VRF path.
    let validator_selector: Option<Arc<citrate_consensus::vrf::VrfProposerSelector>> =
        validator_registry.as_ref().map(|_| {
            // PSET-EPOCH: judge each block against its own epoch's set.
            Arc::new(
                citrate_consensus::vrf::VrfProposerSelector::production()
                    .with_snapshot_schedule(registry_sync::EPOCH, registry_sync::SNAPSHOT_LAG),
            )
        });

    let shared_dag_store = {
        let kv = Arc::new(persistent_dag::RocksDbKvStore::new(storage.db.clone()));
        match DagStore::persistent_with_strict_vrf(kv, strict_vrf) {
            Ok(store) => {
                // VALIDATOR-S1: attach the shared selector + fleet-wide activation height so
                // admission enforces membership at/above the cutover. Empty until first sync.
                let store = match (&validator_selector, &validator_registry) {
                    (Some(sel), Some((_, activation))) => store
                        .with_proposer_selector(sel.clone())
                        .with_enforcement_activation_height(*activation),
                    _ => store,
                };
                let resident_bodies = memory_bounds::dag_resident_bodies();
                let store = store.with_resident_body_cap(resident_bodies);
                info!(
                    "DAG store created with strict_vrf={} resident_bodies={}",
                    strict_vrf, resident_bodies
                );
                Arc::new(store)
            }
            Err(e) => {
                warn!("Failed to load persistent DAG, starting fresh: {}", e);
                Arc::new(DagStore::new())
            }
        }
    };
    // PIL-42's genesis DAG seed moved into `BlockAdmission::seed_genesis` (see
    // SYNC-S1 D2 below) so that every chain-store/DAG-store consistency concern
    // lives in one module under one set of rules.
    // G11: the pruning-point walk reads headers DAG pruning dropped from the
    // chain store (a late or side-branch block inside the undo window).
    let shared_ghostdag = Arc::new(
        GhostDag::new(GhostDagParams::default(), shared_dag_store.clone())
            .with_ancestry_headers(Arc::new(dag_prune::ChainStoreHeaders(storage.clone()))),
    );

    // WP-W.1: Create CheckpointManager for BFT finality vote handling
    let checkpoint_manager = {
        use citrate_consensus::checkpoint::CheckpointManager;
        // Stage 0 checkpoint finality: build the consensus CheckpointConfig from the
        // node's `[checkpoint]` config instead of `default()`, and bind `chain_id`
        // to the node's chain config (NOT a hardcoded 40204) so a devnet (e.g. 1337)
        // signs/verifies vote messages for its own chain. `quorum_threshold` is
        // carried through for reference, but finalization derives the effective
        // quorum `floor(2n/3)+1` from the actual committee size (see checkpoint.rs).
        // r1007 (spec 06 §1.2, §7): the checkpoint interval and the committee
        // size are compiled consensus constants (the interval is aligned with
        // the G11 pruning point; a per-node committee size would let nodes
        // derive different committees); differing `[checkpoint]` values are
        // ignored with a warning. Votes bind the genesis this node loaded
        // (r1006 and r1007 share chain id 40204).
        // Refuses the zero genesis rather than signing votes no peer verifies.
        let genesis_hash = bound_genesis_hash(&storage)?;
        let cp_config = finality_driver::node_checkpoint_config(
            &config.checkpoint,
            config.chain.chain_id,
            genesis_hash,
        );
        let kv = Arc::new(persistent_dag::RocksDbKvStore::new(storage.db.clone()));
        Arc::new(CheckpointManager::with_persistence(
            cp_config,
            shared_dag_store.clone(),
            kv,
        ))
    };

    // WP-S.3 Stage 1a: the checkpoint-finality producer path (propose / sign /
    // broadcast / early-vote buffer / relay). r1007 (ADR CV-8): ON from genesis in
    // this build (`checkpoint_gadget::CHECKPOINT_VOTING_FROM_GENESIS`, no pin) —
    // never by env or config. Committee source: the shared epoch-snapshot
    // proposer selector (`validator_selector`, filled by registry_sync from
    // `ValidatorRegistry.activeSet()` at each S(E)); `None` when no registry is
    // configured, in which case only the genesis validator set can form a committee.
    // Epoch 0: checkpoints no registry snapshot governs (at or below S(1) = 800, or
    // every height on a chain without a registry) draw their committee from the
    // genesis validator set compiled with this node's block 0 (spec 06 §7): the
    // genesis the checkpoint manager read above (on a fresh database the
    // start-up probe ran before block 0 existed).
    let checkpoint_genesis = *checkpoint_manager.config().genesis_hash.as_bytes();
    let finality_gadget = Arc::new(finality_driver::node_finality_gadget(
        checkpoint_manager.clone(),
        validator_selector.clone(),
        Some(&checkpoint_genesis),
    )?);
    let finality_voting_on = finality_gadget.enabled();
    // Finalized height as VERIFIED by the Stage 1c floor verifier while the
    // producer path runs; only ever advances to a certificate whose (height,
    // hash) is this node's own canonical block (spec §4.5). Always reported as
    // `citrate_finality_verified_height`; the reorg floor AND the
    // `finalized`/`safe` RPC tags follow it only under the separate compiled
    // enforcement pin (`finality_floor::FloorMode::Enforced`).
    let finality_observed = Arc::new(std::sync::atomic::AtomicU64::new(0));
    // The source the RPC `finalized`/`safe` tags read, chosen by the floor
    // verifier for its mode (Enforced: verified (height, hash) pairs resolved
    // by hash); stays `None` without a canonical applicator (tags then resolve
    // to genesis).
    let mut finality_rpc_handle: Option<citrate_api::FinalizedTagSource> = None;
    // `citrate_getFinalityStatus` (spec 06 §5.5): the finality driver publishes
    // the CheckpointManager's finalized and pending checkpoints here each pass;
    // until it runs, the method reports `published: false`.
    let finality_status = Arc::new(citrate_api::finality_status::FinalityStatusCell::default());
    // WP-S.3 Stage 1b (spec §11.10): late-joiner checkpoint certificate sync.
    // `None` in Legacy mode (voting pin OFF, every chain in this release) and
    // without a canonical applicator: nothing is requested, served or accepted.
    let mut certificate_sync: Option<Arc<finality_sync::CertificateSync>> = None;

    // EXECUTE-ON-RECEIVE (step 2): the fast-path applier. Active under v2 headers
    // (CITRATE_BLOCK_V2) — the flag that makes a block's state_root reproducible by a
    // receiver (committed coinbase + deterministic basic rewards). When enabled, received
    // blocks that linearly extend the applied tip are executed + state-root-verified on
    // the receive path, and the producer holds the same lock so the two never race.
    // DEFAULT ON since the 2026-07-21 SRP reroll: v2 is the live network format, so a
    // fresh node (e.g. citrate-core via `--network testnet`) computes the same genesis
    // commitment as the fleet and cold-syncs out of the box. The legacy v1 model is dead;
    // pass CITRATE_BLOCK_V2=0 only to force an isolated v1 devnet. Safe to default-on now
    // that SRP-S2 removed the restart-poison reward path (was unsafe pre-fix).
    let execute_on_receive_enabled = std::env::var("CITRATE_BLOCK_V2")
        .map(|v| v == "1" || v.eq_ignore_ascii_case("true"))
        .unwrap_or(true);
    let canonical_applicator: Option<Arc<canonical_apply::CanonicalApplicator>> =
        if execute_on_receive_enabled {
            // Attach GhostDAG as the fork-choice authority so the driver reorgs
            // the applied chain toward the selected tip (step 4). Bounded revert
            // depth + finalized floor guard reverts inside the applicator.
            let mut app_builder =
                canonical_apply::CanonicalApplicator::new(executor.clone(), storage.clone())
                    .with_fork_choice(shared_ghostdag.clone())
                    // Never rebuild from genesis once the DAG store is pruned.
                    .with_dag_prune_floor(shared_dag_store.clone())
                    // A reorg returns the abandoned blocks' still-valid txs to
                    // the pool (a tx in a block that lost the slot is otherwise
                    // executed by no one).
                    .with_mempool(mempool.clone());
            // VALIDATOR-S1 (step 5): attach the registry snapshot-sync so a node
            // that RECEIVES or REORGS to a snapshot block S(E) rebuilds its
            // proposer selector from the registry — not only the producer.
            if let (Some((registry, activation)), Some(sel)) =
                (&validator_registry, &validator_selector)
            {
                let rs = Arc::new(registry_sync::RegistrySync::new(
                    executor.clone(),
                    sel.clone(),
                    *registry,
                    *activation,
                    storage.clone(),
                ));
                // BOOT REHYDRATION (fixes the restart reward-policy fork AND the pre-
                // existing membership restart-brick): before the driver drains or serves
                // ANY block, restore BOTH the §R' reward policy cell AND the proposer
                // selector for the epoch governing the resumed applied tip — from the
                // durable snapshot when present, else recomputed from persisted state at
                // the greatest S(E) <= the tip. Without this, `CanonicalApplicator::new`
                // resumes from the mid-epoch tip with an empty selector (admission would
                // reject every proposer) and a None policy (the §R' hard-reject would
                // reject every block at/above activation).
                let resumed = app_builder.applied_tip().await.height;
                match rs.hydrate_on_boot(resumed).await {
                    Ok(desc) => info!("VALIDATOR-S1: boot rehydration — {}", desc),
                    Err(e) => warn!(
                        "VALIDATOR-S1: boot rehydration failed at height {}: {}",
                        resumed, e
                    ),
                }
                app_builder = app_builder.with_registry_sync(rs);
                info!("VALIDATOR-S1: registry snapshot-sync attached to execute-on-receive driver (received/reorged S(E) blocks)");
            }
            let app = Arc::new(app_builder);
            let start = app.applied_tip().await;
            info!(
                "EXECUTE-ON-RECEIVE: fast-path applier + reorg ENABLED (received blocks executed + state-root-verified); applied head = {} @ {}",
                start.hash, start.height
            );
            // I4 / WP-S.3 Stage 1c (spec §4.5): the reorg floor follows BFT
            // finality only through a VERIFIED certificate whose (height, hash) is
            // this node's own canonical block — never a height alone, which could
            // pin the node to a losing branch. Mode from the two compiled pins:
            //   Legacy   (voting OFF, this release): no floor poll at all. Nothing
            //            can finalize with voting off, so the old height poll never
            //            moved the floor on a node that never voted; a certificate
            //            persisted by an earlier voting-ON run is logged and ignored.
            //   Observed (voting ON, enforcement OFF): verified height -> metric
            //            only; floor and RPC tags unchanged (genesis).
            //   Enforced (both ON): verified height raises the floor and the
            //            RPC tags — AT FINALIZATION (the verifier is installed as
            //            the checkpoint manager's FinalizationGuard, so the floor
            //            rises before the finalized height is visible; spec §5 S2),
            //            with the 5 s poll as a backstop.
            // Mismatch / invalid certificate: safety stop (gadget halted, floor and
            // RPC tags frozen, CHECKPOINT FINALITY SAFETY STOP alarm + metrics).
            // Same compiled voting pin and chain id as `finality_gadget` (whose
            // manager was built with `config.chain.chain_id`).
            let floor_mode = finality_floor::FloorMode::for_genesis(
                config.chain.chain_id,
                &checkpoint_manager.config().genesis_hash,
            );
            let floor_verifier = Arc::new(finality_floor::FloorVerifier::new(
                floor_mode,
                checkpoint_manager.clone(),
                app.clone(),
                finality_gadget.safety_stop(),
                finality_observed.clone(),
                // Every certificate (boot, poll, finalization, peer sync) is
                // verified against the committee derived HERE (the height's epoch
                // snapshot, rehydrated above, or the genesis set; its epoch seed).
                finality_floor::CertificateCommittees::new(
                    finality_gadget.clone(),
                    storage.clone(),
                ),
            ));
            // Enforced only (no-op in Legacy / Observed): installed before the
            // boot check and before the driver / vote handler can finalize.
            let _ = floor_verifier.install_finalization_guard();
            // Boot check BEFORE any block admission, drain or recovery (all set up
            // below): a node restarting with a certificate for a branch it is not on
            // halts finality before it does anything else.
            let _ = floor_verifier.boot_check().await;
            finality_rpc_handle = Some(floor_verifier.rpc_finalized_handle());
            // Stage 1b: peer certificates are verified against this node's own
            // epoch committee and chain, then handed to this floor verifier.
            // Enforced: installed only with the guard above in place, so a
            // synced certificate goes through the same finalization path.
            certificate_sync = finality_sync::CertificateSync::new(
                finality_gadget.clone(),
                app.clone(),
                floor_verifier.clone(),
            )
            .map(Arc::new);
            let _ = floor_verifier.spawn();
            Some(app)
        } else {
            None
        };

    // SYNC-S1 / D2: the SINGLE path by which a block enters this node. Every
    // ingest source (gossip `NewBlock`, sync `Blocks`, the startup reconciler,
    // the genesis seed) routes through it, and it is the only code that
    // sequences the DAG-store write, the GhostDAG registration and the
    // chain-store write. See node/src/admission.rs for the failure it closes:
    // an OOM kill landing between the DAG write and the chain write used to
    // freeze a follower's applied tip permanently, because re-delivery hit
    // `store_block` -> `Err(BlockExists)` and dropped the block without ever
    // reaching `put_block`.
    //
    // Constructed at function scope (not inside the P2P block) so the genesis
    // seed and the reconcile pass run even with networking disabled.
    let block_admission = Arc::new(admission::BlockAdmission::new(
        storage.clone(),
        shared_dag_store.clone(),
        shared_ghostdag.clone(),
        canonical_applicator.clone(),
    ));

    // PIL-42: genesis must be the DAG's height-0 root or the producer seals
    // block 1 against a zero selected-parent and orphans it.
    block_admission.seed_genesis().await;

    // CV-7c: a node held on a dead branch (the applicator's dead-branch
    // marker) for `[recovery] cold_resync_after_secs` requests a guarded cold
    // resync and exits for the supervisor to restart it (cold_resync.rs).
    // "votes" means THIS node signs checkpoint votes (finality on
    // and a consensus identity), not merely that finality is on; such a node
    // resyncs with its signed-vote record carried (cold_resync.rs).
    if let Some(app) = canonical_applicator.clone() {
        cold_resync::spawn_monitor(
            app,
            storage.clone(),
            Some(finality_gadget.clone()),
            config.storage.data_dir.clone(),
            recovery_policy,
            cold_resync::signs_checkpoint_votes(finality_voting_on, &config.mining.coinbase),
            resync_binding.clone(),
        );
    }

    // A database that followed a branch the release's canonical checkpoints
    // exclude stays on it: admission refuses the network's blocks above it.
    // Say so plainly; the fix is to move the chain data aside and resync.
    for (height, stored, canonical) in block_admission.stored_checkpoint_conflicts() {
        error!(
            "chain data holds block {stored} at height {height}, but this network's canonical \
             block there is {canonical}: this database is on a branch the network does not \
             continue. Stop the node, move the chain data aside (keep the keys) and resync. \
             {}",
            citrate_storage::VOTING_VALIDATOR_WIPE_NOTE
        );
    }

    // SYNC-S1 D3: bound DagStore memory. D1 made per-block retention O(1)
    // instead of Theta(N²), but the DAG store still keeps every block it has
    // admitted — measured at ~16 KB/block on the G3 fleet run, i.e. a 3.9 GB
    // follower runs out near 150k blocks. Opt-in via CITRATE_DAG_PRUNE_RETAIN
    // (no-op when unset). Merge blocks are scored from a bounded window
    // (MS-BOUND, ghostdag::MERGE_SCORE_WINDOW), so pruning no longer breaks them.
    dag_prune::spawn(
        storage.clone(),
        shared_dag_store.clone(),
        shared_ghostdag.clone(),
    );
    memory_bounds::spawn_report(
        storage.clone(),
        shared_dag_store.clone(),
        shared_ghostdag.clone(),
    );
    // r1007 CV-4b: slot statistics for the S1 sortition decision (measure only).
    slot_stats::spawn(storage.clone(), shared_dag_store.clone());

    // D2.4: repair partial admissions already on disk. Any node that ran a
    // pre-D2 binary can be carrying a chain-store hole with the block sitting
    // in the DAG store, and nothing guarantees a peer offers that block again —
    // so boot repairs it rather than waiting for a re-delivery that may never
    // come. Bounded to (applied_tip, latest_height]; a no-op when healthy.
    {
        let report = block_admission.reconcile().await;
        if report.repaired_anything() {
            warn!(
                "SYNC-S1: startup reconcile REPAIRED a partial admission — chain writes \
                 completed at {:?}, DAG admissions at {:?}. This node was wedged (applied \
                 tip frozen below a store hole); the drain will now advance.",
                report.chain_writes_completed, report.dag_writes_completed
            );
        } else {
            info!(
                "SYNC-S1: startup reconcile found no partial admissions ({} ordinary sync gap(s))",
                report.gaps.len()
            );
        }
    }

    // RESTART-LIVENESS (2026-08-11): make GhostDAG's in-memory tip set AUTHORITATIVE
    // at boot. The DAG store already reconstructs its tips from block-header parentage
    // on load (PIL-42); copy that in so `select_tip` (the fork-choice authority for
    // BOTH the producer and the drain since #163) never returns a stale ancestor after
    // a restart, and mark DAG hydration complete so the applicator's runtime deep-fork
    // rebuild may fire. On a MINING node the producer's own eager-load runs this again
    // at the end of its load (producer.rs) — idempotent; the later one wins. On a
    // non-mining FOLLOWER (no producer eager-load) this is the ONLY place it runs, and
    // is exactly what unwedges the 2026-08-11 follower drain stall.
    {
        let n_tips = shared_ghostdag.reconcile_tips_from_dag_store().await;
        info!(
            "startup: reconciled GhostDAG to {} authoritative tip(s); DAG hydration complete",
            n_tips
        );
    }

    // Transactions carried by blocks the start-up check removed go back to the
    // mempool, once the applied state no longer sits on a removed block (the
    // mempool checks nonces against applied state). Bounded wait.
    if !rejoin.returned_txs.is_empty() {
        let mempool = mempool.clone();
        let storage = storage.clone();
        let purged = rejoin.purged.clone();
        let txs = rejoin.returned_txs.clone();
        tokio::spawn(async move {
            for _ in 0..900u32 {
                let on_purged = storage
                    .blocks
                    .get_applied_tip()
                    .ok()
                    .flatten()
                    .is_some_and(|(h, _)| purged.contains(&h));
                if !on_purged {
                    break;
                }
                tokio::time::sleep(std::time::Duration::from_secs(2)).await;
            }
            let mut readmitted = 0usize;
            for tx in txs {
                if mempool
                    .add_transaction(tx, citrate_sequencer::mempool::TxClass::Standard)
                    .await
                    .is_ok()
                {
                    readmitted = readmitted.saturating_add(1);
                }
            }
            info!(
                "start-up check: offered transactions from removed blocks to the mempool \
                 ({} readmitted)",
                readmitted
            );
        });
    }

    // Forward-sync liveness (handoff 2026-07-23): the highest block height we have
    // EVIDENCE the network is at, from ANY signal — gossiped NewBlock, a rejected
    // far-ahead block (MissingParentAtAdmission proves the sender is ahead of us),
    // or a Hello. The 2s sync tick drives the target off this (not only the best
    // connected peer's head, which goes stale and parks a follower one growth-window
    // short of a still-producing tip), and eth_syncing reports it as highestBlock.
    // Monotonic via fetch_max. Function-scoped so both the P2P tasks and the RPC
    // server can read it.
    let max_seen_height = std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0));

    // F2 (producer network-height catch-up gate): the highest peer block height that is
    // VALIDLY SIGNED and CHAINS to a block we hold (see `AttestedNetworkHead`). This is
    // the ONLY "how far ahead is the network" signal the producer gate consults — it is
    // deliberately SEPARATE from `max_seen_height` (which mixes in clamped UNVERIFIED
    // claims for sync-target purposes) and never derived from `PeerInfo.head_height` or
    // `SyncManager.target_height`. Updated at both block-receive sites below.
    let attested_network_head = producer::AttestedNetworkHead::new();
    // Set once by the sync tick when initial sync since start has completed
    // (`sync_recovery::initial_sync_complete`); the producer gate waits for it.
    let initial_sync_done = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let node_started_at = std::time::Instant::now();

    // Start P2P listener and connect to bootstrap nodes
    {
        // The handshake, gossip and DAG store bind this; never the zero hash
        // (every peer refuses that handshake: "network mismatch").
        let genesis_hash = bound_genesis_hash(&storage)?;
        // Prepare head info — advertise our APPLIED tip (height + hash), NOT the
        // stored height index. A follower stores gossiped tips far ahead of its
        // applied chain; advertising the stored max makes it look caught up to
        // peers (which then pick it as a sync source and it serves them nothing)
        // and mis-drives fork choice. The applied tip is our true synced head.
        // CV-7b: a node held on a dead branch advertises its fork point, not
        // the dead tip (cold_resync::advertised_head).
        // Issue #659: at a fresh genesis (no applied tip yet), advertise
        // `(genesis_hash, 0)` instead of `Hash::default()` so peers on the same
        // genesis count each other as heard and clear the `#126` initial-sync gate.
        let (head_hash, head_height) = cold_resync::initial_advertised_head(&storage, genesis_hash);
        max_seen_height.fetch_max(head_height, std::sync::atomic::Ordering::Relaxed);
        // SECREM-A001: bind the shared DAG store to this chain's canonical
        // genesis identity BEFORE any network block is admitted, so a block
        // merely shaped like genesis (parentless, arbitrary height) cannot
        // bypass the admission gates.
        shared_dag_store.set_configured_genesis(genesis_hash);
        // r1007 G9 (#184): bind the slot origin (the genesis timestamp) from
        // the same block. A DAG store that holds neither genesis nor the
        // origin key (an in-memory store over a pruned chain) could otherwise
        // slot-check nothing, and a store whose origin disagrees with this
        // genesis would mis-slot every block: refuse to start.
        if genesis_hash != citrate_consensus::types::Hash::default() {
            match storage.blocks.get_block(&genesis_hash) {
                Ok(Some(genesis)) => shared_dag_store
                    .set_slot_origin(&genesis.header)
                    .map_err(|e| anyhow::anyhow!("G9 slot origin: {e}"))?,
                Ok(None) => warn!(
                    "G9: genesis {genesis_hash} is indexed at height 0 but its block is not                      stored; the slot origin comes from the DAG store alone"
                ),
                Err(e) => return Err(anyhow::anyhow!("G9: read genesis {genesis_hash}: {e}")),
            }
        }
        let network_id: u32 = config.chain.chain_id as u32;

        // Incoming message channel (log-only for now)
        let (in_tx, mut in_rx) =
            tokio::sync::mpsc::channel::<(PeerId, citrate_network::NetworkMessage)>(512);
        // r1007 G9 ingress: gossip holds early blocks and this weak handle
        // feeds them back into the queue once due (`gossip_hold`). Weak, so
        // the queue still closes when the peer manager drops its sender.
        let held_release_tx = in_tx.downgrade();
        peer_manager.set_incoming(in_tx).await;
        // ADR CV-6 (planset H3): history serving has its own lane and task.
        // GetBlocks/GetHeaders never enter the consensus queue above and are
        // answered from storage off this loop, under per-peer and global
        // budgets (`serve_plane.rs`).
        let (serve_tx, serve_rx) =
            tokio::sync::mpsc::channel(citrate_network::inbound::SERVE_LANE_CAPACITY);
        peer_manager.set_serve_sink(serve_tx).await;
        let serve_task = serve_plane::spawn(storage.clone(), peer_manager.clone(), serve_rx);
        // The serving task is the node's only answer to peers' history
        // requests; like the message loop (#146), it may not die quietly.
        tokio::spawn(async move {
            let reason = match serve_task.await {
                Err(e) if e.is_panic() => format!("PANICKED ({})", e),
                Err(e) => format!("was cancelled ({})", e),
                Ok(()) => "exited (serve lane closed)".to_string(),
            };
            tracing::error!(
                "FATAL: the history serving task {} — this node can no longer answer \
                 peers' GetBlocks/GetHeaders. Exiting so the supervisor restarts it.",
                reason
            );
            std::process::exit(1);
        });
        let pm_for_rx = peer_manager.clone();
        let storage_for_handler = storage.clone();
        // Peers still sending pre-activation-format blocks at or after the
        // activation height (logged, and exported as a metric per peer).
        let legacy_peers_for_rx = Arc::new(hardening_rejoin::LegacyFormatPeers::default());
        let mempool_for_handler = mempool.clone();
        // EXECUTE-ON-RECEIVE (step 2): the applier is reached through
        // `BlockAdmission` now (SYNC-S1 D2), not cloned into the handler
        // separately, so execute-on-receive cannot be skipped on an ingest
        // path that forgot to call it.
        // SAME-HEIGHT-SIBLING WEDGE RECOVERY (2026-08-06; chain 40204 halted at
        // 90,998 then 91,109). Before the periodic drain or the producer starts,
        // converge a node whose persisted applied tip is a NON-canonical sibling.
        // `CanonicalApplicator::new` rebuilds the reorg ring for the last
        // MAX_REORG_DEPTH heights from the store's undo records, so a fork point
        // inside it is reverted in place (`recover_automatic` reorgs; the durable
        // tip never goes below the fork point). Below the ring, `recover_automatic`
        // rebuilds the executor from genesis and re-applies the canonical chain from
        // the node's OWN stored blocks (refused on a pruned DAG store). Atomic + a
        // no-op on a healthy node (tip already == fork-choice head).
        if let Some(app) = canonical_applicator.clone() {
            // Reconstruct the genesis world-state deterministically via the same
            // single-source init the node used at genesis, in a throwaway store.
            let scratch_dir = std::env::temp_dir()
                .join(format!("citrate-genesis-recovery-{}", std::process::id()));
            let _ = std::fs::remove_dir_all(&scratch_dir);
            let genesis_snapshot = match StorageManager::new(&scratch_dir, PruningConfig::default())
            {
                Ok(scratch_storage) => {
                    let scratch_storage = Arc::new(scratch_storage);
                    let scratch_exec = Arc::new(Executor::with_storage_and_chain_id(
                        Arc::new(StateDB::new()),
                        Some(scratch_storage.state.clone()),
                        config.chain.chain_id,
                    ));
                    let gcfg = genesis::GenesisConfig {
                        chain_id: config.chain.chain_id,
                        ..Default::default()
                    };
                    match genesis::initialize_genesis_state_with_profile(
                        scratch_storage.clone(),
                        scratch_exec.clone(),
                        &gcfg,
                        config.chain.genesis_profile.as_deref(),
                    )
                    .await
                    {
                        Ok(_) => Some(scratch_exec.state_snapshot()),
                        Err(e) => {
                            warn!("canonical recovery: genesis reconstruction failed: {}", e);
                            None
                        }
                    }
                }
                Err(e) => {
                    warn!("canonical recovery: scratch store open failed: {}", e);
                    None
                }
            };
            let _ = std::fs::remove_dir_all(&scratch_dir);
            if let Some(genesis_snapshot) = genesis_snapshot {
                let genesis_hash = storage
                    .blocks
                    .get_block_by_height(0)
                    .ok()
                    .flatten()
                    .unwrap_or_default();
                // Wire the RUNTIME reorg fallback: with genesis in hand, the periodic
                // drain can self-heal a fork deeper than the in-memory reorg window by
                // rebuilding along the canonical spine — no manual restart (2026-08-09).
                app.set_genesis(genesis_snapshot.clone(), genesis_hash);
                // The DAG store hydrates its in-memory tips ASYNCHRONOUSLY after boot,
                // so fork-choice cannot see a competing sibling yet. WAIT until the DAG
                // is FULLY hydrated (fork-choice head reaches the top stored height),
                // then converge if we are not already on it. We deliberately do NOT
                // bail when the applied tip merely advances: the live drain re-applies
                // a low/wedged tip forward block-by-block, VERIFYING every state root
                // (calculate_state_root rebuilds the whole trie each call — an ~O(N^2)
                // crawl, hours for 90k blocks). The fast trusted rebuild converges in
                // minutes, so we fire it even while the slow drain inches along. Retry
                // a few times in case an early fork-choice view was still partial.
                let ghostdag_rec = shared_ghostdag.clone();
                let latest_stored = storage.blocks.get_latest_height().unwrap_or(0);
                let storage_rec = storage.clone();
                tokio::spawn(async move {
                    let mut aborted = 0u32;
                    for _ in 0..600u32 {
                        tokio::time::sleep(std::time::Duration::from_secs(2)).await;
                        let head = match ghostdag_rec.select_tip().await {
                            Ok(h) => h,
                            Err(_) => continue,
                        };
                        // Fire only once fork-choice has hydrated to the top stored
                        // height (both siblings of the wedge loaded), so we never
                        // rebuild toward a partially-loaded head.
                        let head_h = ghostdag_rec.get_block_height(&head).await.unwrap_or(0);
                        if head_h < latest_stored {
                            continue;
                        }
                        // RC-10: GhostDAG admits a block, so fork choice can name
                        // it, a moment before its header is written. Wait for the
                        // head to be stored before the same-chain and rebuild
                        // checks, which read it from the block store. A read error
                        // is not "stored".
                        if !storage_rec.blocks.has_block(&head).unwrap_or(false) {
                            continue;
                        }
                        let cur = app.applied_tip().await;
                        if head == cur.hash {
                            return; // already converged / healthy — nothing to do
                        }
                        // Only behind the head, on its chain (stopped mid-replay, or
                        // after `citrate rollback`): the drain applies forward from
                        // here, verifying each block. A from-genesis rebuild would
                        // throw that progress away and hold the advance lock for the
                        // whole replay, which starves the P2P handler until the stall
                        // watchdog restarts the node. A fork on the way still falls
                        // back to the runtime rebuild.
                        if app.applied_tip_is_ancestor_of(head).await {
                            info!(
                                "canonical recovery: applied tip {} @ {} is behind the fork-choice head {} @ {} on the same chain; the drain advances it (no rebuild)",
                                cur.hash, cur.height, head, head_h
                            );
                            return;
                        }
                        // `recover_automatic`: only toward a strictly heavier
                        // head, never below a pruned DAG floor, and only toward
                        // the head checked here.
                        match app
                            .recover_automatic(genesis_snapshot.clone(), genesis_hash, head)
                            .await
                        {
                            Ok(true) => {
                                info!("canonical recovery: rebuilt applied state to the fork-choice head");
                                return;
                            }
                            Ok(false) => {
                                aborted = aborted.saturating_add(1);
                                if aborted >= 5 {
                                    warn!(
                                        "canonical recovery: gave up after {} aborted attempts",
                                        aborted
                                    );
                                    return;
                                }
                                warn!("canonical recovery: attempt aborted — retrying");
                            }
                            Err(e) => {
                                warn!(
                                    "canonical recovery failed (continuing on persisted tip): {}",
                                    e
                                );
                                return;
                            }
                        }
                    }
                });
            }
        }

        // EXECUTE-ON-RECEIVE (step 3): periodic forward-drain self-heal. The receive
        // path persists blocks before applying and only drives the drain for blocks it
        // hasn't already stored, so a node holding stored-but-unapplied blocks ahead of
        // its applied tip (fresh-join / boot catch-up, or a restart with blocks stored
        // ahead) would freeze its applied tip forever while the stored height climbs.
        // This timer walks the applied tip forward through already-persisted blocks so
        // the node advances to head unattended. No-op when there is nothing to drain.
        if let Some(app) = canonical_applicator.clone() {
            tokio::spawn(async move {
                // #310: Skip — a drain that ran long is followed by one
                // more pass, not a back-to-back burst competing with the
                // producer for the advance lock.
                let mut interval = timing::cadence_interval(std::time::Duration::from_secs(1));
                // Admission wakes this task for every stored block
                // (`request_drain`); it is the node's only executor of
                // received blocks, so the P2P message loop never waits on
                // execution. Wakes during a pass coalesce into one more pass.
                let wake = app.drain_wake();
                loop {
                    tokio::select! {
                        _ = interval.tick() => {}
                        _ = wake.notified() => {}
                    }
                    app.drive_drain().await;
                }
            });
        }
        let gossip = Arc::new(GossipProtocol::new(
            GossipConfig {
                genesis_hash: Some(genesis_hash),
                ..GossipConfig::default()
            },
            peer_manager.clone(),
        ));
        let gossip_for_rx = gossip.clone();
        // r1007 G9 ingress ("hold, rather than reject"): early blocks gossip
        // held go back through the NewBlock arm below once their slot is due.
        gossip_hold::spawn_release(gossip.clone(), held_release_tx);
        // Sync manager (basic integration)
        // WEDGE #85: judge sync completion against THIS node's applied chain, not
        // the height of the last block handed to us. Without this a node with a
        // gap beneath the live tip declares itself synced on the first gossiped
        // tip block and stops requesting the backlog — it then drops those tip
        // blocks (parents absent), persists nothing, serves nothing, and its
        // applied tip never moves again.
        let sync = Arc::new(match canonical_applicator.as_ref() {
            Some(app) => SyncManager::new(SyncConfig::default())
                .with_local_height(app.applied_height_handle()),
            None => SyncManager::new(SyncConfig::default()),
        });
        let sync_for_rx = sync.clone();

        // Start transport listener and connect to bootstrap nodes
        // Sprint 03: Persistent Noise identity — load from disk or generate once.
        // WP-H.1: Derive PeerId from Noise static key so identity is cryptographically
        // bound. The old random `peer_{u64}` approach allowed identity spoofing.
        let noise_key_path = config.storage.data_dir.join("noise.key");
        // SECREM-01 CFG-1: key file is created 0600, loose permissions on an
        // existing file are tightened on load, and the serialized key bytes
        // are held in `Zeroizing` until handed to the network layer.
        let noise_keypair = load_or_generate_noise_keypair(&noise_key_path)?;
        let local_peer_id = noise_keypair.derive_peer_id();
        info!(
            "Noise identity: {}... (peer_id={})",
            noise_keypair.public_key_hex().get(..16).unwrap_or_default(),
            local_peer_id
        );
        // Shared LIVE head advertised in every handshake. Seeded with our current
        // applied tip and refreshed below as we apply/produce blocks — so a node
        // advertises its CURRENT head, not the genesis snapshot it booted with.
        let advertised_head =
            std::sync::Arc::new(tokio::sync::RwLock::new((head_height, head_hash)));
        let transport = NetworkTransport::new(
            peer_manager.clone(),
            local_peer_id,
            citrate_network::transport::HandshakeParams {
                network_id,
                genesis_hash,
                head: advertised_head.clone(),
            },
        )
        .with_noise(noise_keypair)
        .with_allowed_peers(config.network.allowed_peers.clone());
        // Keep the advertised head current (every 1s) from the persisted applied
        // tip, so peers see us advance and their sync triggers fire.
        {
            let advertised_head = advertised_head.clone();
            let storage_head = storage.clone();
            tokio::spawn(async move {
                // #310: Skip — head advertisement keeps its 1 s cadence.
                let mut interval = timing::cadence_interval(std::time::Duration::from_secs(1));
                loop {
                    interval.tick().await;
                    if let Some((hash, height)) = cold_resync::advertised_head(&storage_head) {
                        let mut g = advertised_head.write().await;
                        if *g != (height, hash) {
                            *g = (height, hash);
                        }
                    }
                }
            });
        }
        let listen_addr = config.network.listen_addr;
        transport
            .start_listener(listen_addr)
            .await
            .map_err(|e| anyhow::anyhow!(format!("Failed to start P2P listener: {}", e)))?;

        // Dial configured bootstrap nodes. Accepts ip:port, hostname:port, and
        // an optional `noise_<hex>@` / `peer_id@` identity prefix. Hostnames are
        // resolved via DNS by the shared resolver so the baked hostname-based
        // testnet-beta.toml connects out of the box.
        // WP-H.2: When a bootnode declares its Noise identity, use connect_to_trusted
        // to verify the remote's Noise key matches the declared trust root.
        for s in &config.network.bootstrap_nodes {
            match citrate_network::resolve_bootnode(s).await {
                Some((Some(pid), addr)) if pid.0.starts_with("noise_") => {
                    info!("Connecting to trusted bootnode {} (identity={})", addr, pid);
                    let _ = transport.connect_to_trusted(addr, pid).await;
                }
                Some((Some(_), addr)) => {
                    warn!(
                        "Bootnode {} has no Noise identity — cannot verify trust root",
                        addr
                    );
                    let _ = transport.connect_to(addr).await;
                }
                Some((None, addr)) => {
                    let _ = transport.connect_to(addr).await;
                }
                None => {
                    warn!("Could not resolve bootstrap node: {}", s);
                }
            }
        }

        // Start discovery and periodic dialer
        let discovery = Arc::new(Discovery::new(
            DiscoveryConfig {
                bootstrap_nodes: config.network.bootstrap_nodes.clone(),
                max_peers: config.network.max_peers,
                ..Default::default()
            },
            peer_manager.clone(),
        ));
        discovery.init().await.ok();

        // SECREM-01 NET-3: periodic network-cache maintenance.
        // The gossip seen_* dedup caches, the peer-manager ban maps,
        // and the discovery known-peer table all have cleanup
        // helpers, but nothing ever scheduled them — so every cache
        // grew without bound for the life of the node (slow OOM).
        // Run all of them on a fixed 60s cadence; each helper is
        // idempotent and TTL/size-bounded, so the cadence only
        // affects how promptly memory is reclaimed.
        {
            let gossip_for_maint = gossip.clone();
            let pm_for_maint = peer_manager.clone();
            let discovery_for_maint = discovery.clone();
            tokio::spawn(async move {
                let mut interval = tokio::time::interval(std::time::Duration::from_secs(60));
                loop {
                    interval.tick().await;
                    // TTL-prune + hard-cap the seen block/tx/learning caches
                    gossip_for_maint.cleanup_seen_cache().await;
                    // Drop expired addr/IP/peer-ID bans
                    pm_for_maint.cleanup_expired_bans();
                    // Expire stale non-bootstrap discovery entries
                    discovery_for_maint.cleanup_expired().await;
                }
            });
        }

        let discovery_for_loop = discovery.clone();
        let transport_for_loop = transport;
        let pm_for_discovery = pm_for_rx.clone();
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(std::time::Duration::from_secs(10));
            loop {
                interval.tick().await;
                let candidates = discovery_for_loop.find_peers().await;
                for (id, addr) in candidates {
                    match transport_for_loop.connect_to(addr).await {
                        Ok(_) => {
                            discovery_for_loop.mark_connected(&id).await;
                            discovery_for_loop.update_attempts(&id, true).await;
                        }
                        Err(_) => {
                            discovery_for_loop.update_attempts(&id, false).await;
                        }
                    }
                }
                // Periodically request peer lists
                let _ = pm_for_discovery
                    .broadcast(&citrate_network::NetworkMessage::GetPeers)
                    .await;
            }
        });

        // #85: which peer the sync tick pulls from, plus the per-peer timeout
        // accounting behind that choice. Shared with the message handler so a
        // peer that ANSWERS clears its penalty (sync_peer.rs invariant I3) —
        // the tick task alone only ever observes failures, which is how a peer
        // could accumulate penalties it had no way to shed.
        let sync_peers = Arc::new(tokio::sync::Mutex::new(sync_peer::SyncPeerSelector::new()));
        // sync_rejoin.rs: the GetBlocks anchor policy (applied tip, or a search
        // for the fork point when this node is on a side branch). Shared with
        // the message handler, which judges the answers.
        let rejoin = Arc::new(parking_lot::Mutex::new(sync_rejoin::RejoinTracker::new()));
        let rejoin_for_rx = rejoin.clone();
        // ancestor_sync.rs: header-first ancestor sync (protocol 1.3). Shared
        // with the message handler, which feeds it `Ancestor` replies, body
        // answers and deferred-block evidence.
        let ancestor = Arc::new(parking_lot::Mutex::new(ancestor_sync::AncestorSync::new()));
        let ancestor_for_rx = ancestor.clone();
        // dead_branch.rs: evidence that this node's applied branch is dead
        // (header-verified TooDeeps from several peers, a finalized
        // certificate for a block not on our chain, our branch stopped). When
        // it all holds the dead-branch marker is recorded and the guarded
        // cold resync (cold_resync.rs) recovers the node.
        let dead_branch = Arc::new(parking_lot::Mutex::new(dead_branch::DeadBranch::new()));
        let dead_branch_for_rx = dead_branch.clone();
        let app_for_dead_branch_rx = canonical_applicator.clone();
        // The reorg floor (finalized checkpoint) the episodes never fetch below.
        let finalized_for_sync: Option<Arc<std::sync::atomic::AtomicU64>> = canonical_applicator
            .as_ref()
            .map(|a| a.finalized_height_handle());
        let finalized_for_rx = finalized_for_sync.clone();
        // sync_peer.rs: deferred-gossip height claims per delivering peer;
        // only corroborated heights are network-height evidence. The tick
        // keeps its connected set current.
        let deferred_heights = Arc::new(parking_lot::Mutex::new(sync_peer::DeferredHeights::new()));
        let deferred_for_rx = deferred_heights.clone();
        // sync_recovery.rs: hold back re-asking the applied-tip anchor while
        // admission is ahead of apply (its last answer held nothing new).
        let tip_reask = Arc::new(parking_lot::Mutex::new(sync_recovery::TipReask::new()));
        let tip_reask_for_rx = tip_reask.clone();

        // Periodic sync tick: request headers/blocks and check timeouts
        let pm_for_sync = pm_for_rx.clone();
        let sync_for_loop = sync.clone();
        let storage_for_sync = storage.clone();
        let max_seen_for_sync = max_seen_height.clone();
        let sync_peers_for_loop = sync_peers.clone();
        let rejoin_for_loop = rejoin.clone();
        let ancestor_for_loop = ancestor.clone();
        let admission_for_loop = block_admission.clone();
        let dead_branch_for_loop = dead_branch.clone();
        let app_for_dead_branch = canonical_applicator.clone();
        let manager_for_dead_branch = checkpoint_manager.clone();
        let own_coinbase = dead_branch::own_coinbase(&config.mining.coinbase);
        let dead_branch_enabled = recovery_policy.enabled;
        let deferred_for_loop = deferred_heights.clone();
        let tip_reask_for_loop = tip_reask.clone();
        let initial_sync_for_sync = initial_sync_done.clone();
        // A node with bootstrap nodes is joining a network: on an empty chain it
        // is never caught up before it hears a peer (sync_recovery).
        let expects_peers = !config.network.bootstrap_nodes.is_empty();
        let attested_for_sync = attested_network_head.clone();
        tokio::spawn(async move {
            // #150: `attempt_counts` (an unpruned HashMap keyed by every anchor
            // ever timed out — also a slow leak) and `pending_retries` are gone
            // with the stale-anchor retry queue. See the note at `check_timeouts`.
            // Round-robin index for rotating request peers when we are behind but no
            // peer qualified as "best" (forward-sync liveness fix).
            let mut rotate_idx: u64 = 0;
            // #155: last peer we logged choosing, so SYNCPEER only fires on change.
            let mut last_logged_choice: Option<String> = None;
            // Split healing: rate limits on pulls from same-height peers whose
            // tip we do not hold (sync_peer.rs, sync_rejoin.rs).
            let mut split_gate = sync_peer::SplitPullGate::new();
            // #477: the SYNCPIPE progress line, at most once per window.
            let mut pipe_log_at = std::time::Instant::now();
            let mut pipe_log_delivered: u64 = 0;
            // dead_branch.rs: the last incomplete-evidence state logged.
            let dead_branch_logged: parking_lot::Mutex<Option<dead_branch::Missing>> =
                parking_lot::Mutex::new(None);
            // #310: Skip — a slow sync round must not be followed by a burst
            // of back-to-back block requests to peers.
            let mut interval = timing::cadence_interval(std::time::Duration::from_secs(2));
            loop {
                interval.tick().await;
                // Snapshot every CONNECTED peer with the head it advertises. The
                // scan is split from the choice deliberately: `best_h` (the sync
                // TARGET) is the highest head anyone advertises, whereas the peer
                // we PULL from must additionally be ahead of us and not in the
                // penalty box. Conflating the two is what let a same-height
                // sibling win selection (sync_peer.rs, defect D1).
                let mut connected_peers: Vec<(
                    sync_peer::SyncCandidate,
                    Arc<citrate_network::peer::Peer>,
                )> = Vec::new();
                let mut best_h: u64 = 0;
                let mut best_hash = citrate_consensus::types::Hash::new([0u8; 32]);
                let mut split_candidates: Vec<sync_peer::SplitCandidate> = Vec::new();
                let mut heard_peers: usize = 0;
                let mut reported_heads: Vec<(String, u64, std::time::Instant)> = Vec::new();
                for p in pm_for_sync.get_all_peers() {
                    let info = p.info.read().await;
                    if info.state != citrate_network::peer::PeerState::Connected {
                        continue;
                    }
                    if sync_recovery::peer_head_heard(&info.head_hash) {
                        heard_peers = heard_peers.saturating_add(1);
                    }
                    if info.head_height > best_h {
                        best_h = info.head_height;
                        best_hash = info.head_hash;
                    }
                    split_candidates.push(sync_peer::SplitCandidate {
                        id: info.id.0.clone(),
                        head_height: info.head_height,
                        head_hash: info.head_hash,
                    });
                    // the head the peer reported for itself, which
                    // gossip cannot inflate, ranks a far-behind peer last
                    // (noted below, after the peer locks are released).
                    reported_heads.push((
                        info.id.0.clone(),
                        info.reported_head_height,
                        info.reported_at,
                    ));
                    connected_peers.push((
                        sync_peer::SyncCandidate {
                            id: info.id.0.clone(),
                            head_height: info.head_height,
                        },
                        p.clone(),
                    ));
                }
                deferred_for_loop
                    .lock()
                    .set_connected(connected_peers.iter().map(|(c, _)| c.id.clone()));
                {
                    let mut sel = sync_peers_for_loop.lock().await;
                    // 0: no report yet (a genesis peer says nothing either).
                    // Timed when reported: the handshake, then each sync
                    // request the peer sends (serve_plane); the newest wins.
                    for (id, h, at) in reported_heads.iter().filter(|(_, h, _)| *h > 0) {
                        sel.note_reported_head_at(id, *h, *at);
                    }
                }
                // Drive the sync target off the MAX of the best connected-peer head
                // and the max height we have evidence for ANYWHERE (gossip / a
                // rejected far-ahead block / Hello). best_h alone goes stale: a
                // follower's connected peers can stop advertising a higher head while
                // the tip keeps climbing (or the far-ahead blocks arrive via a relay
                // peer not in the peer manager), freezing the target and parking the
                // node one growth-window short of the tip — the forward-sync stall.
                // set_target only RAISES, never lowers.
                let seen = max_seen_for_sync.load(std::sync::atomic::Ordering::Relaxed);
                // Our true synced head (applied tip height). When this is below the
                // target we KNOW we are behind and must keep pulling.
                let applied_height = storage_for_sync
                    .blocks
                    .get_applied_tip()
                    .ok()
                    .flatten()
                    .map(|(_, h)| h)
                    .unwrap_or(0);
                // CHAIN-B-A007: clamp the target to a sane distance above our own
                // applied tip. `seen` is fed (in part) by unauthenticated
                // `Hello`/`HelloAck` `head_height` and gossip; a single peer
                // advertising `head_height = u64::MAX` would otherwise pin the
                // target — and `eth_syncing.highestBlock` — at u64::MAX for the
                // life of the process, and flatten the serve-quality classifier
                // whose `gap = target - applied` then never shrinks. The bound is
                // generous (10M blocks ahead) so no honest deep-sync gap is ever
                // throttled, but an absurd claim can no longer pin the target.
                const MAX_SYNC_LOOKAHEAD: u64 = 10_000_000;
                let target = best_h
                    .max(seen)
                    .min(applied_height.saturating_add(MAX_SYNC_LOOKAHEAD));
                if target > 0 {
                    sync_for_loop.set_target(target).await;
                }
                // One-time initial-sync condition for the producer gate. Only
                // peers whose head this node has heard count (R2 early seal).
                if !initial_sync_for_sync.load(std::sync::atomic::Ordering::Relaxed)
                    && sync_recovery::initial_sync_complete(
                        applied_height,
                        target,
                        heard_peers,
                        node_started_at.elapsed(),
                        expects_peers,
                    )
                {
                    initial_sync_for_sync.store(true, std::sync::atomic::Ordering::Relaxed);
                    tracing::info!(
                        "Initial sync complete (applied={} target={} peers={} heard={}); block \
                         production may start",
                        applied_height,
                        target,
                        connected_peers.len(),
                        heard_peers
                    );
                }
                // Choose a peer to pull from — see node/src/sync_peer.rs for the
                // policy and the two live wedges it closes. In short: only peers
                // whose advertised head is ABOVE our applied tip are candidates
                // (a same-height peer serves back our own anchor and we re-import
                // it forever), and the timeout penalty de-prefers a peer without
                // ever vetoing the last one that could actually serve us.
                let candidates: Vec<sync_peer::SyncCandidate> =
                    connected_peers.iter().map(|(c, _)| c.clone()).collect();
                //
                // sync_rejoin.rs `choose_source`: a running fork-point search
                // stays on the peer it started against; with no peer ahead, a
                // peer at or near our height whose tip we do not hold is pulled
                // (split healing), bounded by `split_gate`. Fetching only:
                // whether the applied tip moves stays with canonical_apply.
                // Storage is read before the selector lock is taken.
                let applied_tip_now = storage_for_sync
                    .blocks
                    .get_applied_tip()
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| (citrate_consensus::types::Hash::new([0u8; 32]), 0));
                // A read error counts as held: no pull on a guess.
                let held_heads: std::collections::HashSet<citrate_consensus::types::Hash> =
                    split_candidates
                        .iter()
                        .map(|c| c.head_hash)
                        .filter(|h| storage_for_sync.blocks.has_block(h).unwrap_or(true))
                        .collect();
                // CV-5: the producer gate cannot reconcile with a branch it hears;
                // start a fork-point search against a peer whose head we lack.
                if attested_for_sync.take_resync_request() {
                    if let Some(t) = sync_rejoin::start_resync(
                        &mut rejoin_for_loop.lock(),
                        &split_candidates,
                        applied_tip_now,
                        |h| held_heads.contains(h),
                    ) {
                        tracing::warn!("SYNCREJOIN {:?}: resync asked by the producer gate", t);
                    }
                }
                let chosen_id = {
                    let sel = sync_peers_for_loop.lock().await;
                    let (source, transition) = sync_rejoin::choose_source(
                        &mut rejoin_for_loop.lock(),
                        &sel,
                        &mut split_gate,
                        &candidates,
                        &split_candidates,
                        applied_tip_now,
                        |h| held_heads.contains(h),
                        std::time::Instant::now(),
                    );
                    if let Some(t) = transition {
                        tracing::info!(
                            "SYNCREJOIN {:?} (source={:?} applied={})",
                            t,
                            source,
                            applied_tip_now.1
                        );
                    }
                    source.peer().map(str::to_string)
                };
                // #155: log WHICH PEER WE ARE PULLING FROM — but only when it
                // CHANGES.
                //
                // Every sync bug this week came down to "we were asking the wrong
                // peer", and answering that took SSH onto the fleet and grepping
                // the SERVER's journal for our own peer id, because the node never
                // said who it had chosen. That is the single most valuable line
                // the sync driver can emit and it did not exist.
                //
                // Change-triggered, so volume is near zero on a converged node and
                // rises exactly when selection is thrashing — which is the thing
                // worth seeing. A per-tick log would be 30 lines/minute of noise
                // that nobody reads, and the interesting event would be invisible
                // inside it.
                if chosen_id != last_logged_choice {
                    match (&chosen_id, &last_logged_choice) {
                        (Some(now), Some(before)) => tracing::info!(
                            "SYNCPEER switched {} -> {} (applied={} candidates={})",
                            before.get(..14).unwrap_or(before),
                            now.get(..14).unwrap_or(now),
                            applied_height,
                            candidates.len()
                        ),
                        (Some(now), None) => tracing::info!(
                            "SYNCPEER selected {} (applied={} candidates={})",
                            now.get(..14).unwrap_or(now),
                            applied_height,
                            candidates.len()
                        ),
                        (None, Some(before)) => tracing::info!(
                            "SYNCPEER lost source (was {}, applied={} candidates={})",
                            before.get(..14).unwrap_or(before),
                            applied_height,
                            candidates.len()
                        ),
                        (None, None) => {}
                    }
                    last_logged_choice = chosen_id.clone();
                }
                // #477: pipelined, peer-parallel block download. While the
                // target is more than `engage_gap` heights above the applied
                // tip (and no fork-point search runs) the pipeline keeps up to
                // 8 windows in flight across every peer that may be asked,
                // each anchored on that peer's own headers, and issues the next
                // one as each answer arrives (`pipeline_on_answer` in the
                // receive loop); this tick is its backstop and timeout clock.
                // The single applied-tip request below then stands down.
                let pipeline_peers: Vec<(
                    citrate_network::sync_pipeline::PipelinePeer,
                    Arc<citrate_network::peer::Peer>,
                )> = connected_peers
                    .iter()
                    .map(|(c, p)| {
                        (
                            citrate_network::sync_pipeline::PipelinePeer {
                                id: citrate_network::PeerId::new(c.id.clone()),
                                head_height: c.head_height,
                                admissible: sync_peer::pipeline_peer_admissible(c, applied_height),
                            },
                            p.clone(),
                        )
                    })
                    .collect();
                // ancestor_sync.rs: header-first ancestor sync. On evidence of a
                // branch this node lacks (a deferred block, or a target above
                // the applied tip), find the common ancestor with a 1.3 peer
                // whose head we do not hold, verify that branch's headers and
                // claimed work, and fetch its bodies from the fork point up.
                // The pipeline and the tick's own request stand aside only while
                // a body request is in flight to a peer whose earlier body
                // answer in the same episode had a block admitted
                // (`AncestorSync::owns_sync`).
                let ancestor_owns = {
                    let handles: Vec<Arc<citrate_network::peer::Peer>> =
                        connected_peers.iter().map(|(_, p)| p.clone()).collect();
                    let cands = ancestor_sync::candidates(&handles, &admission_for_loop).await;
                    let finalized = finalized_for_sync
                        .as_ref()
                        .map(|f| f.load(std::sync::atomic::Ordering::SeqCst))
                        .unwrap_or(0);
                    let ended = ancestor_sync::run_tick(
                        &ancestor_for_loop,
                        &storage_for_sync,
                        &admission_for_loop,
                        &sync_for_loop,
                        &cands,
                        finalized,
                        applied_height < target,
                        std::time::Instant::now(),
                    )
                    .await;
                    if let Some(o) = &ended {
                        let peer = ancestor_for_loop.lock().last_peer().map(str::to_string);
                        if let Some(peer) = peer {
                            dead_branch_for_loop.lock().note_outcome(
                                &peer,
                                o,
                                std::time::Instant::now(),
                            );
                        }
                    }
                    if let Some(app) = &app_for_dead_branch {
                        let _ = dead_branch::run_tick(
                            &dead_branch_for_loop,
                            app,
                            &storage_for_sync,
                            &manager_for_dead_branch,
                            &ancestor_for_loop,
                            &handles,
                            finalized,
                            own_coinbase.as_ref(),
                            dead_branch_enabled,
                            &dead_branch_logged,
                            std::time::Instant::now(),
                            dead_branch::wall_secs(),
                        )
                        .await;
                    }
                    ancestor_for_loop.lock().owns_sync()
                };
                let following_tip = rejoin_for_loop.lock().is_following_tip() && !ancestor_owns;
                let pipeline_round = sync_for_loop
                    .pipeline_tick(applied_tip_now, pipeline_peers, following_tip)
                    .await;
                let pipelined = sync_for_loop.pipeline_active();
                if pipe_log_at.elapsed() >= std::time::Duration::from_secs(10) {
                    let st = sync_for_loop.pipeline_stats();
                    if pipelined || st.windows_in_flight > 0 {
                        let secs = pipe_log_at.elapsed().as_secs().max(1);
                        let fresh = st.delivered_blocks.saturating_sub(pipe_log_delivered);
                        let peers_line: Vec<String> = sync_for_loop
                            .pipeline_peer_figures()
                            .iter()
                            .map(|f| {
                                format!(
                                    "{}:{}w/{}bps/{}ms{}",
                                    f.id.0.get(..14).unwrap_or(&f.id.0),
                                    f.in_flight,
                                    f.blocks_per_sec,
                                    f.timeout_ms,
                                    if f.excluded { "/excluded" } else { "" }
                                )
                            })
                            .collect();
                        tracing::info!(
                            "SYNCPIPE applied={} target={} frontier={} in_flight={} held={} ({} KiB) \
                             blocks/s={} timeouts={} reassigned={} contradictions={} peers=[{}]",
                            applied_height,
                            target,
                            st.frontier,
                            st.windows_in_flight,
                            st.buffered_blocks,
                            st.buffered_bytes / 1024,
                            fresh.checked_div(secs).unwrap_or(0),
                            st.timeouts,
                            st.reassigned,
                            st.contradictions,
                            peers_line.join(" ")
                        );
                    }
                    pipe_log_delivered = st.delivered_blocks;
                    pipe_log_at = std::time::Instant::now();
                }
                // ancestor_sync.rs: while `owns_sync` (a body request in flight
                // to a peer that already delivered an admitted block in this
                // episode), the tick asks nothing itself.
                let request_peer: Option<Arc<citrate_network::peer::Peer>> = if ancestor_owns {
                    None
                } else if let Some(id) = chosen_id {
                    connected_peers
                        .iter()
                        .find(|(c, _)| c.id == id)
                        .map(|(_, p)| p.clone())
                } else if applied_height < target {
                    // We have EVIDENCE we are behind (a gossiped block, a Hello,
                    // a rejected far-ahead block) but no connected peer admits to
                    // a head above ours — their advertisements are stale or were
                    // never updated. Rotate across all connected peers so we keep
                    // asking rather than parking idle; rotation (not a fixed pick)
                    // so we don't spin forever on one that only serves a side
                    // branch.
                    if connected_peers.is_empty() {
                        None
                    } else {
                        let i = (rotate_idx as usize)
                            .checked_rem(connected_peers.len())
                            .unwrap_or(0);
                        rotate_idx = rotate_idx.wrapping_add(1);
                        connected_peers.get(i).map(|p| p.1.clone())
                    }
                } else {
                    None
                };
                if let Some(peer) = request_peer {
                    let _ = best_hash; // anchor uses the applied tip, not best_hash
                                       // Anchor every request on our current PERSISTED tip so sync
                                       // walks forward batch by batch. The pre-fix logic preferred
                                       // `last_requested_header`, which latched onto the first anchor
                                       // (the genesis zero-hash) and never advanced — so any chain
                                       // longer than one batch stalled at the first batch forever
                                       // even once pending-clearing let requests complete. The tip
                                       // advances as synced blocks persist (Blocks handler →
                                       // put_block), so this drives forward progress to the head.
                                       // Anchor sync on the APPLIED (execute-on-receive selected)
                                       // tip — NOT the height index. `get_latest_height` /
                                       // `get_block_by_height` return the highest STORED block,
                                       // which on a follower that is behind is a gossiped tip
                                       // stored far ahead of the applied chain (with the whole
                                       // range below it missing), or a non-selected sibling
                                       // (`put_block` is last-writer-wins per height). Anchoring
                                       // there made the node request blocks AFTER a gap it had
                                       // never filled: the server resolves that unknown/ahead
                                       // anchor to nothing servable and replies "Sending 0 blocks",
                                       // so the applied tip never advanced — the exact boot stall at
                                       // 5580 while the stored height silently tracked the
                                       // producer's tip. The applied tip is the last block we truly
                                       // extended state with, so requesting ITS children is the gap
                                       // we actually need. Genesis sentinel when nothing is applied.
                    let applied_tip = storage_for_sync
                        .blocks
                        .get_applied_tip()
                        .ok()
                        .flatten()
                        .unwrap_or_else(|| (citrate_consensus::types::Hash::new([0u8; 32]), 0));
                    // sync_rejoin.rs: the BLOCK anchor is the applied tip unless
                    // answers to it show this node is on a branch the network
                    // does not extend; then it walks down to the fork point and
                    // follows the heavier branch up. Headers are the pipeline's
                    // (#477).
                    // "Behind" for the tracker: the clamped sync target this
                    // tick pulls toward (advertised heads included), not only
                    // gossip evidence.
                    rejoin_for_loop
                        .lock()
                        .note_sync_target(target, applied_tip.1);
                    let (block_from, block_height) =
                        rejoin_for_loop.lock().anchor(applied_tip, |h| {
                            sync_rejoin::anchor_at_height(&storage_for_sync, h)
                        });
                    // Request next blocks from our last known point only if not
                    // saturated. #477: headers are asked by the pipeline, and
                    // only while a peer's header window is short of its
                    // lookahead (the tick used to re-ask the same 64 headers
                    // every 2 s, one wasted round trip per tick).
                    let (_ph, pb) = sync_for_loop.pending_counts().await;
                    // #151: a request that FAILS TO SEND must count against this peer.
                    //
                    // Both calls below were `let _ = ...`. A failed send records no
                    // pending request, so it can never time out — and the penalty box
                    // (#136) is driven ENTIRELY by timeouts. So a peer whose channel had
                    // closed was never de-preferred and never dropped, while the selector
                    // kept choosing it on the stale advertised head a dead peer still
                    // carries. Every request evaporated, silently, forever.
                    //
                    // Instrumented on chain 40204 after a 150s network interruption:
                    //
                    //   TICKTRACE 481 F1 ph=0 pb=0 anchor=f15e3524 peer=noise_2b492467
                    //   TICKTRACE 481 F2 req_headers=false
                    //   TICKTRACE 481 F3 req_blocks=false
                    //
                    // every 2s indefinitely — pending maps EMPTY (so neither saturation
                    // nor dedup), four peers connected, correct target, zero timeouts
                    // logged. The node was retrying a corpse.
                    //
                    // Crediting a send failure as a timeout is the right equivalence:
                    // both mean "this peer did not give us blocks", which is exactly what
                    // the penalty box acts on. That feeds the EXISTING escalation rather
                    // than adding a second policy that could disagree with it.
                    let mut send_failed = false;
                    // Admission ahead of apply: the last answer to this same
                    // applied-tip anchor held nothing new, so asking again
                    // re-imports the same range (rcBLUE-2 (g)). Skip until the
                    // tip moves; it is not a silent peer, so nothing is noted.
                    let held_tip = tip_reask_for_loop.lock().hold(
                        block_from,
                        applied_tip.0,
                        std::time::Instant::now(),
                    );
                    if !pipelined && pb < sync_recovery::TICK_PENDING_GATE && !held_tip {
                        // Only a request that was actually SENT is recorded as
                        // asked (Ok(false): anchor already pending, or the
                        // in-flight cap; nothing went on the wire).
                        let sent = sync_for_loop
                            .request_blocks(&peer, block_from, block_height)
                            .await;
                        if sent.is_err() {
                            send_failed = true;
                        } else if matches!(sent, Ok(false)) {
                            // Not re-sent (its anchor is still pending): a round
                            // without an answer for a pinned search too.
                            let pid = peer.info.read().await.id.clone();
                            let gave_up = rejoin_for_loop.lock().note_unsent(&pid.0);
                            if let Some(t) = gave_up {
                                tracing::info!("SYNCREJOIN {:?} (re-sends to a silent peer)", t);
                                sync_peers_for_loop.lock().await.record_give_up(&pid.0);
                            }
                        } else if matches!(sent, Ok(true)) {
                            let pid = peer.info.read().await.id.clone();
                            let gave_up = rejoin_for_loop
                                .lock()
                                .note_asked(&pid.0, (block_from, block_height));
                            if let Some(t) = gave_up {
                                tracing::info!(
                                    "SYNCREJOIN {:?} (no matching answer to {} requests)",
                                    t,
                                    sync_rejoin::MAX_UNANSWERED
                                );
                                // Ask a different useful peer next (sync_peer.rs).
                                if matches!(t, sync_rejoin::Transition::GaveUp { .. }) {
                                    sync_peers_for_loop.lock().await.record_give_up(&pid.0);
                                }
                            }
                        }
                    }
                    if send_failed {
                        let pid = peer.info.read().await.id.clone();
                        let fails = {
                            let mut sel = sync_peers_for_loop.lock().await;
                            sel.record_timeout(&pid.0)
                        };
                        // A closed channel is terminal, not slow: the writer task is gone
                        // and no future send can succeed. Evict now so the discovery
                        // re-dial (#149) replaces it, rather than waiting out a penalty
                        // count that a corpse can never earn.
                        if peer.is_closed() {
                            pm_for_sync.remove_peer(&pid).await;
                            sync_peers_for_loop.lock().await.reset(&pid.0);
                            tracing::warn!(
                                "Sync peer {} has a closed connection — evicted so it can \
                                 re-handshake (it was being selected and silently failing)",
                                pid.0
                            );
                        } else {
                            tracing::warn!(
                                "Sync request to {} failed to send ({} consecutive) — \
                                 de-preferring it as a source",
                                pid.0,
                                fails
                            );
                        }
                    }
                }
                // Retire timed-out requests and penalize the peer that owed them.
                //
                // #150 — THERE IS NO SEPARATE RETRY QUEUE ANY MORE, ON PURPOSE.
                //
                // A timed-out request was anchored at the applied tip AT THE TIME
                // IT WAS SENT. By the time any retry fires (2-32s later under the
                // old backoff) the tip has moved, so re-requesting that anchor asks
                // for a range the node has already applied. Measured live on a
                // cold-syncing node: the same four ranges re-imported 30, 25, 24 and
                // 22 times each, all at or below the applied tip, while forward
                // progress collapsed from ~700 blocks/min to ~15/min. The retries
                // also consumed the in-flight budget (`pending_counts() < 8`) that
                // the ONE useful request needs, and were issued to
                // `get_all_peers().first()` — an arbitrary peer, not the selected
                // sync source — so they frequently timed out again and re-queued.
                //
                // The 2s tick at the top of this loop already re-issues a request
                // anchored at the CURRENT applied tip to the CURRENTLY SELECTED
                // peer. That is the retry, and unlike a queued one it can never be
                // stale. The old machinery was a second, worse retry path racing
                // the good one, plus an `attempt_counts` map that was never pruned.
                //
                // Timeouts still do their real job below: they penalize the peer.
                // #477: the pipeline's adaptive timeouts are charged the same way.
                let mut timed_out: Vec<citrate_network::PeerId> = sync_for_loop
                    .check_timeouts()
                    .await
                    .into_iter()
                    .map(|(_, pid)| pid)
                    .collect();
                for pid in pipeline_round.timed_out {
                    if !timed_out.contains(&pid) {
                        timed_out.push(pid);
                    }
                }
                for pid in timed_out {
                    // Penalize the peer that timed out. This DE-PREFERS it as a
                    // sync source; it can never veto the last peer able to serve
                    // us (sync_peer.rs invariant I2).
                    let pf = {
                        let mut sel = sync_peers_for_loop.lock().await;
                        sel.record_timeout(&pid.0)
                    };
                    // Lower peer score
                    pm_for_sync.update_peer_score(&pid, -5).await;
                    // Drop (do NOT ban) a peer after repeated sync timeouts.
                    // A sync timeout is not evidence of malice, and permanently
                    // banning a pinned bootstrap/producer for one is exactly how
                    // the fleet split-brained: a bootnode banned its only block
                    // source and could never re-sync. Removing the peer lets it
                    // re-handshake fresh; we reset the failure counter so the
                    // reconnection starts from a clean slate.
                    // Never drop a peer if it is our ONLY one — doing so strands a
                    // fresh node with zero peers and it wedges permanently (observed:
                    // a follower syncing a deep chain hit a few timeouts, dropped its
                    // sole source, and never recovered). Only prune when another peer
                    // can take over; otherwise keep retrying against the one we have.
                    let (total_peers, _, _) = pm_for_sync.get_peer_counts().await;
                    let mapped = pm_for_sync.get_peer(&pid).is_some();
                    if sync_peer::drop_after_timeouts(
                        pf,
                        total_peers,
                        mapped,
                        pm_for_sync.last_inbound_age(&pid),
                    ) {
                        pm_for_sync.remove_peer(&pid).await;
                        sync_peers_for_loop.lock().await.reset(&pid.0);
                        tracing::warn!(
                            "Dropped peer {} after repeated sync timeouts (will re-handshake)",
                            pid.0
                        );
                    } else if pf >= sync_peer::DROP_AFTER_TIMEOUTS && (total_peers <= 1 || !mapped)
                    {
                        // Sole peer: reset the counter so we keep trying it rather
                        // than freezing after 5 timeouts. A peer kept because it is
                        // still talking keeps its count, so it stays de-preferred
                        // until it answers.
                        sync_peers_for_loop.lock().await.reset(&pid.0);
                    }
                }
            }
        });
        let network_inf_executor = Arc::new(
            crate::network_inference::NodeNetworkInferenceExecutor::new(mcp.clone(), provider_addr),
        );
        let ai_handler = Arc::new(
            citrate_network::ai_handler::AINetworkHandler::new(
                state_manager.clone(),
                peer_manager.clone(),
            )
            .with_inference_executor(network_inf_executor),
        );
        let ai_handler_for_rx = ai_handler.clone();
        // PBA-L1b-005: peer inference runs off the inbound loop, bounded.
        let inference_dispatcher = crate::network_inference::InferenceDispatcher::new(
            ai_handler.clone(),
            peer_manager.clone(),
            crate::network_inference::MAX_CONCURRENT_PEER_INFERENCES,
        );

        // WP-K.2 / SYNC-S1 D2: the network handler no longer touches the DAG
        // store or GhostDAG directly — `BlockAdmission` (below) owns both, so
        // there is exactly one place that writes them. The former
        // `dag_store_for_net` / `ghostdag_for_net` / `applicator_for_net`
        // clones existed only to feed the two open-coded admission ladders and
        // are gone with them.
        let max_seen_for_rx = max_seen_height.clone();
        // F2: attested-network-head handle for the receive tasks (clonable; `observe`
        // records the block as a candidate the producer gate re-evaluates per round).
        let attested_for_rx = attested_network_head.clone();

        // SYNC-S1 / D2: the network handler's handle on the single admission
        // path (constructed at function scope above, alongside the genesis seed
        // and the startup reconcile).
        let admission_for_net = block_admission.clone();
        // WP-S.3 Stage 1a: inbound votes go through the gadget, which (switch OFF)
        // takes exactly the old submit_vote -> finalize path, or (switch ON) also
        // buffers early votes and returns accepted votes for one re-gossip.
        let finality_gadget_for_net = finality_gadget.clone();
        // WP-S.3 Stage 1b: serves / accepts checkpoint certificates (`None`:
        // compiled off, the two sync messages are ignored).
        let certificate_sync_for_net = certificate_sync.clone();
        // #85: the success half of the sync-peer accounting (invariant I3) —
        // the tick task can only ever observe timeouts, so the peer that
        // actually answers has to be credited from the receive side.
        let sync_peers_for_rx = sync_peers.clone();

        // #149: how many inbound messages the loop has taken off the channel.
        // Read by the stall detector; see it for why this exists.
        let msgs_processed = Arc::new(std::sync::atomic::AtomicU64::new(0));
        let msgs_processed_for_loop = msgs_processed.clone();
        let pm_for_stall = pm_for_rx.clone();

        let net_rx_task = tokio::spawn(async move {
            // SECREM-01 NET-1/2: the GetHeaders/GetBlocks handlers that used
            // `Hash::new(...)` inline moved to block_serve.rs, so the bare
            // Hash import is no longer needed here.
            use citrate_consensus::checkpoint::CheckpointVote;
            use citrate_network::NetworkMessage;
            use citrate_sequencer::mempool::TxClass;
            // #85 (deep bulk-sync wedge): blocks that fail admission ONLY because
            // their parent hasn't been applied yet are buffered here instead of
            // dropped, then re-tried when a later batch delivers the parent. The
            // pre-fix code dropped them, so a re-requested child was re-dropped
            // forever whenever its parent rode a separate, not-yet-arrived batch —
            // wedging a cold node at the first out-of-order block (observed live in
            // the contract-deploy region). Bounded to cap memory if a parent never
            // arrives; the sync loop independently re-requests missing parents.
            let mut orphan_blocks: Vec<citrate_consensus::types::Block> = Vec::new();
            // sync_rejoin.rs: bound on SYNCREJOIN info lines.
            let mut rejoin_log = sync_rejoin::RejoinLogBudget::new();
            // sync_recovery.rs: missing-parent walks, one per peer, each with a
            // budget that refills, under a node-wide budget and in-flight cap.
            let mut parent_walks = sync_recovery::ParentWalks::new(
                std::time::Instant::now(),
                sync_for_rx.request_timeout(),
            );

            while let Some((pid, msg)) = in_rx.recv().await {
                // #149 liveness heartbeat. Bumped BEFORE the message is handled,
                // so a loop that is stuck inside a handler stops advancing this
                // while inbound traffic keeps arriving — the signature the stall
                // detector below keys on. See that task for why a dead-task
                // watchdog (#147) cannot see this failure.
                msgs_processed_for_loop.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
                tracing::debug!("[P2P] from={} msg={:?}", pid.0, msg);
                // Handle protocol messages
                match msg {
                    NetworkMessage::Hello {
                        head_height,
                        head_hash,
                        ..
                    } => {
                        // PBA-L1b-006: an unauthenticated handshake height is NOT
                        // network-height evidence (it pinned eth_syncing.highestBlock
                        // at u64::MAX for the life of the process). It still seeds
                        // this peer's advertised head, which the sync tick clamps.
                        // Kick off naive sync: request blocks from genesis if behind
                        // APPLIED tip, not the stored height index: a follower
                        // stores gossiped tips far ahead of its applied chain, so
                        // get_latest_height() would report it as already caught up
                        // (7000) when it has only APPLIED to 5580 — the trigger
                        // then never fires and the node never starts syncing the
                        // gap from a genuinely-ahead peer.
                        let local_h = storage_for_handler
                            .blocks
                            .get_applied_tip()
                            .ok()
                            .flatten()
                            .map(|(_, h)| h)
                            .unwrap_or(0);
                        if head_height > local_h {
                            let _ = sync_for_rx.start_sync(head_height, head_hash).await;
                        }
                        // Also request headers
                        // Sync manager will request in periodic loop
                    }
                    NetworkMessage::HelloAck {
                        head_height,
                        head_hash,
                        ..
                    } => {
                        // PBA-L1b-006: see Hello — not recorded as network height.
                        // APPLIED tip, not the stored height index: a follower
                        // stores gossiped tips far ahead of its applied chain, so
                        // get_latest_height() would report it as already caught up
                        // (7000) when it has only APPLIED to 5580 — the trigger
                        // then never fires and the node never starts syncing the
                        // gap from a genuinely-ahead peer.
                        let local_h = storage_for_handler
                            .blocks
                            .get_applied_tip()
                            .ok()
                            .flatten()
                            .map(|(_, h)| h)
                            .unwrap_or(0);
                        if head_height > local_h {
                            let _ = sync_for_rx.start_sync(head_height, head_hash).await;
                        }
                        // Requests are driven by periodic sync loop
                    }
                    // GetBlocks / GetHeaders: routed to the serving lane by
                    // `forward_incoming` (ADR CV-6) and answered by
                    // `serve_plane`, never on this loop.
                    NetworkMessage::GetPeers => {
                        // Serve a small list of peers from discovery
                        let peers = discovery.get_peers_for_exchange().await;
                        let _ = pm_for_rx
                            .send_to_peers(
                                std::slice::from_ref(&pid),
                                &NetworkMessage::Peers { peers },
                            )
                            .await;
                    }
                    NetworkMessage::Peers { peers } => {
                        discovery.handle_peer_exchange(peers).await;
                    }
                    NetworkMessage::Headers { headers } => {
                        let _ = sync_for_rx.handle_headers(&pid, headers).await;
                        // #477: new anchors open the next windows now.
                        let applied_tip = storage_for_handler
                            .blocks
                            .get_applied_tip()
                            .ok()
                            .flatten()
                            .unwrap_or((citrate_consensus::types::Hash::default(), 0));
                        let round = sync_for_rx.pipeline_on_answer(applied_tip).await;
                        if !round.timed_out.is_empty() {
                            let mut sel = sync_peers_for_rx.lock().await;
                            for p in &round.timed_out {
                                sel.record_timeout(&p.0);
                            }
                        }
                    }
                    // ancestor_sync.rs: the answer to this node's GetAncestor.
                    // (GetAncestor itself is a serve request: `forward_incoming`
                    // routes it to the serving plane, ADR CV-6.)
                    NetworkMessage::Ancestor {
                        common,
                        tip,
                        tip_blue_work,
                        headers,
                    } => {
                        let finalized = finalized_for_rx
                            .as_ref()
                            .map(|f| f.load(std::sync::atomic::Ordering::SeqCst))
                            .unwrap_or(0);
                        let ended = ancestor_sync::on_reply(
                            &ancestor_for_rx,
                            &storage_for_handler,
                            finalized,
                            &pid.0,
                            common,
                            tip,
                            tip_blue_work,
                            &headers,
                            std::time::Instant::now(),
                        );
                        if let Some(o) = &ended {
                            dead_branch_for_rx.lock().note_outcome(
                                &pid.0,
                                o,
                                std::time::Instant::now(),
                            );
                        }
                        // The episode's next round goes out now, not on the tick.
                        ancestor_sync::send_next(
                            &ancestor_for_rx,
                            &admission_for_net,
                            &sync_for_rx,
                            pm_for_rx.get_peer(&pid),
                            std::time::Instant::now(),
                        )
                        .await;
                    }
                    NetworkMessage::GetTransactions { hashes } => {
                        let mut txs = Vec::new();
                        for h in hashes {
                            if let Some(tx) = mempool_for_handler.get_transaction(&h).await {
                                txs.push(tx);
                            }
                        }
                        let _ = pm_for_rx
                            .send_to_peers(
                                std::slice::from_ref(&pid),
                                &NetworkMessage::Transactions { transactions: txs },
                            )
                            .await;
                    }
                    NetworkMessage::NewTransaction { transaction } => {
                        // SECREM-01 NET-5: validate via gossip BEFORE inserting
                        // into the mempool. Pre-fix the tx was added to the
                        // mempool first and only then handed to gossip
                        // validation, so a peer could seed invalid txs into
                        // local mempool state. Gossip `handle_new_transaction`
                        // runs basic-validity checks + penalizes the peer on
                        // failure; only a passing tx reaches `add_transaction`
                        // (which applies the authoritative mempool validation).
                        let hash = transaction.hash;
                        match gossip_for_rx
                            .handle_new_transaction(transaction.clone(), &pid)
                            .await
                        {
                            Ok(()) => {
                                if !mempool_for_handler.contains(&hash).await {
                                    // TOK1B zero-fee class: rate-limited per peer.
                                    let _ = mempool_for_handler
                                        .add_transaction_from(
                                            transaction,
                                            TxClass::Standard,
                                            peer_source(&pm_for_rx, &pid).await,
                                        )
                                        .await;
                                }
                            }
                            Err(e) => {
                                tracing::debug!(
                                    "Rejected gossiped tx {} from {}: {}",
                                    hex::encode(&hash.as_bytes()[..8]),
                                    pid,
                                    e
                                );
                            }
                        }
                    }
                    NetworkMessage::NewBlock { block } => {
                        legacy_peers_for_rx.observe(
                            citrate_consensus::hardening::PbaHardening::from_process(),
                            &pid.to_string(),
                            &block,
                        );
                        // CHAIN-B-A007: network-height evidence from gossip is
                        // recorded AFTER the block passes `gossip::validate_block`
                        // (in the `Ok(_)`/`Deferred` arms below), never on the raw
                        // pre-validation header. Previously this ran an
                        // unconditional `max_seen.fetch_max(block.header.height)`
                        // here — before any structural or signature check — so one
                        // unauthenticated packet claiming `height = u64::MAX` pinned
                        // the sync target (and `eth_syncing.highestBlock`) at
                        // u64::MAX for the life of the process, which also flattens
                        // the serve-quality classifier (gap = target - applied).
                        // Keep this peer's advertised head FRESH from its gossip.
                        // PeerInfo.head_height is seeded once at the transport
                        // handshake, so the sync target (driven from the best
                        // peer's head in the 2s tick) froze at the handshake value
                        // and a follower stopped one growth-window short of a
                        // still-producing tip. A gossiped block raises the head, but
                        // (r1007 fleet split, 2026-11-17) only once it is VERIFIED
                        // (this node admitted or already holds it) or, for a block
                        // that defers, up to the height other peers corroborate
                        // (`sync_peer::gossip_raises_head`). It used to run here,
                        // on the raw block before any validation, so one packet
                        // inflated a peer's head and steered peer selection.
                        let held_already = admission_for_net
                            .is_fully_admitted(&block.header.block_hash)
                            .await;
                        if held_already {
                            sync_peer::raise_gossip_head(pm_for_rx.get_peer(&pid), &block).await;
                        }
                        // SYNC-S1 / D2: gossip runs its own validation (structure,
                        // signature, peer scoring, relay) and then hands the block to the
                        // SINGLE idempotent admission path. It no longer open-codes the
                        // store_block -> add_block -> put_block ladder.
                        //
                        // The old `has_block(chain) -> skip` gate is GONE on purpose: it
                        // consulted only the chain store, so a block half-admitted by an
                        // interrupted earlier attempt looked complete and its missing DAG
                        // write was never made. Duplicate-suppression now requires
                        // presence in BOTH stores (see admission.rs, rule R1).
                        if !held_already {
                            match gossip_for_rx.handle_new_block(block.clone(), &pid).await {
                                // r1007 G9 ingress: an early block is held by
                                // gossip, not admitted; `gossip_hold` re-delivers
                                // it here once its slot is inside the drift.
                                Ok(
                                    citrate_network::BlockGossip::Held
                                    | citrate_network::BlockGossip::HoldFull,
                                ) => {}
                                Ok(
                                    citrate_network::BlockGossip::Relayed
                                    | citrate_network::BlockGossip::AlreadyRelayed,
                                ) => {
                                    // PBA-L1b-006: gossip validation proves only a
                                    // self-consistent, self-signed header — any key
                                    // can sign height u64::MAX. The height becomes
                                    // network-height evidence once ADMITTED
                                    // (linkage verified from genesis), or clamped
                                    // when deferred (below).
                                    match admission_for_net.admit(&block).await {
                                        admission::AdmitOutcome::Admitted { completed_partial } => {
                                            sync_peer::record_verified_height(
                                                &max_seen_for_rx,
                                                block.header.height,
                                            );
                                            sync_peer::raise_gossip_head(
                                                pm_for_rx.get_peer(&pid),
                                                &block,
                                            )
                                            .await;
                                            // F2: an admitted block is signed + genesis-linked;
                                            // record it as an attested candidate (re-checks
                                            // signature + parent ancestry itself). The producer
                                            // gate decides per round whether it is still "ahead"
                                            // of the fork-choice head (VERIFY-255-F2-H1).
                                            attested_for_rx.observe(&storage_for_handler, &block);
                                            if completed_partial {
                                                // D4a: admission.rs already warns (budgeted); a
                                                // per-block warn here doubled the storm.
                                                tracing::debug!(
                                                "Completed a partial admission of gossiped block {} @ {}",
                                                hex::encode(&block.header.block_hash.as_bytes()[..8]),
                                                block.header.height
                                            );
                                            }
                                        }
                                        admission::AdmitOutcome::AlreadyAdmitted => {
                                            sync_peer::raise_gossip_head(
                                                pm_for_rx.get_peer(&pid),
                                                &block,
                                            )
                                            .await;
                                        }
                                        admission::AdmitOutcome::Deferred { missing_parent } => {
                                            // Heard-but-unadmitted signed block: "behind"
                                            // evidence for the producer gate (counted only
                                            // from known proposers, see observe_deferred).
                                            attested_for_rx.observe_deferred(&block);
                                            // A block we can't admit because its parent is
                                            // missing says the network MAY be at least at
                                            // block.height: dropping that signal stalled a
                                            // far-behind follower, so it is recorded. But a
                                            // self-signed header proves nothing (any key signs
                                            // any height): r1007 fleet split, it counts once
                                            // DEFERRED_HEIGHT_CORROBORATION distinct peers
                                            // reach it (`sync_peer::DeferredHeights`), clamped.
                                            let applied_for_claim = storage_for_handler
                                                .blocks
                                                .get_applied_tip()
                                                .ok()
                                                .flatten()
                                                .map(|(_, h)| h)
                                                .unwrap_or(0);
                                            let corroborated = deferred_for_rx.lock().record(
                                                &pid.0,
                                                block.header.height,
                                                std::time::Instant::now(),
                                            );
                                            if let Some(h) = corroborated {
                                                sync_peer::record_unverified_height(
                                                    &max_seen_for_rx,
                                                    h,
                                                    applied_for_claim,
                                                );
                                            }
                                            sync_peer::raise_deferred_head(
                                                pm_for_rx.get_peer(&pid),
                                                &block,
                                                corroborated,
                                                applied_for_claim,
                                            )
                                            .await;
                                            // ancestor_sync.rs: evidence of a branch this
                                            // node lacks.
                                            ancestor_for_rx
                                                .lock()
                                                .note_deferred(&pid.0, std::time::Instant::now());
                                            tracing::debug!(
                                            "Deferred gossiped block {} @ {} from {}: missing parent {}",
                                            hex::encode(&block.header.block_hash.as_bytes()[..8]),
                                            block.header.height,
                                            pid,
                                            hex::encode(&missing_parent.as_bytes()[..8])
                                        );
                                            // SYNC-S3 — ANCESTRY RECOVERY (the 2026-07-27 silent
                                            // partition). Recording the height signal is NOT enough.
                                            // The 2s sync tick only pulls when `applied_height <
                                            // target`, and it anchors every request at OUR OWN
                                            // applied tip — which a peer on a different branch does
                                            // not have, so it resolves the anchor to nothing and
                                            // replies "Sending 0 blocks". Live reproduction: two
                                            // producers, one dropped gossip message (B's first block,
                                            // broadcast before its peer link was up), and from then on
                                            // EVERY later block deferred on the previous undelivered
                                            // one. A issued 236 GetBlocks; B answered "Sending 0
                                            // blocks" 76/76 times, and vice versa. Both nodes stayed
                                            // "healthy" — no errors, no root mismatches — while
                                            // building permanently divergent chains.
                                            //
                                            // Fix: ask THIS peer for the missing parent directly. That
                                            // anchor is one the peer provably holds (it just sent us
                                            // its child), so the request is answerable, and
                                            // `serve_blocks` returns the anchor's whole height-group
                                            // plus everything above it — the ancestry we lack. Self-
                                            // heals at depth 1, before a deep fork can form.
                                            // `request_blocks` de-duplicates on the anchor while a
                                            // request is in flight and honours the concurrency cap, so
                                            // a run of deferrals cannot storm a peer.
                                            //
                                            // #150 — BOUNDED BY DISTANCE. This recovers a fork we
                                            // NARROWLY missed. It is not a catch-up mechanism, and
                                            // firing it while far behind actively prevents catch-up:
                                            // when the gap is large, EVERY gossiped tip block is
                                            // "missing its parent", so every one queued a request for a
                                            // parent that is itself tens of thousands of blocks deep.
                                            // Measured on boot1 at a 33k gap: 125 of 159 batches (79%)
                                            // landed at the network tip and could never be applied,
                                            // while those requests consumed the in-flight budget the
                                            // ONE useful forward request needs.
                                            //
                                            // The window is derived, not picked: `block_batch_size` (32)
                                            // x `max_concurrent_downloads` (16) is the most a node with
                                            // a full in-flight window can legitimately be behind. Past
                                            // that, the "missing parent" is not a fork, it is the gap —
                                            // and the 2s forward driver already owns the gap.
                                            let applied_now = storage_for_handler
                                                .blocks
                                                .get_applied_tip()
                                                .ok()
                                                .flatten()
                                                .map(|(_, h)| h)
                                                .unwrap_or(0);
                                            let within_reach =
                                                sync_peer::should_attempt_ancestry_recovery(
                                                    block.header.height,
                                                    applied_now,
                                                );
                                            if !within_reach {
                                                tracing::debug!(
                                                "SYNC-S3: skipping ancestry recovery for block @ {} \
                                                 — {} blocks above our applied tip {}; the forward \
                                                 sync driver owns this gap",
                                                block.header.height,
                                                block.header.height.saturating_sub(applied_now),
                                                applied_now
                                            );
                                            } else {
                                                // Starts (or resumes) this peer's missing-parent
                                                // walk, within its budget (sync_recovery.rs).
                                                let now = std::time::Instant::now();
                                                let step = parent_walks.begin(
                                                    &pid.0,
                                                    missing_parent,
                                                    // The selected parent sits exactly one
                                                    // height below the block that deferred.
                                                    block.header.height.saturating_sub(1),
                                                    applied_now,
                                                    now,
                                                );
                                                // The step, then any stuck parents due
                                                // a fetch by their own hash.
                                                sync_recovery::run_step(
                                                    &mut parent_walks,
                                                    &pm_for_rx,
                                                    &sync_for_rx,
                                                    &pid.0,
                                                    step,
                                                    applied_now,
                                                    |p| {
                                                        storage_for_handler
                                                            .blocks
                                                            .has_block(p)
                                                            .unwrap_or(false)
                                                    },
                                                    now,
                                                )
                                                .await;
                                            }
                                        }
                                        admission::AdmitOutcome::Rejected(why) => {
                                            tracing::warn!(
                                                "Rejected inconsistent block {} from {}: {}",
                                                hex::encode(
                                                    &block.header.block_hash.as_bytes()[..8]
                                                ),
                                                pid,
                                                why
                                            );
                                        }
                                    }
                                }
                                Err(e) => {
                                    tracing::warn!(
                                        "Rejected invalid block {} from {}: {}",
                                        hex::encode(&block.header.block_hash.as_bytes()[..8]),
                                        pid,
                                        e
                                    );
                                }
                            }
                        }
                    }
                    NetworkMessage::Blocks { blocks } => {
                        // #153: the peer's standing is credited AFTER admission, on
                        // what it actually delivered — see the record_useful /
                        // record_useless call below. This used to be an
                        // unconditional `record_success(&pid.0)` right here, before
                        // a single block had been examined, so answering at all was
                        // enough to clear the penalty and stay the preferred source.
                        for b in &blocks {
                            legacy_peers_for_rx.observe(
                                citrate_consensus::hardening::PbaHardening::from_process(),
                                &pid.to_string(),
                                b,
                            );
                        }
                        // sync_rejoin.rs: the answer's hashes as received (only
                        // for "was it empty"); matching uses the validated set.
                        let answer_hashes: Vec<citrate_consensus::types::Hash> =
                            blocks.iter().map(|b| b.header.block_hash).collect();
                        // WP-H.4: handle_blocks now validates each block.
                        // #477: an answer to a pipeline window is held in the
                        // pipeline until the windows below it have arrived;
                        // the drain below then holds blocks contiguous above
                        // the applied tip, from any window, in height order.
                        let handled = sync_for_rx.handle_blocks(&pid, blocks).await;
                        let receipt = handled.unwrap_or_default();
                        // WP-H.5: Drain validated blocks and persist to chain store.
                        // Without this, synced blocks live only in SyncManager memory
                        // and are never integrated into the DAG.
                        let mut pending = sync_for_rx.drain_validated_blocks().await;
                        let answer_top = pending.iter().map(|b| b.header.height).max();
                        // sync_rejoin.rs: the highest validated block served, held or not.
                        let answer_highest = pending
                            .iter()
                            .max_by_key(|b| b.header.height)
                            .map(|b| (b.header.block_hash, b.header.height));
                        // sync_rejoin.rs: is this the asked peer's answer to the
                        // anchor the sync tick asked for? Judged on the blocks that
                        // passed validation (their hashes recompute).
                        let verified_hashes: std::collections::HashSet<
                            citrate_consensus::types::Hash,
                        > = pending.iter().map(|b| b.header.block_hash).collect();
                        // A pipeline answer is not the tick's applied-tip answer.
                        let answers_rejoin = if receipt.pipelined {
                            None
                        } else {
                            rejoin_for_rx.lock().take_answer(
                                &pid.0,
                                &answer_hashes,
                                &verified_hashes,
                            )
                        };
                        // #85 (deep bulk-sync wedge): admit in topological
                        // (height-ascending) order — every parent (selected OR
                        // merge) has strictly lower height than its child, and the
                        // header-height check enforces child = parent + 1, so a
                        // height sort is a valid topological order. Retry any
                        // orphans buffered from earlier batches alongside the fresh
                        // drain: a parent delivered now can unblock a child that
                        // arrived (and was buffered) in a prior, out-of-order batch.
                        // CHAIN-B-A005: only re-scan the orphan buffer when this
                        // batch actually delivered something new. An empty (or
                        // duplicate-only) `Blocks` message used to trigger a full
                        // O(buffer) pass — append + fixpoint loop, each entry a
                        // chain has_block + DAG has_block + validate — on the
                        // single inbound task, at up to 200 msg/s. When the fresh
                        // drain is empty, nothing can have become admissible, so
                        // leave the buffer untouched and skip the scan (the
                        // peer-credit logic below still runs with newly_admitted=0).
                        let reprocessed_orphans = !pending.is_empty();
                        if reprocessed_orphans {
                            pending.append(&mut orphan_blocks);
                            // CHAIN-B-A005: de-duplicate by HASH (interleaving-
                            // proof) and bound by BOTH count and serialized bytes.
                            // The old `sort_by_key(height)+dedup_by_key(hash)` only
                            // collapsed adjacent equal hashes and bounded by count
                            // alone (20_000 × ~1 MiB ≈ 20 GB).
                            pending = admission::bound_orphan_buffer(pending);
                        }

                        // Fixpoint: a block that fails admission ONLY because its
                        // parent isn't applied yet is DEFERRED (buffered), never
                        // dropped. The pre-fix code dropped it, so a re-requested
                        // child was re-dropped forever whenever its parent rode a
                        // separate not-yet-arrived batch — the live cold-sync wedge.
                        // #153: how much of this response was genuinely NEW. A
                        // response that admits nothing is not service, however
                        // well-formed it was — see the credit call after the loop.
                        // SYNC-S1 / D2: `admit` is the one idempotent, crash-safe
                        // path; the fixpoint loop around it is shared with the sync
                        // tests (`BlockAdmission::admit_to_fixpoint`).
                        let fixpoint = admission_for_net
                            .admit_to_fixpoint(pending, |block, completed_partial| {
                                // F2: record the signed, genesis-linked synced block
                                // as an attested candidate (see the H1 note above).
                                attested_for_rx.observe(&storage_for_handler, block);
                                if completed_partial {
                                    // D4a: admission.rs already warns (budgeted); a
                                    // per-block warn here doubled the storm.
                                    tracing::debug!(
                                        "Completed a partial admission of synced block {} @ {}",
                                        hex::encode(&block.header.block_hash.as_bytes()[..8]),
                                        block.header.height
                                    );
                                }
                            })
                            .await;
                        let newly_admitted = fixpoint.newly_admitted;
                        let fixpoint_highest = fixpoint.highest_admitted;
                        let highest_admitted = fixpoint_highest.map(|(_, h)| h).unwrap_or(0);
                        // Blocks of THIS answer still waiting for a parent: the
                        // signal that we are on a branch the peer's chain does not
                        // extend (see sync_rejoin.rs).
                        let deferred_from_answer = fixpoint
                            .deferred
                            .iter()
                            .filter(|b| verified_hashes.contains(&b.header.block_hash))
                            .count();
                        // ancestor_sync.rs: a deferred block is evidence of a branch
                        // this node lacks; a body answer moves the running episode.
                        {
                            let admitted =
                                ancestor_sync::admitted_front(&ancestor_for_rx, &admission_for_net)
                                    .await;
                            let now = std::time::Instant::now();
                            let mut anc = ancestor_for_rx.lock();
                            if deferred_from_answer > 0 {
                                anc.note_deferred(&pid.0, now);
                            }
                            if let Some(o) =
                                anc.on_blocks(&pid.0, &answer_hashes, now, |h| admitted.contains(h))
                            {
                                ancestor_sync::log_outcome(&pid.0, &o);
                                dead_branch_for_rx.lock().note_outcome(&pid.0, &o, now);
                            }
                        }
                        ancestor_sync::send_next(
                            &ancestor_for_rx,
                            &admission_for_net,
                            &sync_for_rx,
                            pm_for_rx.get_peer(&pid),
                            std::time::Instant::now(),
                        )
                        .await;
                        // sync_recovery.rs: the lowest block of THIS answer still
                        // deferred, followed down the buffered orphans, and the
                        // parent it lacks (the walk's next step).
                        let lowest_deferred = {
                            let from_answer: Vec<&citrate_consensus::types::Block> = fixpoint
                                .deferred
                                .iter()
                                .filter(|b| verified_hashes.contains(&b.header.block_hash))
                                .collect();
                            sync_recovery::lowest_deferred(&from_answer, &fixpoint)
                        };
                        // Who delivered each block of THIS answer that is now
                        // waiting on a parent: a later by-hash fetch of that
                        // parent goes to them (sync_recovery.rs).
                        {
                            let now = std::time::Instant::now();
                            for b in fixpoint
                                .deferred
                                .iter()
                                .filter(|b| verified_hashes.contains(&b.header.block_hash))
                            {
                                if let Some((_, parent)) =
                                    fixpoint.waiting_on.get(&b.header.block_hash)
                                {
                                    parent_walks.note_buffered(*parent, &pid.0, now);
                                }
                            }
                        }
                        // The missing parents at the bottom of the orphan buffer
                        // (counted per re-deferral; a repeated one is fetched by
                        // hash), from what the fixpoint pass recorded.
                        let stuck_roots = if reprocessed_orphans {
                            sync_recovery::deferred_roots(&fixpoint)
                        } else {
                            Vec::new()
                        };
                        let mut pending = fixpoint.deferred;
                        // Buffer unresolved orphans for the next Blocks batch (their
                        // parents are still en route). CHAIN-B-A005: bound the
                        // buffer by BOTH count and serialized bytes, de-duplicated
                        // by hash, so a parent that never arrives can't grow it.
                        // Only touch the buffer when we actually reprocessed it;
                        // otherwise the fresh drain was empty and `orphan_blocks`
                        // already holds the (bounded) buffer unchanged.
                        if reprocessed_orphans {
                            orphan_blocks =
                                admission::bound_orphan_buffer(std::mem::take(&mut pending));
                        }

                        // #153 — CREDIT THE PEER ON WHAT IT ACTUALLY DELIVERED.
                        //
                        // Live on chain 40204: our node and boot3 both sat at height
                        // 177,771. Gossip had inflated boot3's advertised head to the
                        // network tip (~213k), so it passed invariant I1 and — every
                        // peer being tied at the inflated head — won the peer-id
                        // tie-break, being the lowest of the four. It answered
                        // "Sending 1 blocks" thirty times in three minutes: our own
                        // anchor group, nothing new. Each of those replies called
                        // `record_success`, clearing its penalty and confirming it as
                        // our preferred source. We sent it 63 of 66 requests while
                        // rpc-1 (at the tip) and boot1/boot2 (17k ahead) went unasked,
                        // and throughput fell from 445 to 18 blocks/min — losing
                        // ground to a chain growing at 30.
                        //
                        // The distinction the loop above already computes, and used to
                        // throw away, is the whole fix: `Admitted` is service,
                        // `AlreadyAdmitted` is not.
                        // #155: ONE call, and it needs the GAP. The same block count
                        // means opposite things at different distances from the tip:
                        // one block when we are one behind is a complete answer, one
                        // block when we are 36,000 behind is a peer that cannot carry
                        // us. Judging it absolutely is what produced two successive
                        // dead bands; the gap is the yardstick.
                        {
                            let (applied_hash_now, applied_now) = storage_for_handler
                                .blocks
                                .get_applied_tip()
                                .ok()
                                .flatten()
                                .unwrap_or((citrate_consensus::types::Hash::default(), 0));
                            let target = max_seen_for_rx.load(std::sync::atomic::Ordering::Relaxed);
                            let gap = target.saturating_sub(applied_now);
                            // #156: did our own applied tip pass the anchor we
                            // asked from before this answer came back? If so the
                            // duplicate is ours, not the peer's. Measured live:
                            // rpc-1 serving a full 32/32 at 0.66s was scored
                            // Barren 191 times and driven to the -8 floor for
                            // answering exactly what we asked.
                            // An EMPTY answer is never stale: on a sealing node the tip
                            // moves between request and answer, and calling "the peer has
                            // nothing for my anchor" Redundant hid that signal.
                            // Admission ahead of apply (rcBLUE-2 (g)): every block it
                            // served above the applied tip is already held. The peer
                            // answered what was asked; score it Redundant, and hold
                            // the tick off re-asking that anchor.
                            let held_ahead = sync_recovery::answer_is_held_ahead(
                                answer_top,
                                newly_admitted,
                                deferred_from_answer,
                                applied_now,
                            );
                            if !receipt.pipelined {
                                tip_reask_for_rx.lock().note_answer(
                                    applied_hash_now,
                                    held_ahead,
                                    std::time::Instant::now(),
                                );
                            }
                            // A pipeline answer is judged on what it carried
                            // that was new to the pipeline (its blocks may be
                            // held, not admitted, until the window below
                            // arrives); one that only repeated blocks already
                            // received is not the peer's fault.
                            let stale_anchor = if receipt.pipelined {
                                receipt.new_blocks == 0 && receipt.received > 0
                            } else {
                                sync_recovery::answer_anchor_was_stale(
                                    sync_for_rx.last_block_anchor_height(),
                                    applied_now,
                                    answer_hashes.len(),
                                ) || held_ahead
                            };
                            // Missing-parent recovery continues by hash, within this
                            // peer's walk budget (sync_recovery.rs).
                            {
                                let now = std::time::Instant::now();
                                let step = parent_walks.next(
                                    &pid.0,
                                    sync_recovery::WalkAnswer {
                                        lowest_deferred,
                                        admitted: newly_admitted,
                                        orphans_remaining: !orphan_blocks.is_empty(),
                                        applied: applied_now,
                                    },
                                    now,
                                );
                                parent_walks.note_stuck(&stuck_roots, &pid.0, now);
                                sync_recovery::run_step(
                                    &mut parent_walks,
                                    &pm_for_rx,
                                    &sync_for_rx,
                                    &pid.0,
                                    step,
                                    applied_now,
                                    |p| storage_for_handler.blocks.has_block(p).unwrap_or(false),
                                    now,
                                )
                                .await;
                            }
                            // sync_rejoin.rs: steer the next anchor on this answer.
                            let mut search_gave_up = false;
                            if let Some(anchor_height) = answers_rejoin {
                                let answer = sync_rejoin::classify_answer(
                                    answer_hashes.is_empty(),
                                    newly_admitted,
                                    fixpoint_highest,
                                    deferred_from_answer,
                                    answer_highest,
                                );
                                let transition =
                                    rejoin_for_rx
                                        .lock()
                                        .on_answer(answer, gap > 0, anchor_height);
                                search_gave_up = matches!(
                                    transition,
                                    Some(sync_rejoin::Transition::GaveUp { .. })
                                );
                                if let Some(t) = transition {
                                    // Bounded: a budget of lines per window,
                                    // the rest counted (see RejoinLogBudget).
                                    if let Some(suppressed) =
                                        rejoin_log.allow(std::time::Instant::now())
                                    {
                                        tracing::info!(
                                            "SYNCREJOIN {:?} (peer={} anchor={} applied={} gap={} suppressed_before={})",
                                            t,
                                            pid.0.get(..14).unwrap_or(&pid.0),
                                            anchor_height,
                                            applied_now,
                                            gap,
                                            suppressed
                                        );
                                    }
                                }
                            }
                            let mut sel = sync_peers_for_rx.lock().await;
                            let (served_new, batch) = if receipt.pipelined {
                                (receipt.new_blocks, receipt.received.max(1))
                            } else {
                                (newly_admitted, 32) // SyncConfig::block_batch_size
                            };
                            let quality = sel.record_serve(
                                &pid.0,
                                served_new,
                                highest_admitted,
                                gap,
                                batch,
                                stale_anchor,
                            );
                            // A search that gave up on this peer's answers: ask a
                            // different useful peer next (after the serve credit,
                            // which clears timeout counts).
                            if search_gave_up {
                                sel.record_give_up(&pid.0);
                            }
                            // #155: INFO, not debug. This is the only external
                            // evidence of how the selector is scoring peers, and
                            // having it at `debug!` meant it never appeared under
                            // the `RUST_LOG=info` every node actually runs — a
                            // score-based model whose scores were unobservable.
                            //
                            // Rate is bounded by construction: only non-Material
                            // responses log, so a healthy converged node is silent
                            // and a misbehaving one is loud. That is the ratio we
                            // want in production, not the reverse.
                            if quality != sync_peer::ServeQuality::Material {
                                // #156: anchor and applied tip printed WITH the
                                // verdict. A duplicate whose anchor equals our
                                // applied tip is a different defect from one
                                // whose anchor is behind it — the first means
                                // the server resolved our anchor to nothing
                                // above it, the second means we asked a stale
                                // question. Both look identical without these
                                // two numbers, which is why six runs could not
                                // separate them.
                                tracing::info!(
                                    "SYNCSCORE peer={} {:?} new={} anchor={} applied={} gap={} score={}",
                                    pid.0.get(..14).unwrap_or(&pid.0),
                                    quality,
                                    newly_admitted,
                                    sync_for_rx.last_block_anchor_height(),
                                    applied_now,
                                    gap,
                                    sel.score(&pid.0)
                                );
                            }
                        }
                        // #477: issue on answer. The next window goes out now,
                        // not on the next 2 s tick.
                        let applied_tip = storage_for_handler
                            .blocks
                            .get_applied_tip()
                            .ok()
                            .flatten()
                            .unwrap_or((citrate_consensus::types::Hash::default(), 0));
                        let round = sync_for_rx.pipeline_on_answer(applied_tip).await;
                        if !round.timed_out.is_empty() {
                            let mut sel = sync_peers_for_rx.lock().await;
                            for p in &round.timed_out {
                                sel.record_timeout(&p.0);
                            }
                        }
                    }
                    NetworkMessage::Transactions { transactions } => {
                        // PBA-L1b-007: this node never sends GetTransactions, so
                        // every batch is unsolicited. It used to go straight into
                        // the mempool, skipping the gossip pre-filter. Same
                        // checks as NewTransaction now (basic validity + content
                        // authentication, peer penalized on failure), bounded.
                        const MAX_UNSOLICITED_TXS_PER_BATCH: usize = 256;
                        for tx in transactions.into_iter().take(MAX_UNSOLICITED_TXS_PER_BATCH) {
                            if let Ok(tx) = gossip_for_rx.prevalidate_transaction(tx, &pid).await {
                                let _ = mempool_for_handler
                                    .add_transaction_from(
                                        tx,
                                        TxClass::Standard,
                                        peer_source(&pm_for_rx, &pid).await,
                                    )
                                    .await;
                            }
                        }
                    }
                    // PBA-L1b-005: an unpaid peer inference must never run on
                    // this loop (it stalled every other message; the stall
                    // detector then exits the node). Bounded worker, or drop.
                    NetworkMessage::InferenceRequest { .. } => {
                        let _ = inference_dispatcher.dispatch(pid.clone(), msg.clone());
                    }
                    // AI network messages: route through AINetworkHandler
                    NetworkMessage::ModelAnnounce { .. }
                    | NetworkMessage::InferenceResponse { .. }
                    | NetworkMessage::TrainingJobAnnounce { .. }
                    | NetworkMessage::GradientSubmission { .. }
                    | NetworkMessage::WeightSync { .. }
                    | NetworkMessage::GetModel { .. }
                    | NetworkMessage::ModelData { .. } => {
                        match ai_handler_for_rx.handle_message(&pid, &msg).await {
                            Ok(Some(response)) => {
                                let _ = pm_for_rx
                                    .send_to_peers(std::slice::from_ref(&pid), &response)
                                    .await;
                            }
                            Ok(None) => {} // No response needed
                            Err(e) => {
                                tracing::warn!(
                                    "AI handler error for message from {}: {}",
                                    pid.0,
                                    e
                                );
                            }
                        }
                    }
                    // WP-W.1: Handle checkpoint vote messages for BFT finality
                    NetworkMessage::CheckpointVote {
                        height,
                        block_hash,
                        binding,
                        voter_pubkey,
                        signature,
                    } => {
                        use citrate_consensus::types::{PublicKey, Signature};
                        let voter_bytes: [u8; 32] = match voter_pubkey.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => {
                                tracing::warn!("Invalid voter pubkey length from peer {}", pid.0);
                                continue;
                            }
                        };
                        let sig_bytes: [u8; 64] = match signature.as_slice().try_into() {
                            Ok(b) => b,
                            Err(_) => {
                                tracing::warn!("Invalid signature length from peer {}", pid.0);
                                continue;
                            }
                        };
                        let vote = CheckpointVote {
                            height,
                            block_hash,
                            binding,
                            voter: PublicKey::new(voter_bytes),
                            signature: Signature::new(sig_bytes),
                        };
                        use citrate_consensus::checkpoint_gadget::InboundOutcome;
                        let outcome = finality_gadget_for_net.on_inbound_vote(vote).await;
                        match &outcome {
                            InboundOutcome::Finalized { height, votes, .. } => {
                                tracing::info!(
                                    "Checkpoint quorum reached at height {}, finalizing",
                                    height
                                );
                                tracing::info!(
                                    "Checkpoint finalized at height {} with {} votes",
                                    height,
                                    votes
                                );
                            }
                            InboundOutcome::FinalizeFailed { height, error, .. } => {
                                tracing::info!(
                                    "Checkpoint quorum reached at height {}, finalizing",
                                    height
                                );
                                tracing::warn!(
                                    "Failed to finalize checkpoint at height {}: {}",
                                    height,
                                    error
                                );
                            }
                            InboundOutcome::Accepted { .. } => {
                                tracing::debug!("Checkpoint vote accepted for height {}", height)
                            }
                            InboundOutcome::Buffered => tracing::debug!(
                                "Checkpoint vote for height {} buffered (not yet proposed here)",
                                height
                            ),
                            // Switch ON: a duplicate is the routine echo of a relayed
                            // vote — not worth a warning per peer.
                            InboundOutcome::Rejected(
                                citrate_consensus::CheckpointError::DuplicateVote(_),
                            ) if finality_gadget_for_net.enabled() => tracing::debug!(
                                "Checkpoint vote from peer {} already counted",
                                pid.0
                            ),
                            InboundOutcome::Rejected(e) => tracing::warn!(
                                "Checkpoint vote rejected from peer {}: {}",
                                pid.0,
                                e
                            ),
                        }
                        // §11.5 relay: re-gossip a vote this node accepted for the first
                        // time. Duplicates are rejected above and never relayed, so a
                        // vote crosses each node at most once (no loop). Never `Some`
                        // with the switch OFF.
                        if let Some(relay) = outcome.relay() {
                            finality_driver::broadcast_votes(
                                &pm_for_rx,
                                std::slice::from_ref(relay),
                            )
                            .await;
                        }
                    }
                    // WP-S.3 Stage 1b (spec §11.10): a peer asks for a finalized
                    // checkpoint certificate. Rate-limited per peer and size-bounded
                    // inside `serve`; no answer when compiled off or none in range.
                    NetworkMessage::GetCheckpoint { above, at_or_below } => {
                        if let Some(cs) = &certificate_sync_for_net {
                            if let Some(resp) = cs.serve(&pid.0, above, at_or_below).await {
                                let _ = pm_for_rx
                                    .send_to_peers(std::slice::from_ref(&pid), &resp)
                                    .await;
                            }
                        }
                    }
                    // Stage 1b: only the answer to this node's outstanding request
                    // is used; it is verified (epoch committee, quorum, signatures,
                    // (height, hash) on this node's chain) off the message loop.
                    // dead_branch.rs: the answer to this node's request for a
                    // TooDeep peer's latest certificate (any height above ours)
                    // is judged as evidence and never installed. An answer above
                    // our applied tip cannot be the late-joiner sync's (it asks
                    // at or below the tip).
                    NetworkMessage::CheckpointCertificate {
                        height,
                        block_hash,
                        binding,
                        signatures,
                    } => {
                        let now = std::time::Instant::now();
                        let applied_now = app_for_dead_branch_rx
                            .as_ref()
                            .map(|a| {
                                a.applied_height_handle()
                                    .load(std::sync::atomic::Ordering::SeqCst)
                            })
                            .unwrap_or(u64::MAX);
                        let probe = height > applied_now
                            && dead_branch_for_rx.lock().accept_probe_answer(&pid.0, now);
                        let synced = !probe
                            && match &certificate_sync_for_net {
                                Some(cs) => cs.accept_response(&pid.0).await,
                                None => false,
                            };
                        let probe = probe
                            || (!synced
                                && dead_branch_for_rx.lock().accept_probe_answer(&pid.0, now));
                        if synced {
                            if let Some(cs) = certificate_sync_for_net.clone() {
                                let peer = pid.0.clone();
                                tokio::spawn(async move {
                                    let _ = cs
                                        .process(&peer, height, block_hash, binding, signatures)
                                        .await;
                                });
                            }
                        } else if let (true, Some(app)) = (probe, app_for_dead_branch_rx.clone()) {
                            let gadget = finality_gadget_for_net.clone();
                            let evidence = dead_branch_for_rx.clone();
                            let peer = pid.0.clone();
                            tokio::spawn(async move {
                                let judged = finality_sync::judge_foreign_certificate(
                                    &gadget,
                                    &app,
                                    height,
                                    block_hash,
                                    binding,
                                    &signatures,
                                )
                                .await;
                                tracing::info!(
                                    "DEADBRANCH certificate {} @ {} from {}: {:?}",
                                    block_hash,
                                    height,
                                    peer,
                                    judged
                                );
                                evidence.lock().note_certificate(
                                    &peer,
                                    &judged,
                                    std::time::Instant::now(),
                                );
                            });
                        } else {
                            tracing::debug!(
                                "Checkpoint certificate from peer {} not requested; ignored",
                                pid.0
                            );
                        }
                    }
                    _ => {
                        tracing::debug!("Unhandled message variant from peer {}", pid.0);
                    }
                }
            }
        });

        // WATCHDOG — the P2P message loop is not allowed to die quietly (#146).
        //
        // The task above is the node's ENTIRE inbound network surface: it serves
        // GetBlocks/GetHeaders, admits synced blocks, ingests gossip, and drives
        // the applied tip. Nothing else does any of that. When it stopped, the
        // process kept running and looked healthy from every angle an operator
        // checks — systemd `active (running)`, `NRestarts=0`, peers connected,
        // JSON-RPC answering, the producer still minting blocks, `eth_syncing`
        // reporting a correct gap — while the node had in fact become a black
        // hole that answered no peer and could never sync again.
        //
        // That is exactly what happened to chain 40204: an unguarded subtraction
        // in a sync PROGRESS PERCENTAGE (core/network/src/sync.rs, fixed in this
        // change) panicked this task on the sequencer at 04:31:20 on 2026-07-30,
        // immediately after it produced height 90,467. It was never noticed. The
        // sequencer went on producing ~39,000 more blocks that no node on the
        // network could fetch, three of the four fleet nodes ended up in the same
        // state, and every fresh node — desktop, fleet, explorer — stalled a few
        // hundred blocks past 90,467 with an inbound-only log. Thirty hours of
        // silent, total sync failure from one panic in a log-line calculation.
        //
        // A tokio task panic is caught by the runtime and surfaces only through
        // its JoinHandle, which nobody was holding. Hold it: if this task ever
        // ends — panic or clean return — say so at ERROR and exit non-zero so the
        // supervisor restarts a node that can actually serve. A loud restart loop
        // is a diagnosable failure; a silent zombie is not.
        tokio::spawn(async move {
            let reason = match net_rx_task.await {
                Err(e) if e.is_panic() => format!("PANICKED ({})", e),
                Err(e) => format!("was cancelled ({})", e),
                // The loop only returns when `in_rx` closes. The single sender
                // lives in `PeerManager.incoming` (set once above, held for the
                // process lifetime), so this cannot fire on peer churn — losing
                // every peer leaves the channel open and the loop parked. It
                // means the peer manager itself is gone: no P2P either way.
                Ok(()) => "exited (inbound channel closed)".to_string(),
            };
            tracing::error!(
                "FATAL: the P2P message handler {} — this node can no longer serve \
                 peers, admit synced blocks, or advance its applied tip. Exiting so \
                 the supervisor restarts it rather than running on as a node that \
                 looks healthy and syncs nothing.",
                reason
            );
            // Flush before the exit: this line is the only evidence an operator
            // will have, and the wedge it reports is invisible from outside.
            std::process::exit(1);
        });

        // STALL DETECTOR — the watchdog above catches a message loop that ENDS.
        // #149 was a loop that never ended and never ran again, which that
        // watchdog is structurally blind to: no panic, no task exit, nothing to
        // await. The fleet sat in that state for hours looking perfectly healthy.
        //
        // The discriminator is "traffic is arriving but nothing is being taken off
        // the channel". An idle node advances neither counter and must not be
        // killed, so idleness alone proves nothing — the signal has to be inbound
        // pressure with zero progress. `inbound_drops` only rises when the channel
        // is FULL, which means the loop is provably behind, so the pair
        // (drops rising, processed frozen) is unambiguous.
        tokio::spawn(async move {
            const CHECK_EVERY: std::time::Duration = std::time::Duration::from_secs(30);
            // Two consecutive stalled samples before acting: one sample can
            // straddle a legitimately long handler (a big batch admit), and
            // killing a node mid-catch-up would be its own outage.
            const STALLED_SAMPLES_BEFORE_FATAL: u32 = 2;
            let mut last_processed = 0u64;
            let mut last_drops = 0u64;
            let mut stalled_samples = 0u32;
            // #310: Delay — every sample covers a full CHECK_EVERY window, so
            // a late tick is never followed by a second sample over ~0 s.
            let mut interval = timing::sampling_interval(CHECK_EVERY);
            loop {
                interval.tick().await;
                let processed = msgs_processed.load(std::sync::atomic::Ordering::Relaxed);
                let drops = pm_for_stall.inbound_drops();
                metrics::record_inbound_drops(&pm_for_stall.inbound_drops_by_kind());
                // Serving-lane drops: reported, but not a stall signal (the
                // consensus loop is not behind when history serving is).
                metrics::record_serve_drops(&pm_for_stall.serve_drops_by_kind());
                let shed_this_window = drops.saturating_sub(last_drops);
                let starved = shed_this_window > 0 && processed == last_processed;
                last_processed = processed;
                last_drops = drops;
                if !starved {
                    stalled_samples = 0;
                    continue;
                }
                stalled_samples = stalled_samples.saturating_add(1);
                tracing::warn!(
                    "P2P message loop appears stalled: {} inbound messages shed since the last \
                     check while the loop processed none (sample {}/{})",
                    shed_this_window,
                    stalled_samples,
                    STALLED_SAMPLES_BEFORE_FATAL
                );
                if stalled_samples >= STALLED_SAMPLES_BEFORE_FATAL {
                    tracing::error!(
                        "FATAL: the P2P message handler is STALLED — inbound messages are arriving \
                         and being dropped while the loop has processed none for {:?}. This node \
                         cannot serve peers or advance its applied tip. Exiting so the supervisor \
                         restarts it rather than running on as a node that looks healthy and \
                         syncs nothing.",
                        CHECK_EVERY.saturating_mul(STALLED_SAMPLES_BEFORE_FATAL)
                    );
                    std::process::exit(1);
                }
            }
        });

        // (legacy direct socket bootstrap removed; handled by NetworkTransport)
    }

    // Create unified economics manager for RPC and mining
    let economics_config = UnifiedEconomicsConfig::default();
    let mut economics_manager_temp = UnifiedEconomicsManager::new(economics_config);

    // Register initial stakeholders
    let coinbase_bytes = hex::decode(&config.mining.coinbase).unwrap_or_else(|_| vec![0; 20]);
    let mut coinbase = [0u8; 32];
    for (dst, src) in coinbase.iter_mut().zip(coinbase_bytes.iter()) {
        *dst = *src;
    }
    let validator_address =
        citrate_execution::types::Address(coinbase[0..20].try_into().unwrap_or([0; 20]));
    let _ =
        economics_manager_temp.register_stakeholder(validator_address, StakeholderType::Validator);

    let economics_manager = Arc::new(economics_manager_temp);

    // WP-I.3: Create pause_flag shared between RPC server and block producer.
    // When citrate_emergencyPause is called via RPC, the producer sees the
    // flag and stops producing blocks.
    let pause_flag = Arc::new(AtomicBool::new(false));

    // VERIFY-255-F2-M1: shared handle to the producer F2 catch-up human-in-command override.
    // Hoisted here (like `pause_flag`) so the same Arc reaches BOTH the RPC server (which
    // registers the loopback-only, operator-authenticated `citrate_producerCatchupResume`)
    // and the producer gate (`with_catchup_override`, below). The RPC server is built before
    // the gate, so the flag must exist first.
    let catchup_override = Arc::new(AtomicBool::new(false));

    // Start RPC server if enabled
    let rpc_handle = if config.rpc.enabled {
        info!("Starting RPC server on {}", config.rpc.listen_addr);

        // WP-I.2: Read operator token from env for privileged RPC gating
        let operator_token = std::env::var("CITRATE_OPERATOR_TOKEN")
            .ok()
            .filter(|t| !t.is_empty());

        // Sprint 03: API key gating — CLI flag > config file > env var
        let api_key = config.rpc.api_key.clone().or_else(|| {
            std::env::var("CITRATE_API_KEY")
                .ok()
                .filter(|k| !k.is_empty())
        });
        if api_key.is_some() {
            info!("RPC API key authentication enabled");
        }

        // WP-K.4: Detect if RPC is bound to a public (non-loopback) interface
        let is_public_bind = !config.rpc.listen_addr.ip().is_loopback();
        if is_public_bind && operator_token.is_none() {
            warn!("RPC bound to public interface ({}) without CITRATE_OPERATOR_TOKEN — operator methods disabled", config.rpc.listen_addr);
        }

        let rpc_config = RpcConfig {
            listen_addr: config.rpc.listen_addr,
            max_connections: 100,
            // WP-X.1: Propagate CORS config instead of hardcoding wildcard
            cors_origins: config.rpc.cors_origins.clone(),
            // CHAIN-B-D002: 4 sync workers were trivially saturated by ~4
            // concurrent slow eth_call requests (documented PIL-49 outage);
            // the RpcConfig::default() is 16. Match it so a handful of slow
            // calls cannot silence the accept queue. The per-call gas cap +
            // wall-clock timeout in eth_rpc bound each call's cost as well.
            threads: 16,
            // C-02: Only allow eth_sendTransaction in devnet/dev mode
            allow_eth_send_transaction: config.rpc.allow_eth_send_transaction,
            // PBA-L1a-023: Host allowlist (DNS-rebinding defence).
            allowed_hosts: config.rpc.allowed_hosts.clone(),
            // chain#425: operator opt-out for pinned recent state tags (0 = strict).
            serve_recent_state_tags: config.rpc.serve_recent_state_tags,
            rate_limit: citrate_api::rate_limit::RateLimitConfig {
                operator_token,
                api_key,
                is_public_bind, // WP-K.4: fail-closed on public interface
                // PBA-L1a-008: per-client buckets behind a loopback proxy
                // (startup_guards refuses this on a public bind).
                trusted_proxies: config.rpc.trusted_proxies.clone(),
                ..Default::default()
            },
        };

        let rpc_server = RpcServer::with_economics_and_pause(
            rpc_config,
            storage.clone(),
            mempool.clone(),
            peer_manager.clone(),
            executor.clone(),
            config.chain.chain_id,
            Some(economics_manager.clone()),
            Some(pause_flag.clone()),
            // forward-sync liveness: let eth_syncing report highestBlock from the
            // sync driver's max-seen height (truthful "stalled" vs "synced").
            Some(max_seen_height.clone()),
            // VERIFY-255-F2-M1: the catch-up override handle. Only wired into a
            // loopback-bound RPC (the server refuses to register it on a public bind).
            Some(catchup_override.clone()),
            // Stage 0 checkpoint finality: back the `finalized`/`safe` RPC tags with
            // the same `finalized_height` handle the canonical applicator exposes and
            // the 5 s finality poll keeps current. None (no applicator) => tags resolve
            // to genesis (block 0), never error.
            // WP-S.3 Stage 1c: only in Enforced mode (voting + enforcement pins
            // ON) do the tags read the VERIFIED finalized (height, hash) pairs,
            // resolved by the certified block's hash, never a sibling through the
            // height index (`FloorVerifier::rpc_finalized_handle`); Legacy and Observed keep
            // the unchanged applicator handle, which neither raises.
            finality_rpc_handle.clone(),
            // UI truth contract §9: the identity this process computed at start-up.
            // Version/git from the build stamp (node/build.rs), the consensus
            // fingerprint from ConsensusManifest (after the PBA + agent-fork heights
            // were published), the activation fingerprint from the resolved PBA
            // activation, and the GhostDAG params the shared GhostDag runs with.
            Some({
                // The same manifest the boot log printed (for_node, bound to this genesis).
                let manifest = node_manifest.clone().unwrap_or_else(|| {
                    consensus_manifest::ConsensusManifest::for_node(
                        config.chain.genesis_profile.as_deref(),
                        running_genesis.as_ref(),
                    )
                });
                citrate_api::NodeIdentity {
                    version: manifest.version.to_string(),
                    git_sha: manifest.git_sha.to_string(),
                    git_dirty: manifest.git_dirty,
                    activation_fingerprint: pba_activation.fingerprint(&manifest.fingerprint),
                    consensus_fingerprint: manifest.fingerprint,
                    ghostdag_params: Some(shared_ghostdag.params().clone()),
                }
            }),
        )
        // ADR CV-8 / spec 06 §5.5: the real checkpoint state, for the explorer.
        .with_finality_status(finality_status.clone());

        // PIL-12: spawn the Ethereum-compatible subscription server next
        // to the RPC server. Until this commit, main.rs constructed
        // `RpcServer` directly via `RpcServer::with_economics_and_pause`
        // and called `.spawn()` — which only binds the HTTP RPC socket.
        // Nothing ever bound `config.rpc.ws_addr`, so `wss://rpc.citrate.ai`
        // returned HTTP 405 because Caddy proxied the upgrade to the
        // HTTP JSON-RPC port instead of a real WS endpoint. Spec — and
        // `node/config/testnet-beta.toml` — both say WS lives on `:8546`.
        //
        // We use `EthSubscriptionServer` rather than `WebSocketServer`
        // because the partner expectation is standard Ethereum
        // `eth_subscribe('newHeads' | 'logs' | 'newPendingTransactions' |
        // 'syncing')` — i.e. the same JSON-RPC envelope as HTTP RPC,
        // not citrate-specific `Subscribe { id, subscription: SubscriptionType }`
        // messages (which the older WebSocketServer speaks for AI streaming).
        // `EthSubscriptionServer` exposes the standard subscriptions plus
        // a broadcast channel that the block producer hooks into via
        // `new_heads_sender()` so newly-produced blocks push to all
        // subscribers in real time.
        let ws_addr = config.rpc.ws_addr;
        let eth_subs = std::sync::Arc::new(EthSubscriptionServer::new(
            ws_addr,
            storage.clone(),
            mempool.clone(),
        ));
        // Save the new-heads broadcast sender so the producer (started
        // below) can wire blocks into the subscription feed via
        // `BlockProducer::with_new_heads_sender`. PIL-12 follow-up wires
        // this; today's commit only binds the port so the 405 stops.
        let _new_heads_sender = eth_subs.new_heads_sender();
        let eth_subs_for_spawn = eth_subs.clone();
        let ws_handle = tokio::spawn(async move {
            info!(
                "Starting Ethereum subscription WebSocket server on {}",
                ws_addr
            );
            if let Err(e) = eth_subs_for_spawn.start().await {
                error!("Ethereum subscription server error: {}", e);
            }
        });

        Some(tokio::spawn(async move {
            match rpc_server.spawn() {
                Ok((close_handle, join_handle)) => {
                    info!("RPC server started");
                    // Keep server alive until SIGINT or SIGTERM (CORE-053).
                    shutdown::shutdown_signal().await.ok();
                    // Close the server and join its OS thread, both on a
                    // blocking thread: `close` drops the server's own tokio
                    // runtime, which panics inside an async context ("Cannot
                    // drop a runtime in a context where blocking is not
                    // allowed"; G4 2026-11-11, every SIGTERM shutdown).
                    tokio::task::spawn_blocking(move || {
                        close_handle.close();
                        let _ = join_handle.join();
                    })
                    .await
                    .ok();
                    // PIL-12: shut the WS task down with the rest of the
                    // RPC stack on Ctrl-C so the integration tests don't
                    // leave a dangling :8546 listener on dev boxes.
                    ws_handle.abort();
                }
                Err(e) => {
                    error!("Failed to start RPC server: {}", e);
                    ws_handle.abort();
                }
            }
        }))
    } else {
        None
    };

    // Start block producer if mining is enabled and coinbase is configured
    let coinbase_str = config.mining.coinbase.trim_start_matches("0x");
    let coinbase_is_valid = !coinbase_str.is_empty()
        && coinbase_str != "0000000000000000000000000000000000000000"
        && hex::decode(coinbase_str)
            .map(|b| b.iter().any(|&x| x != 0))
            .unwrap_or(false);

    // WP-11 (corrected): mint/load the proposer key whenever this node has a
    // coinbase, REGARDLESS of whether mining is currently enabled.
    //
    // The first cut of WP-11 did this inside the `mining.enabled` branch below,
    // which is wrong: `proposer.key` is the node's CONSENSUS IDENTITY, not a
    // mining artifact. A node cannot be REGISTERED as a validator without one,
    // and the reroll ceremony reads this file off every node before registering.
    // With it gated on mining, the three non-mining boot nodes never minted a key
    // and P2 could not register them — caught by the ceremony's own gate:
    //   `scp: /home/citrate/.citrate/proposer.key: No such file or directory`
    //
    // Minting it unconditionally also means a node can be registered now and
    // start producing later (flip `mining.enabled`, restart) WITHOUT
    // re-registering — its identity is stable across that change. Since pubkeys
    // are permanently single-use on-chain (`pubkeyEverRegistered`), an identity
    // that changed when mining was toggled would burn a registration every time.
    let proposer_signing_key = if coinbase_is_valid {
        let proposer_key_path = config.storage.data_dir.join("proposer.key");
        Some(load_or_generate_proposer_key(&proposer_key_path)?)
    } else {
        None
    };

    // WP-S.3 Stage 1a (spec D-4): the checkpoint vote signer is THIS consensus
    // identity — the `proposer.key` loaded above, whose pubkey is the one registered
    // in `ValidatorRegistry` and therefore the one `activeSet()` (the committee
    // source) lists. No other key source exists or is introduced. A node without a
    // coinbase has no consensus identity: it still proposes + aggregates, never signs.
    // Spawned only when the compiled switch is ON for this chain.
    if finality_voting_on {
        match &canonical_applicator {
            Some(app) => {
                if validator_selector.is_none() {
                    warn!(
                        "checkpoint finality: producer path ON but no ValidatorRegistry is \
                         configured — no committee can be derived, nothing will be proposed"
                    );
                }
                finality_driver::spawn(
                    finality_gadget.clone(),
                    app.clone(),
                    storage.clone(),
                    peer_manager.clone(),
                    proposer_signing_key.clone(),
                    finality_status.clone(),
                    finality_floor::FloorMode::for_genesis(
                        config.chain.chain_id,
                        &checkpoint_manager.config().genesis_hash,
                    ),
                );
                // Stage 1b: fetch finalized certificates from peers so a node that
                // joined late or restarted behind gets its floor without waiting
                // to take part in a live quorum.
                if let Some(cs) = &certificate_sync {
                    finality_sync::spawn_requester(cs.clone(), peer_manager.clone());
                }
            }
            None => warn!(
                "checkpoint finality: producer path ON but execute-on-receive is disabled — \
                 no canonical applied chain to bury checkpoints on; not started"
            ),
        }
    }

    // Owner round 7 item 8: on a TOK1B genesis the coinbase must be a code account (its own
    // PQAccount); a codeless coinbase's reward burns (chain#634), so refuse to produce.
    // Data source: the coinbase's code hash in the hydrated state (Executor::get_code_hash).
    {
        let cb20: Option<[u8; 20]> = if coinbase_is_valid {
            hex::decode(coinbase_str)
                .ok()
                .and_then(|b| <[u8; 20]>::try_from(b.as_slice()).ok())
        } else {
            None
        };
        let code_hash = cb20
            .map(|a| {
                *executor
                    .get_code_hash(&citrate_execution::types::Address(a))
                    .as_bytes()
            })
            .unwrap_or([0u8; 32]);
        tok1b_genesis::tok1b_coinbase_guard(
            citrate_consensus::tok1b_hardening::active(),
            config.mining.enabled,
            cb20,
            code_hash,
        )?;
        // A rehearsal producer's coinbase is one of the book's producer PQAccounts.
        if let (true, Some(cb), Some(b)) = (
            config.mining.enabled,
            cb20,
            tok1b_genesis::built_for(config.chain.chain_id),
        ) {
            tok1b_genesis::check_coinbase_in_book(&b.book_pq_accounts, cb)?;
        }
    }
    if config.mining.enabled && coinbase_is_valid {
        info!("Starting block producer...");

        // Parse coinbase address
        let coinbase_bytes = hex::decode(coinbase_str).unwrap_or_else(|_| vec![0; 20]);
        let mut coinbase = [0u8; 32];
        for (dst, src) in coinbase.iter_mut().zip(coinbase_bytes.iter()) {
            *dst = *src;
        }

        // WP-11: the block-signing key is a PERSISTED SECRET, not a derivation.
        //
        // It used to be `Sha3_256(domain ‖ coinbase)`. The coinbase is public
        // (recoverable on-chain via `validatorInfo(pubkey).staker`, which
        // consensus forces to equal it), so that made every validator's signing
        // PRIVATE key computable by anyone — and `submitEquivocation` is
        // permissionless, so anyone could forge a double-sign and Byzantine-slash
        // any validator for 100% of its stake. See
        // `citrate_consensus::crypto::generate_block_signing_key`.
        //
        // The registered pubkey now comes FROM this file rather than from the
        // coinbase, so the ceremony reads the same file (`--node
        // <coinbase>=<STAKER_ENV>=<proposer_key_file>`) instead of re-deriving.
        // Minted above, unconditionally on a valid coinbase. Safe to expect:
        // this branch requires `coinbase_is_valid`, which is the same condition.
        let signing_key = proposer_signing_key
            .clone()
            .ok_or_else(|| anyhow::anyhow!("proposer key missing despite a valid coinbase"))?;
        info!(
            "Block signing key: proposer_pubkey={}",
            hex::encode(signing_key.verifying_key().to_bytes())
        );

        // Always use peer manager if we have one (network is already setup above)
        let producer_peer_manager = Some(peer_manager.clone());

        // Treasury percentage from governance
        let mut _treasury_percentage = 10u8;
        if let Some(bytes) = executor
            .state_db()
            .get_storage(&governance_addr, b"PARAM:treasury_percentage")
        {
            if let Some(&first) = bytes.first() {
                _treasury_percentage = first;
            }
        }

        // WP-K.2: Use shared DAG components so the producer and network handler
        // operate on the same DAG for consistent fork-choice.
        let mut producer_instance = BlockProducer::with_shared_dag(
            storage.clone(),
            executor.clone(),
            mempool.clone(),
            producer_peer_manager,
            citrate_consensus::PublicKey::new(coinbase),
            signing_key,
            config.mining.target_block_time,
            economics_manager,
            shared_dag_store.clone(),
            shared_ghostdag.clone(),
        )
        .await;

        // VALIDATOR-S1 (v5): when the ValidatorRegistry is configured, enable BOTH the
        // EquivocationVote signing and the epoch snapshot-sync (rebuilds the shared selector
        // — the same Arc the DAG store admits against — from the registry at each S(E)).
        // OFF by default; activates on CITRATE_VALIDATOR_REGISTRY + _ACTIVATION_HEIGHT.
        if let (Some((registry, activation_height)), Some(sel)) =
            (&validator_registry, &validator_selector)
        {
            producer_instance = producer_instance
                .with_equivocation_vote_config(producer::EquivocationVoteConfig {
                    chain_id: config.chain.chain_id,
                    registry: *registry,
                    activation_height: *activation_height,
                })
                .with_registry_sync(Arc::new(registry_sync::RegistrySync::new(
                    executor.clone(),
                    sel.clone(),
                    *registry,
                    *activation_height,
                    storage.clone(),
                )));
            info!(
                "VALIDATOR-S1: stake-gated membership ENABLED (registry 0x{}, activation height {})",
                hex::encode(registry),
                activation_height
            );
        }

        // EXECUTE-ON-RECEIVE (reroll addendum): seal version-2 headers that commit the
        // coinbase, making state_root reproducible by receivers. Feature-flagged
        // (CITRATE_BLOCK_V2=1) so it activates at the reroll; default off keeps v1 headers.
        // Uses the SINGLE parsed `execute_on_receive_enabled` (parsed once above) so the
        // producer's v2-header emission can NEVER diverge from the receive-path applier's
        // enablement — a split parse could seal v2 blocks with no applier, or vice-versa.
        if execute_on_receive_enabled {
            producer_instance = producer_instance.with_v2_headers(true);
            info!(
                "EXECUTE-ON-RECEIVE: sealing version-2 headers (coinbase committed in block hash)"
            );
        }

        // EXECUTE-ON-RECEIVE (step 2): share the applied-tip lock so the producer's
        // execute→persist never races the receive-path applier, and each sealed block
        // advances the applied tip. Present iff execute-on-receive (v2) is enabled.
        if let Some(app) = &canonical_applicator {
            // RC-6: and advance the applied tip to fork choice's head under that lock
            // before each build (the drain task may be one pass behind).
            producer_instance = producer_instance.with_applicator(app.clone());
            // #126 (producer catch-up gate): refuse to seal while this node is rebuilding
            // its applied state from genesis or has not yet hydrated its DAG after a
            // restart, so a lagging/replaying node never forks the fleet by sealing on a
            // stale (but self-consistent) applied tip.
            producer_instance = producer_instance.with_produce_catchup_gate(app);
            // F2 (network-height catch-up): also refuse to seal while this node is BEHIND
            // its peers — measured only from validly-signed, chain-descending peer heads
            // (`attested_network_head`), never a self-reported Hello height / sync target.
            producer_instance = producer_instance.with_network_height_gate(&attested_network_head);
            // Refuse to seal until initial sync since start has completed (set by the
            // sync tick; see `sync_recovery::initial_sync_complete`).
            producer_instance = producer_instance.with_initial_sync_gate(initial_sync_done.clone());
            // VERIFY-255-F2-M1: share the catch-up override with the gate so the loopback
            // admin RPC (`citrate_producerCatchupResume`) can resume a latched producer. The
            // gate consumes it (auto-clears) on the next resume.
            producer_instance = producer_instance.with_catchup_override(catchup_override.clone());
        }

        // WP-I.3: Share the same pause_flag between RPC server and producer
        // so citrate_emergencyPause actually halts block production.
        producer_instance.set_pause_flag(pause_flag.clone());
        let producer = Arc::new(producer_instance);

        tokio::spawn(async move {
            producer.start().await;
        });

        info!("Block producer started");
    } else if config.mining.enabled && !coinbase_is_valid {
        warn!(
            "Block production DISABLED: no valid coinbase address configured. \
             Set --coinbase <0x...> or mining.coinbase in config file to earn SALT rewards."
        );
    }

    // Wait for shutdown signal: SIGINT or SIGTERM (systemd stop), CORE-053.
    let signal = shutdown::shutdown_signal().await?;
    info!("Shutting down ({signal})...");

    // Wait for the RPC task to close its server (it waits on the same signal),
    // bounded so a stuck server cannot hold the process; then abort it.
    if let Some(mut handle) = rpc_handle {
        if tokio::time::timeout(std::time::Duration::from_secs(10), &mut handle)
            .await
            .is_err()
        {
            warn!("RPC server did not close within 10 s of the shutdown signal; aborting it");
            handle.abort();
        }
    }

    Ok(())
}

/// The one start-up line the devnet judge greps (fed#535): the slot length
/// consensus runs with, the configured `[mining] target_block_time`, the
/// production period that becomes on the slot grid (this producer seals every
/// `production_period_secs`; a cadence, not a consensus value), and the
/// chain-params fingerprint (SHA-256 of `GenesisChainParams::render()` for a
/// genesis that compiles chain params, `none` otherwise). Stable `key=value`
/// fields after a fixed tag.
fn slot_config_line(target_block_time: u64, params_render: Option<&str>) -> String {
    use sha2::Digest;
    let fp = match params_render {
        Some(r) => format!("0x{}", hex::encode(sha2::Sha256::digest(r.as_bytes()))),
        None => "none".to_string(),
    };
    format!(
        "SLOT_CONFIG slot_secs={} target_block_time={} production_period_secs={} chain_params_fp={}",
        citrate_consensus::slots::SLOT_DURATION_SECS,
        target_block_time,
        crate::timing::production_period_secs(target_block_time),
        fp
    )
}

#[cfg(test)]
mod slot_config_line_tests {
    use super::slot_config_line;

    /// fed#535: one stable, greppable line; the fingerprint follows the
    /// parameters; main logs it at start-up.
    #[test]
    fn the_slot_config_line_is_stable_and_logged_at_startup() {
        let r = citrate_consensus::genesis_params::R1007_CHAIN_PARAMS.render();
        let line = slot_config_line(1, Some(&r));
        assert!(
            line.starts_with(
                "SLOT_CONFIG slot_secs=1 target_block_time=1 production_period_secs=1 \
                 chain_params_fp=0x"
            ),
            "{line}"
        );
        assert_eq!(line, slot_config_line(1, Some(&r)), "stable");
        assert_eq!(line.split_whitespace().count(), 5, "{line}");
        assert_ne!(
            line,
            slot_config_line(1, Some("other")),
            "moves with the parameters"
        );
        assert_eq!(
            slot_config_line(2, None),
            "SLOT_CONFIG slot_secs=1 target_block_time=2 production_period_secs=2 chain_params_fp=none"
        );
        // The producer seals every ceil(target_block_time / slot) slots on the
        // slot grid (timing::production_period_secs): the slot is consensus,
        // target_block_time only this producer's cadence on it.
        assert!(slot_config_line(3, None).contains(" production_period_secs=3 "));
        assert!(slot_config_line(0, None).contains(" production_period_secs=1 "));
        assert!(include_str!("main.rs")
            .contains("info!(\n        \"{}\",\n        slot_config_line(\n            config.mining.target_block_time,"));
    }
}

/// The `clear-disqualified` command's store step: every root mark in the DAG
/// metadata of `storage` (spec 06 §3.10).
fn clear_disqualified_marks(storage: &StorageManager) -> anyhow::Result<usize> {
    let kv = Arc::new(persistent_dag::RocksDbKvStore::new(storage.db.clone()));
    let dag = DagStore::persistent_with_strict_vrf(kv, false)
        .map_err(|e| anyhow::anyhow!("open the DAG store: {e}"))?;
    dag.clear_disqualified_marks()
        .map_err(|e| anyhow::anyhow!("clear the disqualified marks: {e}"))
}

#[cfg(test)]
mod clear_disqualified_tests {
    use super::*;

    /// fed#533 (4): the operator command removes every root mark from a
    /// node's store, and the CLI parses it.
    #[test]
    fn clear_disqualified_removes_the_marks_of_a_node_store() {
        let dir = tempfile::tempdir().expect("dir");
        let storage = StorageManager::new(dir.path(), PruningConfig::default()).expect("storage");
        {
            let kv = Arc::new(persistent_dag::RocksDbKvStore::new(storage.db.clone()));
            let dag = DagStore::persistent_with_strict_vrf(kv, false).expect("dag");
            dag.mark_disqualified_root(&citrate_consensus::types::Hash::new([7; 32]));
            dag.mark_disqualified_root(&citrate_consensus::types::Hash::new([8; 32]));
            assert_eq!(dag.stored_disqualified_roots(), 2);
        }
        assert_eq!(clear_disqualified_marks(&storage).expect("clear"), 2);
        assert_eq!(clear_disqualified_marks(&storage).expect("again"), 0);
        let cli = Cli::try_parse_from(["citrate", "--data-dir", "/tmp/x", "clear-disqualified"])
            .expect("parses");
        assert!(matches!(cli.command, Some(Commands::ClearDisqualified)));
    }
}

/// The storage records a node restarted at applied tip `tip_height` loads into
/// memory. From the storage-root hardening height (`activation`; the next block
/// the node executes is `tip_height + 1`) every persisted record is restored
/// byte for byte. Below it the legacy view is kept, so a restarted node rebuilds
/// exactly the state it rebuilt before the fork existed.
fn boot_storage_view(
    records: Vec<citrate_storage::state::StorageRecord>,
    activation: Option<u64>,
    tip_height: u64,
) -> Vec<citrate_storage::state::StorageRecord> {
    if citrate_execution::storage_root_hardening::active_at(
        activation,
        tip_height.saturating_add(1),
    ) {
        records
    } else {
        citrate_storage::state::legacy_hydration_view(records)
    }
}

#[cfg(test)]
mod boot_storage_view_tests {
    use super::boot_storage_view;
    use citrate_execution::types::Address;
    use citrate_storage::state::StorageBytes;

    fn records() -> Vec<citrate_storage::state::StorageRecord> {
        let gov = {
            let mut a = [0u8; 20];
            a[18] = 0x10;
            a[19] = 0x03;
            Address(a)
        };
        vec![
            (
                (gov, StorageBytes(b"ADMIN".to_vec())),
                StorageBytes(vec![0xA1; 20]),
            ),
            (
                (Address([0xEE; 20]), StorageBytes(vec![1; 32])),
                StorageBytes(b"v1".to_vec()),
            ),
        ]
    }

    #[test]
    fn unscheduled_chain_keeps_the_legacy_view() {
        let got = boot_storage_view(records(), None, 1_000_000);
        assert_eq!(
            got.len(),
            1,
            "only the 52-byte key is in the legacy view, as before the activation"
        );
        assert_eq!(
            got[0].1,
            StorageBytes(vec![0u8; 32]),
            "short value padded, as before"
        );
    }

    #[test]
    fn new_genesis_hydrates_every_record_from_the_first_restart() {
        assert_eq!(boot_storage_view(records(), Some(0), 0), records());
        assert_eq!(boot_storage_view(records(), Some(0), 77), records());
    }

    #[test]
    fn scheduled_height_switches_when_the_next_block_is_hardened() {
        assert_eq!(boot_storage_view(records(), Some(100), 98).len(), 1);
        assert_eq!(boot_storage_view(records(), Some(100), 99), records());
        assert_eq!(boot_storage_view(records(), Some(100), 150), records());
    }
}

#[allow(dead_code)]
fn load_or_create_peer_id(
    data_dir: &std::path::Path,
) -> anyhow::Result<citrate_network::peer::PeerId> {
    use std::fs;
    use std::io::Write;
    let path = data_dir.join("peer.id");
    if let Ok(s) = fs::read_to_string(&path) {
        let id = s.trim().to_string();
        if !id.is_empty() {
            return Ok(citrate_network::peer::PeerId::new(id));
        }
    }
    let id = format!("peer_{}", rand::random::<u64>());
    if let Some(parent) = path.parent() {
        let _ = fs::create_dir_all(parent);
    }
    let mut f = fs::File::create(&path)?;
    writeln!(f, "{}", id)?;
    Ok(citrate_network::peer::PeerId::new(id))
}

// Bootnode parsing + DNS resolution now lives in the shared
// `citrate_network::resolve_bootnode` so the node daemon, discovery, and the
// embedded-node GUIs all handle hostname bootnodes identically.

/// SECREM-01 CFG-1: Load the persistent Noise P2P identity from
/// `noise_key_path`, or generate and persist a new one.
///
/// Security properties:
/// - New key files are written with `0600` permissions (owner read/write
///   only) via `write_secret_file_0600`, never the umask default.
/// - An existing key file with group/other permission bits set is
///   tightened to `0600` on load, with a warning logged.
/// - The serialized key bytes (read buffer on load, `to_bytes()` copy on
///   generate) are held in `zeroize::Zeroizing<Vec<u8>>` and wiped when
///   this function returns. Ownership of the raw private key leaves our
///   control at `NoiseKeypair` construction: `citrate_network::NoiseKeypair`
///   stores `private: Vec<u8>` and must live for the process lifetime
///   inside `NetworkTransport` (handed off via `.with_noise()`) to perform
///   Noise_XX handshakes, so it cannot be zeroized here.
/// - Encrypt-at-rest for `noise.key` is OUT OF SCOPE for this pass and is
///   a tracked SECREM-01 follow-up — it requires a key-wrapping decision
///   (OS keychain vs. operator passphrase vs. KMS).
fn load_or_generate_noise_keypair(
    noise_key_path: &std::path::Path,
) -> anyhow::Result<citrate_network::NoiseKeypair> {
    use zeroize::Zeroizing;

    if noise_key_path.exists() {
        // SECREM-01 CFG-1 (a): tighten loose permissions on an existing key.
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(noise_key_path)
                .map_err(|e| anyhow::anyhow!("Failed to stat noise key: {}", e))?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                warn!(
                    "Noise key file {:?} had permissions {:o}; tightening to 0600 (SECREM-01 CFG-1)",
                    noise_key_path, mode
                );
                std::fs::set_permissions(noise_key_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| anyhow::anyhow!("Failed to chmod noise key to 0600: {}", e))?;
            }
        }
        let key_bytes = Zeroizing::new(
            std::fs::read(noise_key_path)
                .map_err(|e| anyhow::anyhow!("Failed to read noise key: {}", e))?,
        );
        citrate_network::NoiseKeypair::from_bytes(&key_bytes)
            .map_err(|e| anyhow::anyhow!("Failed to parse noise key: {}", e))
    } else {
        let kp = citrate_network::NoiseKeypair::generate()
            .map_err(|e| anyhow::anyhow!("Failed to generate noise key: {}", e))?;
        let key_bytes = Zeroizing::new(kp.to_bytes());
        write_secret_file_0600(noise_key_path, &key_bytes)?;
        info!(
            "Generated new persistent Noise identity at {:?}",
            noise_key_path
        );
        Ok(kp)
    }
}

/// WP-11: load this node's persistent ed25519 block-signing (proposer) key from
/// `proposer_key_path`, or mint and persist a new one.
///
/// Deliberately mirrors [`load_or_generate_noise_keypair`] — 0600 on create,
/// loose permissions tightened with a warning on load, seed bytes held in
/// `Zeroizing` — because this key is now a REAL secret. It used to be derived
/// from the public coinbase, which meant anyone could reconstruct it and
/// Byzantine-slash the validator via the permissionless `submitEquivocation`.
/// The entire point of this function is that the key can no longer be recomputed
/// from public data, so it must be generated once and kept.
///
/// PRESERVE ACROSS WIPES: like `noise.key`, this file IS the node's registered
/// consensus identity. Deleting it mints a new pubkey that is not in the active
/// set, and the node silently stops being able to propose until it re-registers.
fn load_or_generate_proposer_key(
    proposer_key_path: &std::path::Path,
) -> anyhow::Result<citrate_consensus::crypto::Ed25519SigningKey> {
    use zeroize::{Zeroize as _, Zeroizing};

    if proposer_key_path.exists() {
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            let metadata = std::fs::metadata(proposer_key_path)
                .map_err(|e| anyhow::anyhow!("Failed to stat proposer key: {}", e))?;
            let mode = metadata.permissions().mode() & 0o777;
            if mode & 0o077 != 0 {
                warn!(
                    "Proposer key file {:?} had permissions {:o}; tightening to 0600 (WP-11)",
                    proposer_key_path, mode
                );
                std::fs::set_permissions(proposer_key_path, std::fs::Permissions::from_mode(0o600))
                    .map_err(|e| anyhow::anyhow!("Failed to chmod proposer key to 0600: {}", e))?;
            }
        }
        let seed_bytes = Zeroizing::new(
            std::fs::read(proposer_key_path)
                .map_err(|e| anyhow::anyhow!("Failed to read proposer key: {}", e))?,
        );
        if seed_bytes.len() != 32 {
            // Fail closed: a wrong-length file means we do not know what identity
            // this node has. Signing blocks with a key of unknown provenance is
            // worse than refusing to start.
            return Err(anyhow::anyhow!(
                "Proposer key {:?} is {} bytes, expected a 32-byte ed25519 seed",
                proposer_key_path,
                seed_bytes.len()
            ));
        }
        let mut seed = [0u8; 32];
        seed.copy_from_slice(&seed_bytes);
        let key = citrate_consensus::crypto::block_signing_key_from_seed(&seed);
        seed.zeroize();
        info!(
            "Loaded persistent proposer identity from {:?} (pubkey {})",
            proposer_key_path,
            hex::encode(key.verifying_key().to_bytes())
        );
        Ok(key)
    } else {
        let key = citrate_consensus::crypto::generate_block_signing_key();
        let seed_bytes = Zeroizing::new(key.to_bytes().to_vec());
        write_secret_file_0600(proposer_key_path, &seed_bytes)?;
        info!(
            "{}",
            proposer_key_minted_message(
                proposer_key_path,
                &hex::encode(key.verifying_key().to_bytes())
            )
        );
        Ok(key)
    }
}

/// Log line for a newly minted `proposer.key`. Carries the voting-validator
/// wipe warning: the same key with a wiped data directory loses the durable
/// checkpoint signed-vote record.
fn proposer_key_minted_message(proposer_key_path: &std::path::Path, pubkey_hex: &str) -> String {
    format!(
        "Minted a new persistent proposer identity at {:?} (pubkey {}). This key is NOT \
         recoverable from public data — back it up alongside noise.key and preserve it \
         across data-dir wipes, or the node must re-register before it can propose again. \
         {}",
        proposer_key_path,
        pubkey_hex,
        citrate_storage::VOTING_VALIDATOR_WIPE_NOTE
    )
}

#[cfg(test)]
mod proposer_key_message_tests {
    use super::proposer_key_minted_message;

    #[test]
    fn minted_proposer_key_message_carries_the_voting_validator_wipe_note() {
        let msg = proposer_key_minted_message(std::path::Path::new("/data/proposer.key"), "ab12");
        assert!(msg.contains("ab12"));
        assert!(msg.contains("/data/proposer.key"));
        assert!(
            msg.contains(citrate_storage::VOTING_VALIDATOR_WIPE_NOTE),
            "mint log must warn voting validators about wiping the data dir"
        );
    }
}

/// SECREM-01 CFG-1: Write `bytes` to a new file with `0600` permissions.
///
/// Uses `create_new` so an existing key file is never silently
/// overwritten, and sets the mode at open time (no window where the file
/// exists with umask-default permissions).
fn write_secret_file_0600(path: &std::path::Path, bytes: &[u8]) -> anyhow::Result<()> {
    use std::io::Write;

    let mut options = std::fs::OpenOptions::new();
    options.write(true).create_new(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.mode(0o600);
    }
    let mut file = options
        .open(path)
        .map_err(|e| anyhow::anyhow!("Failed to create noise key file: {}", e))?;
    file.write_all(bytes)
        .map_err(|e| anyhow::anyhow!("Failed to write noise key: {}", e))?;
    Ok(())
}

#[cfg(test)]
mod noise_key_file_tests {
    use super::*;

    #[cfg(unix)]
    fn mode_of(path: &std::path::Path) -> u32 {
        use std::os::unix::fs::PermissionsExt;
        std::fs::metadata(path)
            .expect("stat noise key")
            .permissions()
            .mode()
            & 0o777
    }

    /// SECREM-01 CFG-1: a freshly generated Noise key file must be 0600.
    #[test]
    #[cfg(unix)]
    fn generated_noise_key_file_is_0600() {
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("noise.key");
        let kp = load_or_generate_noise_keypair(&key_path).expect("generate noise key");
        assert!(key_path.exists(), "key file should be persisted");
        assert_eq!(
            mode_of(&key_path),
            0o600,
            "noise key must be written with 0600 permissions"
        );
        // Round-trip: reloading yields the same identity.
        let reloaded = load_or_generate_noise_keypair(&key_path).expect("reload noise key");
        assert_eq!(kp.derive_peer_id(), reloaded.derive_peer_id());
    }

    /// SECREM-01 CFG-1: an existing key file with loose permissions is
    /// tightened to 0600 on load without changing the identity.
    #[test]
    #[cfg(unix)]
    fn loose_noise_key_permissions_are_tightened_on_load() {
        use std::os::unix::fs::PermissionsExt;
        let dir = tempfile::tempdir().expect("tempdir");
        let key_path = dir.path().join("noise.key");
        let kp = load_or_generate_noise_keypair(&key_path).expect("generate noise key");
        // Simulate the pre-fix 0644 world.
        std::fs::set_permissions(&key_path, std::fs::Permissions::from_mode(0o644))
            .expect("loosen permissions");
        assert_eq!(mode_of(&key_path), 0o644);
        let reloaded = load_or_generate_noise_keypair(&key_path).expect("reload noise key");
        assert_eq!(
            mode_of(&key_path),
            0o600,
            "loose permissions must be tightened"
        );
        assert_eq!(kp.derive_peer_id(), reloaded.derive_peer_id());
    }
}

#[cfg(test)]
mod storage_key_source_tests {
    use super::*;

    const KEY_HEX: &str = "00112233445566778899aabbccddeeff00112233445566778899aabbccddeeff";

    fn key_file(dir: &std::path::Path, body: &str, mode: u32) -> PathBuf {
        let path = dir.join("storage.key");
        std::fs::write(&path, body).expect("write key file");
        #[cfg(unix)]
        {
            use std::os::unix::fs::PermissionsExt;
            std::fs::set_permissions(&path, std::fs::Permissions::from_mode(mode))
                .expect("chmod key file");
        }
        #[cfg(not(unix))]
        let _ = mode;
        path
    }

    fn expected() -> [u8; 32] {
        let mut k = [0u8; 32];
        k.copy_from_slice(&hex::decode(KEY_HEX).expect("hex"));
        k
    }

    #[test]
    fn neither_input_keeps_plaintext() {
        assert!(storage_key_from(None, None).expect("ok").is_none());
        assert!(storage_key_from(Some("".into()), Some("  ".into()))
            .expect("ok")
            .is_none());
    }

    #[test]
    fn inline_hex_still_works() {
        let k = storage_key_from(None, Some(format!(" {KEY_HEX}\n")))
            .expect("ok")
            .expect("key");
        assert_eq!(*k, expected());
    }

    #[test]
    fn key_file_is_read_and_trimmed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = key_file(dir.path(), &format!("{KEY_HEX}\n"), 0o600);
        let k = storage_key_from(Some(path.into_os_string()), None)
            .expect("ok")
            .expect("key");
        assert_eq!(*k, expected());
    }

    #[test]
    fn both_inputs_is_an_error() {
        let dir = tempfile::tempdir().expect("tempdir");
        let path = key_file(dir.path(), KEY_HEX, 0o600);
        let err = storage_key_from(Some(path.into_os_string()), Some(KEY_HEX.into()))
            .expect_err("both set");
        assert!(err.to_string().contains("only one of"), "{err}");
    }

    #[test]
    fn missing_key_file_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err = storage_key_from(Some(dir.path().join("absent").into_os_string()), None)
            .expect_err("missing file");
        assert!(err.to_string().contains(STORAGE_KEY_FILE_ENV), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn loosely_permissioned_key_file_fails_closed() {
        let dir = tempfile::tempdir().expect("tempdir");
        for mode in [0o644, 0o640, 0o604, 0o660] {
            let path = key_file(dir.path(), KEY_HEX, mode);
            let err = storage_key_from(Some(path.into_os_string()), None).expect_err("loose mode");
            assert!(err.to_string().contains("owner-only"), "{mode:o}: {err}");
        }
    }

    #[test]
    #[cfg(unix)]
    fn a_directory_is_not_a_key_file() {
        let dir = tempfile::tempdir().expect("tempdir");
        let err =
            storage_key_from(Some(dir.path().as_os_str().to_owned()), None).expect_err("directory");
        assert!(err.to_string().contains("not a regular file"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn a_symlinked_key_file_is_refused() {
        let dir = tempfile::tempdir().expect("tempdir");
        let real = key_file(dir.path(), KEY_HEX, 0o600);
        let link = dir.path().join("link");
        std::os::unix::fs::symlink(&real, &link).expect("symlink");
        let err = storage_key_from(Some(link.into_os_string()), None).expect_err("symlink");
        assert!(err.to_string().contains("symbolic link"), "{err}");
    }

    #[test]
    #[cfg(unix)]
    fn a_key_file_owned_by_another_user_is_refused() {
        // The owner check itself, with an injected effective uid (creating a
        // file owned by someone else needs root).
        assert!(check_key_file(true, 0o600, 1000, 1000).is_ok());
        let err = check_key_file(true, 0o600, 0, 1000).expect_err("other owner");
        assert!(err.to_string().contains("owned by"), "{err}");
        assert!(check_key_file(false, 0o600, 1000, 1000).is_err());
        assert!(check_key_file(true, 0o640, 1000, 1000).is_err());
    }

    #[test]
    fn the_inline_key_is_removed_from_the_environment_after_reading() {
        const NAME: &str = "CITRATE_TEST_STORAGE_KEY_TAKE_ENV";
        std::env::set_var(NAME, KEY_HEX);
        let got = take_env(NAME).expect("value");
        assert_eq!(got.as_str(), KEY_HEX);
        assert!(std::env::var_os(NAME).is_none(), "still in the environment");
        assert!(take_env(NAME).is_none());
    }

    #[test]
    fn malformed_key_never_echoes_the_value() {
        let dir = tempfile::tempdir().expect("tempdir");
        let secretish = "zz".repeat(32);
        let path = key_file(dir.path(), &secretish, 0o600);
        let err = storage_key_from(Some(path.into_os_string()), None).expect_err("bad hex");
        assert!(!err.to_string().contains(&secretish), "{err}");
        let short = storage_key_from(None, Some("00ff".into())).expect_err("short");
        assert!(short.to_string().contains("exactly 32 bytes"), "{short}");
    }
}

#[cfg(test)]
mod mempool_size_tests {
    use super::*;

    #[test]
    fn mempool_size_is_capped_at_producer_candidates() {
        assert_eq!(mempool_max_size_from(None), 10_000);
        assert_eq!(mempool_max_size_from(Some("junk")), 10_000);
        assert_eq!(mempool_max_size_from(Some("500")), 500);
        assert_eq!(
            mempool_max_size_from(Some("20000")),
            producer::MAX_BLOCK_CANDIDATES
        );
        assert_eq!(
            mempool_max_size_from(Some("25000")),
            producer::MAX_BLOCK_CANDIDATES
        );
    }
}

/// 0.5.6 cold-resync isolation (2026-11-22): the post-resync start-up order. A
/// node that cold-resynced started on an empty chain database with no block 0
/// (main built genesis before start_node moved the database aside), bound the
/// zero genesis in its handshake, gossip and checkpoint votes, and was refused
/// by every peer ("network mismatch") until restarted. These run the real
/// start-up step (`prepare_chain_database`) on a data dir. Each runs in a child
/// process (as genesis.rs does), so no process-wide genesis rule leaks between them.
#[cfg(test)]
mod genesis_order_tests {
    use super::*;
    use citrate_consensus::types::Hash;

    /// The network these start-up tests run: a devnet (crosswalk X19, chain#541). The TOK1B
    /// build refuses every 1T-era 40204 profile, and the TOK1B profile itself is not
    /// compiled before N1-3/N1-4, so the boot-order property is checked on the devnet
    /// genesis; it does not depend on which block 0 is bound.
    const CHAIN: u64 = crate::config::DEV_CHAIN_ID;

    /// The devnet block 0 (profile `default`), computed independently of the node path by
    /// the shared economics genesis (canonical timestamp, shared state root).
    fn devnet_genesis() -> [u8; 32] {
        citrate_economics::r1006::genesis_block_hash(
            &citrate_economics::genesis::GenesisConfig::default(),
        )
        .expect("the devnet genesis")
    }

    const CHILD_ENV: &str = "CITRATE_GENESIS_ORDER_CHILD";

    fn child(test: &str) {
        let exe = std::env::current_exe().expect("exe");
        let out = std::process::Command::new(exe)
            .args([test, "--exact", "--nocapture", "--test-threads=1"])
            .env(CHILD_ENV, "1")
            .env_remove(citrate_execution::mpt_state_root::MPT_STATE_ROOT_ENV)
            .env_remove(STORAGE_KEY_FILE_ENV)
            .env_remove("CITRATE_STORAGE_KEY")
            .output()
            .expect("spawn child");
        let stdout = String::from_utf8_lossy(&out.stdout);
        assert!(
            out.status.success() && stdout.contains("1 passed"),
            "child {test} failed:\n{stdout}\n{}",
            String::from_utf8_lossy(&out.stderr)
        );
    }

    fn in_child() -> bool {
        std::env::var(CHILD_ENV).is_ok()
    }

    /// A member node's config: the devnet network, this data dir.
    fn devnet_config(data_dir: &std::path::Path) -> NodeConfig {
        let mut c = NodeConfig::default();
        c.chain.chain_id = CHAIN;
        c.chain.genesis_profile = Some("default".to_string());
        c.storage.data_dir = data_dir.to_path_buf();
        c
    }

    fn open(data_dir: &std::path::Path) -> StorageManager {
        StorageManager::new(data_dir, PruningConfig::default()).expect("open chain database")
    }

    fn resync_request() -> cold_resync::ResyncRequest {
        cold_resync::ResyncRequest {
            requested_unix: 1,
            dead_tip: "0x01".into(),
            dead_tip_height: 120_000,
            fork_height: 100_000,
            fork_depth: 20_000,
            head: "0x02".into(),
            head_height: 140_000,
            reason: "test".into(),
            carry_signed_votes: false,
        }
    }

    struct Wire {
        pm: Arc<citrate_network::PeerManager>,
        transport: citrate_network::NetworkTransport,
        id: citrate_network::PeerId,
    }

    /// A Noise transport bound to `genesis` on the devnet network id, as
    /// start_node builds it (`network_id` = chain id).
    fn wire(genesis: Hash) -> Wire {
        let keypair = citrate_network::NoiseKeypair::generate().expect("noise keypair");
        let id = keypair.derive_peer_id();
        let pm = Arc::new(citrate_network::PeerManager::new(
            citrate_network::PeerManagerConfig::default(),
        ));
        let params = citrate_network::transport::HandshakeParams {
            network_id: u32::try_from(CHAIN).expect("the devnet chain id fits u32"),
            genesis_hash: genesis,
            head: Arc::new(tokio::sync::RwLock::new((0, genesis))),
        };
        let transport = citrate_network::NetworkTransport::new(pm.clone(), id.clone(), params)
            .with_noise(keypair);
        Wire { pm, transport, id }
    }

    /// Whether `client` completes a handshake with `server` within 5 s.
    async fn handshakes(server: &Wire, client: &Wire) -> bool {
        let addr = std::net::TcpListener::bind("127.0.0.1:0")
            .expect("bind")
            .local_addr()
            .expect("addr");
        server.transport.start_listener(addr).await.expect("listen");
        if client.transport.connect_to(addr).await.is_err() {
            return false;
        }
        let deadline = std::time::Instant::now() + Duration::from_secs(5);
        while std::time::Instant::now() < deadline {
            if server.pm.get_peer(&client.id).is_some() && client.pm.get_peer(&server.id).is_some()
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
        false
    }

    /// RED on 7fb483e2: the start after a cold resync binds the real genesis.
    /// The data dir holds a chain (built as main builds it) and a resync
    /// request; the start-up step moves it aside, and the empty database must
    /// then hold the devnet block 0 and the step must return it, so the
    /// handshake, gossip, checkpoint votes and DAG store bind the devnet genesis,
    /// never the zero hash. The node then handshakes with a devnet bootnode; a
    /// node bound to the zero genesis (the bug) is refused.
    #[test]
    fn a_cold_resync_start_binds_the_real_genesis_and_handshakes() {
        child("genesis_order_tests::cold_resync_child");
    }

    #[test]
    fn cold_resync_child() {
        if !in_child() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path();
        let config = devnet_config(data);
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            // The chain the node ran before: block 0 as main() builds it, and a
            // marker that only the old database holds.
            {
                let s = Arc::new(open(data));
                assert!(ensure_genesis_block(
                    s.clone(),
                    CHAIN,
                    config.chain.genesis_profile.as_deref(),
                    None
                )
                .await
                .expect("genesis builds"));
                s.db.put_cf("metadata", b"probe", b"old chain")
                    .expect("probe");
                s.db.flush().expect("flush");
            }
            // The dead-branch monitor asked for a resync; the supervisor restarts.
            cold_resync::request(data, &resync_request()).expect("request");
            // As main() does: the old database still holds genesis, so main builds nothing.
            assert!(stored_genesis_present(&open(data)));

            let prepared = prepare_chain_database(&config)
                .await
                .expect("start-up step");
            // The database moved aside: the old chain is gone from the data dir.
            assert!(data.join(cold_resync::ASIDE_DIR).exists(), "moved aside");
            let storage = open(data);
            assert_eq!(
                storage.db.get_cf("metadata", b"probe").expect("read"),
                None,
                "the old chain database was moved aside"
            );
            // The empty database holds the real block 0, and the step returns it.
            let bound = bound_genesis_hash(&storage).expect("block 0 bound after the resync");
            assert_eq!(*bound.as_bytes(), devnet_genesis());
            assert_ne!(bound, Hash::default());
            assert_eq!(prepared.running_genesis, Some(devnet_genesis()));
            drop(storage);

            // The handshake start_node builds from that genesis is accepted by a
            // bootnode on the devnet genesis.
            let bootnode = wire(Hash::new(devnet_genesis()));
            let node = wire(bound);
            assert!(
                handshakes(&bootnode, &node).await,
                "the resynced node handshakes with the bootnode"
            );
            // The bug: a node bound to the zero genesis is refused (network mismatch).
            let bootnode = wire(Hash::new(devnet_genesis()));
            let isolated = wire(Hash::default());
            assert!(
                !handshakes(&bootnode, &isolated).await,
                "a zero-genesis handshake must be refused"
            );
        });
    }

    /// A fresh install (empty data dir, no resync): the start-up step builds
    /// the devnet block 0 and returns it; a second start reuses it.
    #[test]
    fn a_fresh_install_start_binds_the_real_genesis() {
        child("genesis_order_tests::fresh_install_child");
    }

    #[test]
    fn fresh_install_child() {
        if !in_child() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let config = devnet_config(dir.path());
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let prepared = prepare_chain_database(&config)
                .await
                .expect("start-up step");
            assert_eq!(prepared.running_genesis, Some(devnet_genesis()));
            assert_eq!(
                *bound_genesis_hash(&open(dir.path()))
                    .expect("block 0")
                    .as_bytes(),
                devnet_genesis()
            );
            let again = prepare_chain_database(&config).await.expect("restart");
            assert_eq!(again.running_genesis, Some(devnet_genesis()));
            assert!(!dir.path().join(cold_resync::ASIDE_DIR).exists());
        });
    }

    /// The bound genesis refuses a database with no block 0 rather than
    /// returning the zero hash.
    #[test]
    fn the_bound_genesis_is_never_the_zero_hash() {
        let dir = tempfile::tempdir().expect("tempdir");
        let e = bound_genesis_hash(&open(dir.path())).expect_err("no block 0");
        assert!(e.to_string().contains("zero genesis"), "{e}");
    }

    /// Tripwire: every genesis-bound component in start_node reads block 0
    /// through `bound_genesis_hash`, after `prepare_chain_database`, and the
    /// initial-sync condition is told whether the node expects peers.
    #[test]
    fn start_node_binds_genesis_through_the_checked_read() {
        let main = include_str!("main.rs");
        let start = main
            .find("async fn start_node(config: NodeConfig, prepared: PreparedChainDb)")
            .expect("start_node takes the prepared chain database");
        // node_main and run_devnet prepare the chain database (the resync
        // first) before anything opens it, then hand it to start_node.
        let node_main = main.find("async fn node_main()").expect("node_main");
        let boot = main
            .find("let prepared = boot_chain_database(&config, cli.force_start).await?;")
            .expect("node_main prepares the chain database");
        let devnet = main.find("async fn run_devnet(").expect("run_devnet");
        let devnet_prepare = main[devnet..]
            .find("let prepared = prepare_chain_database(&config).await?;")
            .expect("run_devnet prepares the chain database");
        // After the subcommands (which return), nothing opens the chain
        // database before the boot step.
        let node_start = main[node_main..]
            .find("startup_guards::check_rpc_exposure(")
            .map(|i| node_main + i)
            .expect("node_main's start path");
        assert!(node_start < boot);
        assert!(main[node_start..boot].find("StorageManager::").is_none());
        assert!(main[devnet..devnet + devnet_prepare]
            .find("StorageManager::")
            .is_none());
        assert_eq!(
            main.matches(concat!("start_node(config, prepared)", ".await"))
                .count(),
            2
        );
        assert!(!main.contains(concat!("genesis not readable", " at start-up")));
        assert!(
            main.matches(concat!("bound_genesis_hash(&storage)", "?"))
                .count()
                >= 3
        );
        assert!(main.contains("expects_peers,\n"));
        // Inside prepare_chain_database the resync runs before genesis is ensured.
        let apply = main
            .find("cold_resync::apply_pending(\n        &config.storage.data_dir,")
            .expect("apply_pending");
        let ensure = main
            .find("        if ensure_genesis_block(\n            probe.clone(),")
            .expect("ensure in the start-up step");
        assert!(apply < ensure && ensure < start);
    }

    /// Issue #659: at a fresh multi-producer genesis (all peers at height 0,
    /// `expects_peers = true`), handshaking peers on the same genesis must count as
    /// heard (`peer_head_heard`) so `initial_sync_complete` clears and block 1 can
    /// seal without needing a `bootstrap_nodes = []` canary workaround.
    #[tokio::test]
    async fn fresh_multi_producer_genesis_clears_initial_sync_gate() {
        let genesis = Hash::new([0x5a; 32]);
        let make_wire = |adv_hash: Hash| {
            let keypair = citrate_network::NoiseKeypair::generate().expect("noise keypair");
            let id = keypair.derive_peer_id();
            let pm = Arc::new(citrate_network::PeerManager::new(
                citrate_network::PeerManagerConfig::default(),
            ));
            let params = citrate_network::transport::HandshakeParams {
                network_id: u32::try_from(CHAIN).expect("chain id fits u32"),
                genesis_hash: genesis,
                head: Arc::new(tokio::sync::RwLock::new((0, adv_hash))),
            };
            let transport = citrate_network::NetworkTransport::new(pm.clone(), id.clone(), params)
                .with_noise(keypair);
            Wire { pm, transport, id }
        };

        // Case 1: peer advertising `(0, Hash::default())` (pre-#659 node at fresh genesis)
        // connects to a fresh-genesis producer on the same genesis.
        let prod_a = make_wire(genesis);
        let prod_b_legacy = make_wire(Hash::default());
        assert!(
            handshakes(&prod_a, &prod_b_legacy).await,
            "fresh-genesis producers on the same genesis handshake"
        );

        let mut heard_a = 0usize;
        for p in prod_a.pm.get_all_peers() {
            let info = p.info.read().await;
            if info.state == citrate_network::peer::PeerState::Connected
                && sync_recovery::peer_head_heard(&info.head_hash)
            {
                heard_a += 1;
            }
        }
        assert_eq!(
            heard_a, 1,
            "inbound peer at height 0 on the same genesis must count as heard"
        );
        assert!(
            sync_recovery::initial_sync_complete(0, 0, heard_a, Duration::from_secs(1), true),
            "initial-sync gate must clear at fresh genesis once a same-genesis peer connects"
        );

        let mut heard_b = 0usize;
        for p in prod_b_legacy.pm.get_all_peers() {
            let info = p.info.read().await;
            if info.state == citrate_network::peer::PeerState::Connected
                && sync_recovery::peer_head_heard(&info.head_hash)
            {
                heard_b += 1;
            }
        }
        assert_eq!(
            heard_b, 1,
            "outbound peer at height 0 on the same genesis must count as heard"
        );

        // Case 2: fresh genesis storage must advertise genesis_hash (not zero hash) on start.
        let dir = tempfile::tempdir().expect("tempdir");
        let storage = open(dir.path());
        assert!(storage.blocks.get_applied_tip().unwrap().is_none());
        assert_eq!(
            cold_resync::initial_advertised_head(&storage, genesis),
            (genesis, 0),
            "fresh genesis DB must advertise (genesis_hash, 0)"
        );
        let main_src = include_str!("main.rs");
        assert!(
            main_src.contains(concat!(
                "cold_resync::initial_advertised_head(",
                "&storage, genesis_hash)"
            )),
            "start_node must seed advertised_head via cold_resync::initial_advertised_head"
        );

        // Control: an isolated producer with bootstrap nodes and 0 connected peers still blocks.
        assert!(!sync_recovery::initial_sync_complete(
            0,
            0,
            0,
            sync_recovery::INITIAL_SYNC_MAX_WAIT,
            true
        ));
    }

    /// The previous process crashed in the resync's `Moving` phase with the
    /// chain database HALF moved (the journal says `Moving`, some files are in
    /// the aside dir, some still in the data dir). RED on cc381059: node_main
    /// opened the half-moved RocksDB before the resync ran and failed on every
    /// start. The next start now completes the move and boots on a fresh genesis.
    #[test]
    fn a_crash_mid_move_with_a_half_moved_database_completes_the_move() {
        child("genesis_order_tests::half_moved_child");
    }

    /// The chain DB of a devnet node with a signed vote, a resync requested,
    /// and the journal written at `Moving` (as `apply_pending` does before the
    /// first file moves). Returns the aside dir.
    async fn seed_chain_and_journal(
        data: &std::path::Path,
        config: &NodeConfig,
    ) -> std::path::PathBuf {
        {
            let s = Arc::new(open(data));
            assert!(ensure_genesis_block(
                s.clone(),
                CHAIN,
                config.chain.genesis_profile.as_deref(),
                None
            )
            .await
            .expect("genesis builds"));
            s.db.put_cf("metadata", b"probe", b"old chain")
                .expect("probe");
            citrate_storage::signed_votes::import(
                &s.db,
                &[(
                    citrate_consensus::checkpoint_gadget::signed_vote_key(CHAIN, 93_050),
                    vec![7u8; 32],
                )],
            )
            .expect("seed vote");
            s.db.flush().expect("flush");
        }
        cold_resync::request(data, &resync_request()).expect("request");
        let aside = data.join(cold_resync::ASIDE_DIR).join("10000");
        std::fs::create_dir_all(&aside).expect("aside");
        let journal = serde_json::json!({
            "aside": aside.display().to_string(),
            "phase": "Moving",
            "expected": null,
        });
        std::fs::write(
            data.join(cold_resync::JOURNAL_FILE),
            serde_json::to_vec(&journal).expect("journal json"),
        )
        .expect("journal");
        aside
    }

    /// Chain-database files in `data`, sorted (the cold_resync move set).
    fn chain_files(data: &std::path::Path) -> Vec<String> {
        let mut v: Vec<String> = std::fs::read_dir(data)
            .expect("read dir")
            .filter_map(|e| e.ok())
            .filter_map(|e| e.file_name().to_str().map(str::to_string))
            .filter(|n| {
                matches!(n.as_str(), "CURRENT" | "IDENTITY" | "LOCK" | "LOG")
                    || n.starts_with("MANIFEST-")
                    || n.starts_with("OPTIONS-")
                    || n.ends_with(".sst")
                    || n.ends_with(".log")
            })
            .collect();
        v.sort();
        v
    }

    /// The old chain in `aside`: its marker, and the signed vote it held.
    fn assert_aside_is_the_old_chain(aside: &std::path::Path) {
        let old = open(aside);
        assert_eq!(
            old.db.get_cf("metadata", b"probe").expect("read"),
            Some(b"old chain".to_vec()),
            "the moved-aside database must be the old chain"
        );
    }

    #[test]
    fn half_moved_child() {
        if !in_child() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path();
        let config = devnet_config(data);
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let aside = seed_chain_and_journal(data, &config).await;
            // The crash: CURRENT, IDENTITY and the MANIFEST already moved, the rest not.
            let files = chain_files(data);
            for name in files.iter().filter(|n| {
                matches!(n.as_str(), "CURRENT" | "IDENTITY") || n.starts_with("MANIFEST-")
            }) {
                std::fs::rename(data.join(name), aside.join(name)).expect("partial move");
            }
            assert!(!chain_files(data).is_empty(), "the fixture is half moved");
            let prepared = boot_chain_database(&config, false)
                .await
                .expect("the next start completes the move and boots");
            assert_eq!(prepared.running_genesis, Some(devnet_genesis()));
            let fresh = open(data);
            assert_eq!(fresh.db.get_cf("metadata", b"probe").expect("read"), None);
            assert_eq!(
                *bound_genesis_hash(&fresh).expect("block 0").as_bytes(),
                devnet_genesis()
            );
            drop(fresh);
            assert_aside_is_the_old_chain(&aside);
        });
    }

    /// The previous process crashed after every chain file moved but before
    /// the journal advanced past `Moving`. RED on cc381059: node_main found no
    /// database, built a fresh genesis one, and the resumed move renamed those
    /// files over the moved-aside database (CURRENT, IDENTITY, MANIFEST-*), so
    /// the signed-vote carry read the new genesis database, not the old chain.
    /// Now the resume moves nothing over the aside copy and the carry holds the
    /// old chain's vote.
    #[test]
    fn a_crash_after_the_move_before_the_journal_never_overwrites_the_aside_copy() {
        child("genesis_order_tests::fully_moved_child");
    }

    #[test]
    fn fully_moved_child() {
        if !in_child() {
            return;
        }
        let dir = tempfile::tempdir().expect("tempdir");
        let data = dir.path();
        let config = devnet_config(data);
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let aside = seed_chain_and_journal(data, &config).await;
            for name in chain_files(data) {
                std::fs::rename(data.join(&name), aside.join(&name)).expect("full move");
            }
            let aside_before = chain_files(&aside);
            let prepared = boot_chain_database(&config, false)
                .await
                .expect("the next start finishes the resync");
            assert_eq!(prepared.running_genesis, Some(devnet_genesis()));
            assert_eq!(
                chain_files(&aside),
                aside_before,
                "nothing moved over the aside copy"
            );
            assert_aside_is_the_old_chain(&aside);
            // The carry holds the old chain's vote, and imports into the new database.
            let storage = open(data);
            cold_resync::import_carried_votes_bound(&storage, data, &prepared.resync_binding)
                .expect("import the carried record");
            let held = citrate_storage::signed_votes::summarize(
                &citrate_storage::signed_votes::export(&storage.db).expect("export"),
            )
            .expect("summary");
            assert_eq!(held.votes, 1, "the old chain's signed vote was carried");
            assert_eq!(held.vote_heights, Some((93_050, 93_050)));
        });
    }

    /// node_main on a fresh install and on a normal (uninterrupted) cold resync:
    /// unchanged, block 0 is the devnet genesis and the old chain is kept aside.
    #[test]
    fn node_main_boot_is_unchanged_for_fresh_installs_and_normal_resyncs() {
        child("genesis_order_tests::boot_unchanged_child");
    }

    #[test]
    fn boot_unchanged_child() {
        if !in_child() {
            return;
        }
        let rt = tokio::runtime::Runtime::new().expect("rt");
        rt.block_on(async {
            let dir = tempfile::tempdir().expect("tempdir");
            let config = devnet_config(dir.path());
            let p = boot_chain_database(&config, false)
                .await
                .expect("fresh install");
            assert_eq!(p.running_genesis, Some(devnet_genesis()));
            let p = boot_chain_database(&config, false).await.expect("restart");
            assert_eq!(p.running_genesis, Some(devnet_genesis()));

            let dir = tempfile::tempdir().expect("tempdir");
            let data = dir.path();
            let config = devnet_config(data);
            boot_chain_database(&config, false)
                .await
                .expect("first start");
            open(data)
                .db
                .put_cf("metadata", b"probe", b"old chain")
                .expect("probe");
            cold_resync::request(data, &resync_request()).expect("request");
            let p = boot_chain_database(&config, false)
                .await
                .expect("resync start");
            assert_eq!(p.running_genesis, Some(devnet_genesis()));
            assert_eq!(
                open(data).db.get_cf("metadata", b"probe").expect("read"),
                None
            );
            let asides: Vec<_> = std::fs::read_dir(data.join(cold_resync::ASIDE_DIR))
                .expect("aside dir")
                .filter_map(|e| e.ok())
                .collect();
            assert_eq!(asides.len(), 1);
            assert_aside_is_the_old_chain(&asides[0].path());
        });
    }
}
