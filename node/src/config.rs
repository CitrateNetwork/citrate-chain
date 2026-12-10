use serde::{Deserialize, Serialize};
use std::net::SocketAddr;
use std::path::PathBuf;

/// Node configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NodeConfig {
    /// Chain configuration
    pub chain: ChainConfig,

    /// Network configuration
    pub network: NetworkConfig,

    /// RPC configuration
    pub rpc: RpcConfig,

    /// Storage configuration
    pub storage: StorageConfig,

    /// Mining configuration
    pub mining: MiningConfig,

    /// Validator configuration
    #[serde(default)]
    pub validator: ValidatorConfig,

    /// VRF configuration (WP-W.2)
    #[serde(default)]
    pub vrf: VrfConfig,

    /// Checkpoint configuration (WP-W.2)
    #[serde(default)]
    pub checkpoint: CheckpointNodeConfig,

    /// Automatic recovery from a dead branch (ADR-2026-11-03 CV-7c).
    #[serde(default)]
    pub recovery: RecoveryConfig,
}

/// `[recovery]`: the guarded automatic cold resync (node/src/cold_resync.rs).
///
/// A node whose applied tip is held on a dead branch (the dead-branch marker,
/// CV-7b) for `cold_resync_after_secs` moves its chain database aside (never
/// deleted; the node identity keys stay) and resyncs from genesis via peers,
/// at most once per `cold_resync_min_interval_hours`.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryConfig {
    /// Allow the automatic cold resync. `false` leaves a wedged node wedged
    /// (it still stops serving and sealing on the dead branch and reports
    /// `syncState: wedged`) for an operator to resync by hand.
    #[serde(default = "default_cold_resync")]
    pub cold_resync: bool,
    /// Minimum time between two automatic cold resyncs of this data dir.
    #[serde(default = "default_cold_resync_min_interval_hours")]
    pub cold_resync_min_interval_hours: u64,
    /// How long the node must have been wedged before it resyncs.
    #[serde(default = "default_cold_resync_after_secs")]
    pub cold_resync_after_secs: u64,
}

fn default_cold_resync() -> bool {
    true
}

fn default_cold_resync_min_interval_hours() -> u64 {
    6
}

fn default_cold_resync_after_secs() -> u64 {
    900
}

impl Default for RecoveryConfig {
    fn default() -> Self {
        Self {
            cold_resync: default_cold_resync(),
            cold_resync_min_interval_hours: default_cold_resync_min_interval_hours(),
            cold_resync_after_secs: default_cold_resync_after_secs(),
        }
    }
}

/// VRF configuration for proposer election verification.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct VrfConfig {
    /// Require cryptographic VRF proof verification.
    /// Default: true (enforced on non-devnet profiles).
    #[serde(default = "default_strict_vrf")]
    pub strict_vrf: bool,

    /// Accept legacy SHA3 proofs during migration period.
    /// When true, both ECVRF-P256-SHA256 and legacy SHA3 proofs are accepted.
    #[serde(default)]
    pub migration_mode: bool,
}

fn default_strict_vrf() -> bool {
    true
}

impl Default for VrfConfig {
    fn default() -> Self {
        Self {
            strict_vrf: true,
            migration_mode: false,
        }
    }
}

/// Checkpoint configuration for node-level BFT finality.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct CheckpointNodeConfig {
    /// Checkpoint interval in blocks.
    #[serde(default = "default_checkpoint_interval")]
    pub interval: u64,

    /// Committee size. Accepted for file compatibility and IGNORED: the node
    /// runs the consensus constant `CHECKPOINT_COMMITTEE_SIZE` (a differing
    /// value is logged at start-up), since nodes that disagree on it derive
    /// different committees (`finality_driver::node_checkpoint_config`).
    #[serde(default = "default_committee_size")]
    pub committee_size: usize,

    /// Quorum threshold (2/3 + 1 of committee).
    #[serde(default = "default_quorum_threshold")]
    pub quorum_threshold: usize,

    /// Confirmation depth `D` (docs/consensus/CHECKPOINT_FINALITY_WIRING.md §3):
    /// vote for the canonical block at a boundary only once it is buried this
    /// many blocks below the applied tip. Never 0 (clamped to 1 by the driver).
    #[serde(default = "default_vote_depth")]
    pub vote_depth: u64,
}

fn default_vote_depth() -> u64 {
    citrate_consensus::checkpoint::DEFAULT_VOTE_DEPTH
}

fn default_checkpoint_interval() -> u64 {
    50
}

fn default_committee_size() -> usize {
    citrate_consensus::checkpoint::CHECKPOINT_COMMITTEE_SIZE
}

fn default_quorum_threshold() -> usize {
    67
}

impl Default for CheckpointNodeConfig {
    fn default() -> Self {
        Self {
            interval: 50,
            committee_size: 100,
            quorum_threshold: 67,
            vote_depth: default_vote_depth(),
        }
    }
}

/// Validator and production mode configuration
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ValidatorConfig {
    /// Production mode: enforces fail-closed behavior for validators
    /// When true, the node will refuse to start without validators configured
    /// Default: false (permissive for development)
    #[serde(default)]
    pub production_mode: bool,

    /// Initial validator public keys (hex-encoded 32-byte keys)
    /// In production mode, at least one validator must be configured
    #[serde(default)]
    pub validators: Vec<String>,

    /// IPFS API endpoint for model pin verification
    #[serde(default = "default_ipfs_url")]
    pub ipfs_api_url: String,

    /// Pin check interval in seconds
    #[serde(default = "default_check_interval")]
    pub check_interval_secs: u64,

    /// Grace period before slashing in hours
    #[serde(default = "default_grace_period")]
    pub grace_period_hours: u64,
}

fn default_ipfs_url() -> String {
    "http://127.0.0.1:5001".to_string()
}

fn default_check_interval() -> u64 {
    3600 // 1 hour
}

fn default_grace_period() -> u64 {
    24 // 24 hours
}

impl Default for ValidatorConfig {
    fn default() -> Self {
        Self {
            production_mode: false,
            validators: vec![],
            ipfs_api_url: default_ipfs_url(),
            check_interval_secs: default_check_interval(),
            grace_period_hours: default_grace_period(),
        }
    }
}

impl ValidatorConfig {
    /// Create a production configuration that enforces validator presence
    #[allow(dead_code)]
    pub fn production(validators: Vec<String>) -> Self {
        Self {
            production_mode: true,
            validators,
            ipfs_api_url: default_ipfs_url(),
            check_interval_secs: default_check_interval(),
            grace_period_hours: default_grace_period(),
        }
    }

    /// Validate configuration, returning error if production mode constraints are violated
    pub fn validate(&self) -> Result<(), String> {
        if self.production_mode && self.validators.is_empty() {
            return Err(
                "FAIL-CLOSED: production_mode=true requires at least one validator. \
                 Configure validators in [validator] section or set production_mode=false for development.".to_string()
            );
        }
        Ok(())
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ChainConfig {
    /// Chain ID
    pub chain_id: u64,

    /// Genesis block hash (empty for new chain)
    pub genesis_hash: Option<String>,

    /// Block time in seconds
    pub block_time: u64,

    /// GhostDAG K parameter
    pub ghostdag_k: u16,

    /// Genesis profile selector.
    /// Determines which pre-built genesis account set to use when initializing a new chain.
    /// Values: "default" (devnet accounts), "testnet_beta" (public testnet),
    ///         "team_testnet" (team validator-funded genesis), "mainnet".
    /// When absent, the profile is inferred from chain_id for backward compatibility.
    #[serde(default)]
    pub genesis_profile: Option<String>,

    /// PBA-R2 block-validity hardening activation height
    /// (`citrate_consensus::hardening`): tx signature + canonical-id checks on
    /// import (PBA-L1b-001), content-bound `tx_root` (PBA-L1b-002) and the
    /// parent-relative timestamp bound (PBA-L1b-003).
    ///
    /// A CONSENSUS PARAMETER: every node on a chain must agree on it.
    /// Absent (the default, and every shipped 40204 profile) = the rules are
    /// off. Dev profiles set `0` (active from genesis). The env var
    /// `CITRATE_PBA_HARDENING_HEIGHT` (a height, or `off`) overrides it.
    /// Owner runbook: `docs/consensus/PBA_HARDENING_ACTIVATION.md`.
    #[serde(default)]
    pub pba_hardening_height: Option<u64>,

    /// HUP-S7.2 agent precompile fork activation height
    /// (`citrate_execution::agent_fork`): from this height the REVM bridge
    /// exposes 0x0112 LORA_APPLY, 0x0113 LORA_MERGE, 0x0121
    /// MEMORY_ANCHOR_VERIFY and 0x0122 AGENT_OPS to contract code.
    ///
    /// A CONSENSUS PARAMETER. Absent (the default, and every shipped profile)
    /// = not activated. On a release network (40204) only the release pin
    /// sets it: a value here, or `CITRATE_AGENT_PRECOMPILES_HEIGHT`, refuses
    /// to start unless it equals the pin. Local dev chains may set it.
    /// Spec: `docs/precompiles/AGENT_PRECOMPILES.md`.
    #[serde(default)]
    pub agent_precompiles_height: Option<u64>,

    /// Exact-created-code activation height (`citrate_execution::exact_code`):
    /// from this height a contract created by CREATE/CREATE2 from inside a
    /// call is stored with its original code bytes instead of the padded form.
    ///
    /// A CONSENSUS PARAMETER. Absent (the default, and every shipped profile)
    /// = not activated, byte-identical to the previous binary. A new genesis
    /// (reroll or rehearsal profile) sets 0. Never set it on a node that
    /// follows a chain produced without it. `CITRATE_EXACT_CREATE_CODE_HEIGHT`
    /// overrides it.
    #[serde(default)]
    pub exact_create_code_height: Option<u64>,
    /// Canonical ECVRF proof encoding activation height
    /// (`citrate_consensus::vrf_encoding`): from this height a block's ECVRF
    /// proof must carry its curve points in canonical compressed form.
    ///
    /// A CONSENSUS PARAMETER. Absent = not activated. On a release network
    /// (40204) only the release pin sets it (unscheduled in this release): a
    /// value here, or `CITRATE_VRF_CANONICAL_ENCODING_HEIGHT`, refuses to start
    /// unless it equals the pin. Dev profiles set `0` (active from genesis).
    #[serde(default)]
    pub vrf_canonical_encoding_height: Option<u64>,
    /// Supply-accounting hardening fork activation height
    /// (`citrate_execution::supply_hardening`): from this height model-access
    /// and provider fees move through the per-transaction journal, and the
    /// block reward's bonus arms are computed from executed receipts, halved
    /// with the base subsidy and capped at it.
    ///
    /// A CONSENSUS PARAMETER. Absent (the default, and every shipped profile)
    /// = not activated. On a release network (40204) only the release pin
    /// sets it: a value here, or `CITRATE_SUPPLY_HARDENING_HEIGHT`, refuses to
    /// start unless it equals the pin. Local dev chains may set it.
    #[serde(default)]
    pub supply_hardening_height: Option<u64>,

    /// Storage-root hardening fork activation height
    /// (`citrate_execution::storage_root_hardening`): for the post-state of a
    /// block at or after this height a contract's `storage_root` is a function
    /// of its slot set only, and restart hydration restores every persisted
    /// storage record byte for byte.
    ///
    /// A CONSENSUS PARAMETER. Absent (the default, and every shipped profile)
    /// = not activated. On a release network (40204) only the release pin
    /// sets it: a value here, or `CITRATE_STORAGE_ROOT_HARDENING_HEIGHT`,
    /// refuses to start unless it equals the pin. A new genesis sets `0`
    /// (active from block 1).
    #[serde(default)]
    pub storage_root_hardening_height: Option<u64>,

    /// Standard, incremental MPT state root activation height
    /// (`citrate_execution::mpt_state_root`, ADR-2026-11-03 CV-14): for the
    /// post-state of a block at or after this height the state root is the
    /// standard Ethereum secure-trie root. It changes every root value, so it
    /// is a genesis rule (r1007).
    ///
    /// A CONSENSUS PARAMETER. Absent (the default, and every shipped profile)
    /// = not activated. On a release genesis only its compiled entry sets it
    /// (r1005, r1006: never). A new genesis sets `0` (active from block 1).
    #[serde(default)]
    pub mpt_state_root_height: Option<u64>,

    /// A local development chain. The activation height compiled into the
    /// release for this chain id (`citrate_consensus::hardening::
    /// PINNED_ACTIVATIONS`) is not applied, so dev profiles keep choosing
    /// their own `pba_hardening_height`. Never set this on a node that joins
    /// a public network.
    #[serde(default)]
    pub dev_profile: bool,

    /// TOK1B N1-4 REHEARSAL (local devnets with test keys only): the ceremony outputs this
    /// node builds its TOK1B block 0 from (`crate::tok1b_genesis`). Requires
    /// `genesis_profile = "tok1b"` and the env opt-in `CITRATE_TOK1B_REHEARSAL=1`; absent (the
    /// default, and every release config) the `tok1b` profile is refused until the network
    /// cut compiles it (crosswalk X17). Never used for the soak or final genesis: those are cut
    /// through the network-cut path (lead rule 2026-12-09T07:05:08Z).
    #[serde(default)]
    pub tok1b_rehearsal: Option<crate::tok1b_genesis::Tok1bRehearsalConfig>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkConfig {
    /// P2P listen address
    pub listen_addr: SocketAddr,

    /// Bootstrap nodes
    pub bootstrap_nodes: Vec<String>,

    /// Max peers
    pub max_peers: usize,

    /// Allowed peer Noise public keys (hex-encoded).
    /// When non-empty, only peers whose Noise key is in this list can connect.
    /// When empty (default), all peers are allowed (open mode / devnet).
    #[serde(default)]
    pub allowed_peers: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RpcConfig {
    /// RPC enabled
    pub enabled: bool,

    /// RPC listen address
    pub listen_addr: SocketAddr,

    /// WebSocket listen address
    pub ws_addr: SocketAddr,

    /// Allow eth_sendTransaction (unsigned, arbitrary-from transactions).
    /// SECURITY (C-02): Must only be true in devnet/dev mode.
    #[serde(default)]
    pub allow_eth_send_transaction: bool,

    /// API key for gating all JSON-RPC requests.
    /// When set, every request must present this key via Bearer token, X-API-Key header, or query param.
    /// When None, all requests are allowed (devnet mode).
    #[serde(default)]
    pub api_key: Option<String>,

    /// Configurable CORS origins for JSON-RPC and REST servers.
    /// When empty (default), no CORS headers are sent (browser cross-origin blocked).
    /// Use ["*"] for open access (devnet only).
    /// WP-X.1: F-08 remediation.
    #[serde(default)]
    pub cors_origins: Vec<String>,

    /// API key for REST endpoints that mutate state (deploy, inference, training, lora).
    /// When set, these endpoints require Authorization: Bearer <key>.
    /// Read-only endpoints (/v1/models, /health) remain open.
    /// WP-X.1: F-07 remediation.
    #[serde(default)]
    pub rest_api_key: Option<String>,

    /// PBA-L1a-008: reverse-proxy addresses whose `X-Forwarded-For` /
    /// `X-Real-IP` headers identify the real client for per-client rate
    /// limiting. Empty (default) = forwarding headers are not trusted.
    ///
    /// The node accepts `trusted_proxies` only with RPC bound to a loopback
    /// address (so only the co-located proxy can connect).
    #[serde(default)]
    pub trusted_proxies: Vec<std::net::IpAddr>,

    /// PBA-L1a-023: `Host` header allowlist for the HTTP RPC server (see
    /// `citrate_api::server::rpc_host_allowlist`). Empty = loopback-only Host
    /// names when RPC is loopback-bound and not proxied; any Host otherwise.
    #[serde(default)]
    pub allowed_hosts: Vec<String>,

    /// chain#425 operator opt-out (default 0 = strict). When N > 0, an account
    /// state read (eth_call, eth_estimateGas, eth_getBalance, eth_getCode,
    /// eth_getStorageAt, eth_getTransactionCount) whose block tag names a
    /// canonical block at most N blocks from the executed head is answered from
    /// the head's state, so Foundry fork-mode scripts that pin reads to the block
    /// they started at keep working. Only for a private deploy node; the public
    /// RPC stays strict. See docs/ops/RPC_STATE_BLOCK_TAGS.md.
    #[serde(default)]
    pub serve_recent_state_tags: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConfig {
    /// Data directory
    pub data_dir: PathBuf,

    /// Prune old blocks
    pub pruning: bool,

    /// Blocks to keep if pruning
    pub keep_blocks: u64,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MiningConfig {
    /// Enable mining
    pub enabled: bool,

    /// Coinbase address (hex)
    pub coinbase: String,

    /// Target block time (seconds)
    pub target_block_time: u64,

    /// Min gas price
    pub min_gas_price: u64,
}

/// Chain id of local dev chains (`NodeConfig::devnet()`, `devnet.toml`,
/// `devnet-config.toml`, the Docker devnet). Never a release network's id.
pub const DEV_CHAIN_ID: u64 = citrate_economics::genesis::DEVNET_CHAIN_ID;

impl Default for NodeConfig {
    fn default() -> Self {
        // Check for chain ID from environment variable, default to 40204
        let chain_id = std::env::var("CITRATE_CHAIN_ID")
            .ok()
            .and_then(|s| s.parse::<u64>().ok())
            .unwrap_or(40204);

        Self {
            chain: ChainConfig {
                chain_id,
                genesis_hash: None,
                block_time: 5,
                ghostdag_k: 18,
                genesis_profile: None,
                pba_hardening_height: None,
                agent_precompiles_height: None,
                exact_create_code_height: None,
                vrf_canonical_encoding_height: None,
                supply_hardening_height: None,
                storage_root_hardening_height: None,
                mpt_state_root_height: None,
                dev_profile: false,
                tok1b_rehearsal: None,
            },
            network: NetworkConfig {
                listen_addr: SocketAddr::from(([127, 0, 0, 1], 30303)),
                bootstrap_nodes: vec![],
                max_peers: 50,
                allowed_peers: vec![],
            },
            rpc: RpcConfig {
                enabled: true,
                listen_addr: SocketAddr::from(([127, 0, 0, 1], 8545)),
                ws_addr: SocketAddr::from(([127, 0, 0, 1], 8546)),
                allow_eth_send_transaction: false, // Secure default
                api_key: None,
                cors_origins: vec![], // Secure default: no CORS headers
                rest_api_key: None,
                trusted_proxies: vec![],
                allowed_hosts: vec![],
                serve_recent_state_tags: 0, // strict (chain#425)
            },
            storage: StorageConfig {
                data_dir: dirs::home_dir()
                    .unwrap_or_else(|| PathBuf::from("."))
                    .join(".citrate"),
                pruning: false,
                keep_blocks: 100000,
            },
            mining: MiningConfig {
                enabled: true,
                // Empty string means "no coinbase configured". The node will
                // skip block production unless --coinbase is provided on the CLI
                // or set in the config file. This prevents rewards going to 0x000.
                coinbase: String::new(),
                // Default block time — testnet target per CLAUDE.md is 1–2s.
                // Mainnet.toml explicitly overrides to 5s for conservatism,
                // so lowering the default doesn't affect mainnet.
                target_block_time: 1,
                min_gas_price: 1_000_000_000,
            },
            validator: ValidatorConfig::default(),
            vrf: VrfConfig::default(),
            checkpoint: CheckpointNodeConfig::default(),
            recovery: RecoveryConfig::default(),
        }
    }
}

impl NodeConfig {
    /// Validate the entire configuration
    /// Returns error if any subsystem constraints are violated
    pub fn validate(&self) -> Result<(), String> {
        // Validate validator configuration (fail-closed in production)
        self.validator.validate()?;
        // Spec 06 G11 (fed#465): the pruning-point walk reads pruned DAG
        // headers from the chain store, so a pruning chain store must keep at
        // least PRUNING_DEPTH chain-block headers below the applied tip.
        let depth = citrate_consensus::ghostdag::PRUNING_DEPTH;
        if self.storage.pruning && self.storage.keep_blocks < depth {
            return Err(format!(
                "[storage] keep_blocks = {} with pruning on is below PRUNING_DEPTH ({depth}): \
                 the G11 pruning-point walk reads chain-store headers that deep, so this node \
                 could refuse valid blocks. Set keep_blocks >= {depth} or pruning = false",
                self.storage.keep_blocks
            ));
        }
        Ok(())
    }

    /// Create devnet configuration (chain id [`DEV_CHAIN_ID`]).
    /// Chain ID can be overridden via CITRATE_CHAIN_ID environment variable
    pub fn devnet() -> Self {
        let mut config = Self::default();
        // Chain ID already set from env var in default(), only override if not set
        // A local dev chain never runs on a release network's chain id (the
        // release pin applies there and dev_profile is refused).
        if std::env::var("CITRATE_CHAIN_ID").is_err() {
            config.chain.chain_id = DEV_CHAIN_ID;
        }
        config.chain.genesis_profile = Some("default".to_string());
        // PBA-R2: dev profile enforces the hardened validity rules from genesis.
        config.chain.pba_hardening_height = Some(0);
        // Canonical ECVRF proof encoding from genesis on dev profiles.
        config.chain.vrf_canonical_encoding_height = Some(0);
        config.chain.dev_profile = true;
        config.mining.enabled = true;
        config.mining.target_block_time = 2; // Fast blocks for testing
                                             // C-02: Allow eth_sendTransaction only in devnet mode
        config.rpc.allow_eth_send_transaction = true;
        // WP-X.1: Permissive CORS in devnet
        config.rpc.cors_origins = vec!["*".to_string()];
        // Bind RPC to all interfaces so Tailscale/LAN peers can reach it
        config.rpc.listen_addr = SocketAddr::from(([0, 0, 0, 0], 8545));
        // WP-W.2: Permissive VRF in devnet (no strict verification)
        config.vrf.strict_vrf = false;
        config
    }

    /// Load from file
    pub fn from_file(path: &PathBuf) -> anyhow::Result<Self> {
        let content = std::fs::read_to_string(path)?;
        let config: NodeConfig = toml::from_str(&content)?;
        Ok(config)
    }

    /// Save to file
    #[allow(dead_code)]
    pub fn save(&self, path: &PathBuf) -> anyhow::Result<()> {
        let content = toml::to_string_pretty(self)?;
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent)?;
        }
        std::fs::write(path, content)?;
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Stage 1a: `[checkpoint] vote_depth` is optional (existing configs keep
    /// parsing, default D = 3 per spec §3) and overridable.
    #[test]
    fn checkpoint_vote_depth_defaults_and_parses() {
        let c: CheckpointNodeConfig =
            toml::from_str("interval = 2").expect("checkpoint table without vote_depth");
        assert_eq!(c.vote_depth, 3);
        assert_eq!(CheckpointNodeConfig::default().vote_depth, 3);
        let c: CheckpointNodeConfig =
            toml::from_str("interval = 2\nvote_depth = 5").expect("vote_depth override");
        assert_eq!(c.vote_depth, 5);
    }

    /// fed#465 (06 G11 storage dependency): the pruning-point walk falls back
    /// to chain-store headers, so a node that prunes its chain store must keep
    /// at least PRUNING_DEPTH (10,000) headers. Below that it can refuse valid
    /// blocks, so the node refuses the configuration at start-up.
    #[test]
    fn chain_store_pruning_below_pruning_depth_is_refused() {
        let depth = citrate_consensus::ghostdag::PRUNING_DEPTH;
        let mut c = NodeConfig::default();
        c.storage.pruning = true;
        c.storage.keep_blocks = depth - 1;
        let e = c.validate().expect_err("keep_blocks below PRUNING_DEPTH");
        assert!(e.contains("keep_blocks") && e.contains("10000"), "{e}");
        c.storage.keep_blocks = depth;
        c.validate().expect("keep_blocks = PRUNING_DEPTH is enough");
        c.storage.keep_blocks = 100_000;
        c.validate().expect("the default");
        // Not pruning: the chain store keeps everything, whatever keep_blocks says.
        c.storage.pruning = false;
        c.storage.keep_blocks = 1_000;
        c.validate().expect("pruning off");
    }

    #[test]
    fn test_default_config() {
        // Clear env var to ensure deterministic defaults
        std::env::remove_var("CITRATE_CHAIN_ID");

        let config = NodeConfig::default();

        assert_eq!(config.chain.chain_id, 40204);
        assert_eq!(config.chain.block_time, 5);
        assert_eq!(config.chain.ghostdag_k, 18);
        assert_eq!(config.chain.genesis_hash, None);

        assert!(config.rpc.enabled);
        assert_eq!(
            config.rpc.listen_addr,
            "127.0.0.1:8545".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(
            config.rpc.ws_addr,
            "127.0.0.1:8546".parse::<SocketAddr>().unwrap()
        );
        assert!(!config.rpc.allow_eth_send_transaction);
        assert!(config.rpc.cors_origins.is_empty());

        assert_eq!(config.network.max_peers, 50);
        assert_eq!(
            config.network.listen_addr,
            "127.0.0.1:30303".parse::<SocketAddr>().unwrap()
        );

        assert!(config.mining.enabled);
        assert_eq!(config.mining.target_block_time, 1);
        assert_eq!(config.mining.min_gas_price, 1_000_000_000);

        assert!(config.vrf.strict_vrf);
        assert!(!config.vrf.migration_mode);
    }

    #[test]
    fn test_devnet_config() {
        std::env::remove_var("CITRATE_CHAIN_ID");

        let config = NodeConfig::devnet();

        assert_eq!(config.chain.chain_id, DEV_CHAIN_ID);
        assert_eq!(config.mining.target_block_time, 2);
        assert!(config.mining.enabled);
        assert!(config.rpc.allow_eth_send_transaction);
        assert_eq!(config.rpc.cors_origins, vec!["*".to_string()]);
        assert_eq!(
            config.rpc.listen_addr,
            "0.0.0.0:8545".parse::<SocketAddr>().unwrap()
        );
        assert!(!config.vrf.strict_vrf);
    }

    #[test]
    fn test_config_serialization_roundtrip() {
        std::env::remove_var("CITRATE_CHAIN_ID");

        let original = NodeConfig::default();
        let toml_str = toml::to_string_pretty(&original).expect("serialize to TOML");
        let deserialized: NodeConfig = toml::from_str(&toml_str).expect("deserialize from TOML");

        assert_eq!(deserialized.chain.chain_id, original.chain.chain_id);
        assert_eq!(deserialized.chain.block_time, original.chain.block_time);
        assert_eq!(deserialized.chain.ghostdag_k, original.chain.ghostdag_k);
        assert_eq!(deserialized.rpc.enabled, original.rpc.enabled);
        assert_eq!(deserialized.rpc.listen_addr, original.rpc.listen_addr);
        assert_eq!(deserialized.rpc.ws_addr, original.rpc.ws_addr);
        assert_eq!(deserialized.network.max_peers, original.network.max_peers);
        assert_eq!(deserialized.mining.enabled, original.mining.enabled);
        assert_eq!(
            deserialized.mining.target_block_time,
            original.mining.target_block_time
        );
        assert_eq!(deserialized.storage.pruning, original.storage.pruning);
        assert_eq!(
            deserialized.storage.keep_blocks,
            original.storage.keep_blocks
        );
        assert_eq!(deserialized.vrf.strict_vrf, original.vrf.strict_vrf);
        assert_eq!(
            deserialized.checkpoint.interval,
            original.checkpoint.interval
        );
    }

    #[test]
    fn test_validator_config_production() {
        let validators = vec!["aabbccdd".to_string()];
        let config = ValidatorConfig::production(validators.clone());

        assert!(config.production_mode);
        assert_eq!(config.validators, validators);
        assert_eq!(config.ipfs_api_url, "http://127.0.0.1:5001");
        assert_eq!(config.check_interval_secs, 3600);
        assert_eq!(config.grace_period_hours, 24);
    }

    #[test]
    fn test_validator_config_validate_requires_validators() {
        // Production mode with empty validators should fail
        let config = ValidatorConfig {
            production_mode: true,
            validators: vec![],
            ..ValidatorConfig::default()
        };
        let result = config.validate();
        assert!(result.is_err());
        assert!(result.unwrap_err().contains("FAIL-CLOSED"));

        // Production mode with validators should succeed
        let config = ValidatorConfig::production(vec!["aabb".to_string()]);
        assert!(config.validate().is_ok());

        // Non-production mode with empty validators should succeed
        let config = ValidatorConfig::default();
        assert!(config.validate().is_ok());
    }

    #[test]
    fn test_team_testnet_toml_parses() {
        // Verify the team-testnet.toml file is valid against NodeConfig
        let toml_content = include_str!("../config/team-testnet.toml");
        let config: NodeConfig =
            toml::from_str(toml_content).expect("team-testnet.toml must parse as valid NodeConfig");

        assert_eq!(config.chain.chain_id, 40204);
        assert_eq!(config.chain.block_time, 2);
        assert_eq!(config.chain.ghostdag_k, 18);
        assert_eq!(
            config.chain.genesis_profile.as_deref(),
            Some("team_testnet")
        );

        assert_eq!(
            config.network.listen_addr,
            "0.0.0.0:30303".parse::<SocketAddr>().unwrap()
        );
        assert_eq!(config.network.max_peers, 20);
        assert!(config.network.bootstrap_nodes.is_empty());

        assert!(config.rpc.enabled);
        // PBA-L1a-012: the team profile used to serve unsigned
        // eth_sendTransaction on 0.0.0.0:8545 (chain 40204). It is now
        // loopback-only with unsigned send disabled.
        assert!(!config.rpc.allow_eth_send_transaction);
        assert!(config.rpc.listen_addr.ip().is_loopback());
        assert!(config.rpc.ws_addr.ip().is_loopback());
        // Team/public configs must use explicit origins, not wildcard
        assert_eq!(
            config.rpc.cors_origins,
            vec![
                "http://localhost:3000".to_string(),
                "https://citrate.ai".to_string(),
                "https://explorer.citrate.ai".to_string(),
            ]
        );
        assert!(
            !config.rpc.cors_origins.contains(&"*".to_string()),
            "Team/public configs must not use wildcard CORS"
        );

        assert!(config.mining.enabled);
        assert_eq!(config.mining.target_block_time, 2);

        assert!(!config.validator.production_mode);
        assert!(config.vrf.strict_vrf);
        assert!(!config.vrf.migration_mode);

        assert_eq!(config.checkpoint.interval, 50);
        assert_eq!(config.checkpoint.committee_size, 10);
        assert_eq!(config.checkpoint.quorum_threshold, 7);
    }

    #[test]
    fn test_testnet_toml_parses_with_strict_vrf() {
        let toml_content = include_str!("../config/testnet.toml");
        let config: NodeConfig =
            toml::from_str(toml_content).expect("testnet.toml must parse as valid NodeConfig");

        assert_eq!(config.chain.chain_id, 40204);
        assert_eq!(config.chain.block_time, 1);
        assert!(config.rpc.enabled);
        assert!(config.vrf.strict_vrf);
        assert!(!config.vrf.migration_mode);
    }

    #[test]
    fn test_mainnet_toml_parses_with_strict_vrf() {
        let toml_content = include_str!("../config/mainnet.toml");
        let config: NodeConfig =
            toml::from_str(toml_content).expect("mainnet.toml must parse as valid NodeConfig");

        assert_eq!(config.chain.chain_id, 40204);
        assert!(config.validator.production_mode);
        assert!(config.vrf.strict_vrf);
        assert!(!config.vrf.migration_mode);
    }

    #[test]
    fn test_genesis_profile_none_by_default() {
        std::env::remove_var("CITRATE_CHAIN_ID");
        let config = NodeConfig::default();
        assert!(config.chain.genesis_profile.is_none());
    }

    #[test]
    fn test_devnet_uses_default_genesis_profile() {
        std::env::remove_var("CITRATE_CHAIN_ID");
        let config = NodeConfig::devnet();
        assert_eq!(config.chain.genesis_profile.as_deref(), Some("default"));
    }

    /// Only local dev profiles opt out of the release-pinned activation
    /// height; every shipped network profile leaves `dev_profile` off.
    #[test]
    fn only_dev_profiles_opt_out_of_the_release_pin() {
        let dev: NodeConfig =
            toml::from_str(include_str!("../config/devnet.toml")).expect("devnet");
        assert!(dev.chain.dev_profile);
        let dev2: NodeConfig =
            toml::from_str(include_str!("../../devnet-config.toml")).expect("devnet-config");
        assert!(dev2.chain.dev_profile);
        assert!(NodeConfig::devnet().chain.dev_profile);
        assert!(!NodeConfig::default().chain.dev_profile);
        for (name, src) in [
            ("testnet.toml", include_str!("../config/testnet.toml")),
            (
                "testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            ("mainnet.toml", include_str!("../config/mainnet.toml")),
            (
                "team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
        ] {
            let c: NodeConfig = toml::from_str(src).unwrap_or_else(|e| panic!("{name}: {e}"));
            assert!(
                !c.chain.dev_profile,
                "{name} must not opt out of the release pin"
            );
        }
    }

    /// R2: the node resolves the activation height through the ONE shared
    /// resolver (env override, else `[chain] pba_hardening_height`) and
    /// publishes it before constructing any gated component.
    #[test]
    fn pba_r2_node_uses_the_shared_resolver_before_components() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_consensus::hardening::init_pba_hardening_for_genesis(")
            .expect("start_node must publish via init_pba_hardening_for_genesis (the chain pin unless the loaded genesis has its own)");
        // The pin-unaware resolver would skip the release pin.
        assert!(!body.contains("hardening::init_pba_hardening_height("));
        // The chain id the pin keys on is checked against CITRATE_CHAIN_ID first.
        let chain_check = body
            .find("hardening::check_chain_id_env(")
            .expect("start_node must check CITRATE_CHAIN_ID against the config");
        assert!(chain_check < init);
        // Executors take the configured chain id, never the env default.
        assert!(!main.contains("Executor::with_storage("));
        for ctor in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "SyncManager::new(",
            "GossipProtocol::new(",
        ] {
            let at = body
                .find(ctor)
                .unwrap_or_else(|| panic!("{ctor} in start_node"));
            assert!(init < at, "activation must be published before {ctor}");
        }
        assert!(
            !main.contains("activation::set_pba_hardening_height(config.chain"),
            "no second publication path that bypasses the env override"
        );
    }

    /// Every node profile shipped in the repository, with its path.
    fn shipped_profiles() -> [(&'static str, &'static str); 14] {
        [
            (
                "node/config/devnet.toml",
                include_str!("../config/devnet.toml"),
            ),
            (
                "node/config/mainnet.toml",
                include_str!("../config/mainnet.toml"),
            ),
            (
                "node/config/testnet.toml",
                include_str!("../config/testnet.toml"),
            ),
            (
                "node/config/testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            (
                "node/config/team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
            (
                "node/config/testnet-validator.toml",
                include_str!("../config/testnet-validator.toml"),
            ),
            (
                "node/config/testnet-bootstrap.toml",
                include_str!("../config/testnet-bootstrap.toml"),
            ),
            (
                "node/config/testnet-1.toml",
                include_str!("../config/testnet-1.toml"),
            ),
            (
                "node/config/testnet-2.toml",
                include_str!("../config/testnet-2.toml"),
            ),
            (
                "node/config/testnet-boot-1.toml",
                include_str!("../config/testnet-boot-1.toml"),
            ),
            (
                "node/config/testnet-boot-2.toml",
                include_str!("../config/testnet-boot-2.toml"),
            ),
            (
                "node/config/testnet-boot-3.toml",
                include_str!("../config/testnet-boot-3.toml"),
            ),
            (
                "devnet-config.toml",
                include_str!("../../devnet-config.toml"),
            ),
            (
                "testnet-config.toml",
                include_str!("../../testnet-config.toml"),
            ),
        ]
    }

    /// The exact-created-code height is published through its one resolver
    /// before any execution or consensus component exists, and no shipped
    /// profile schedules it.
    #[test]
    fn exact_code_is_published_first_and_unset_in_every_shipped_profile() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_execution::exact_code::init_for_genesis(")
            .expect("start_node must publish the exact-created-code height");
        for ctor in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "ConsensusManifest::for_node(",
        ] {
            let at = body
                .find(ctor)
                .unwrap_or_else(|| panic!("{ctor} in start_node"));
            assert!(
                init < at,
                "exact-created-code height must be published before {ctor}"
            );
        }
        assert!(
            !main.contains("set_exact_create_code_height("),
            "one publication path"
        );
        assert_eq!(NodeConfig::default().chain.exact_create_code_height, None);
        assert_eq!(NodeConfig::devnet().chain.exact_create_code_height, None);
        for (name, text) in shipped_profiles() {
            assert!(
                !text.contains("exact_create_code_height"),
                "{name} must not schedule the exact-created-code rule"
            );
        }
        let base = include_str!("../config/devnet.toml");
        let with = base.replacen("[chain]", "[chain]\nexact_create_code_height = 0", 1);
        let cfg: NodeConfig = toml::from_str(&with).expect("key parses");
        assert_eq!(cfg.chain.exact_create_code_height, Some(0));
    }

    /// HUP-S7.2: the agent precompile fork height is published through its one
    /// resolver before any execution or consensus component exists, there is
    /// no second publication path, and no shipped profile schedules it.
    #[test]
    fn agent_fork_is_published_first_and_unset_in_every_shipped_profile() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_execution::agent_fork::init_for_chain(")
            .expect("start_node must publish the agent fork height");
        for ctor in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "ConsensusManifest::for_node(",
        ] {
            let at = body
                .find(ctor)
                .unwrap_or_else(|| panic!("{ctor} in start_node"));
            assert!(
                init < at,
                "agent fork height must be published before {ctor}"
            );
        }
        assert!(
            !main.contains("set_agent_precompiles_height("),
            "one publication path"
        );
        assert_eq!(NodeConfig::default().chain.agent_precompiles_height, None);
        assert_eq!(NodeConfig::devnet().chain.agent_precompiles_height, None);
        for (name, text) in shipped_profiles() {
            assert!(
                !text.contains("agent_precompiles_height"),
                "{name} must not schedule the agent precompile fork"
            );
        }
    }

    /// The supply hardening fork height is published through its one resolver
    /// before any execution component exists, there is no second publication
    /// path, no shipped profile schedules it, and the key parses.
    #[test]
    fn supply_hardening_is_published_first_and_unset_in_every_shipped_profile() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_execution::supply_hardening::init_for_genesis(")
            .expect("start_node must publish the supply hardening height");
        for ctor in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "ConsensusManifest::for_node(",
        ] {
            let at = body
                .find(ctor)
                .unwrap_or_else(|| panic!("{ctor} in start_node"));
            assert!(init < at, "supply hardening height published before {ctor}");
        }
        assert!(
            !main.contains("set_supply_hardening_height("),
            "one publication path"
        );
        assert_eq!(NodeConfig::default().chain.supply_hardening_height, None);
        assert_eq!(NodeConfig::devnet().chain.supply_hardening_height, None);
        for (name, text) in [
            (
                "node/config/devnet.toml",
                include_str!("../config/devnet.toml"),
            ),
            (
                "node/config/mainnet.toml",
                include_str!("../config/mainnet.toml"),
            ),
            (
                "node/config/testnet.toml",
                include_str!("../config/testnet.toml"),
            ),
            (
                "node/config/testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            (
                "node/config/team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
            (
                "devnet-config.toml",
                include_str!("../../devnet-config.toml"),
            ),
            (
                "testnet-config.toml",
                include_str!("../../testnet-config.toml"),
            ),
        ] {
            assert!(
                !text.contains("supply_hardening_height"),
                "{name} must not schedule the supply hardening fork"
            );
        }
        let base = include_str!("../config/devnet.toml");
        let with = base.replacen("[chain]", "[chain]\nsupply_hardening_height = 12", 1);
        let cfg: NodeConfig = toml::from_str(&with).expect("key parses");
        assert_eq!(cfg.chain.supply_hardening_height, Some(12));
    }

    /// The storage-root hardening height is published through its one resolver
    /// before state is hydrated or any execution component exists, there is no
    /// second publication path, no shipped profile schedules it, and the key
    /// parses (including `0` for a new genesis).
    #[test]
    fn storage_root_hardening_is_published_first_and_unset_in_every_shipped_profile() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        assert!(
            include_str!("boot_state.rs").contains("storage.state.get_all_storage()"),
            "hydrate_state_db reads the stored slots"
        );
        let init = body
            .find("citrate_execution::storage_root_hardening::init_for_genesis(")
            .expect("start_node must publish the storage root hardening height");
        for marker in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "ConsensusManifest::for_node(",
            // Hydration moved into boot_state::hydrate_state_db (S1-5);
            // start_node's call to it is the hydration point.
            "boot_state::hydrate_state_db(",
        ] {
            let at = body
                .find(marker)
                .unwrap_or_else(|| panic!("{marker} in start_node"));
            assert!(
                init < at,
                "storage root hardening height published before {marker}"
            );
        }
        assert!(
            !main.contains("set_storage_root_hardening_height("),
            "one publication path"
        );
        assert_eq!(
            NodeConfig::default().chain.storage_root_hardening_height,
            None
        );
        assert_eq!(
            NodeConfig::devnet().chain.storage_root_hardening_height,
            None
        );
        for (name, text) in [
            (
                "node/config/devnet.toml",
                include_str!("../config/devnet.toml"),
            ),
            (
                "node/config/mainnet.toml",
                include_str!("../config/mainnet.toml"),
            ),
            (
                "node/config/testnet.toml",
                include_str!("../config/testnet.toml"),
            ),
            (
                "node/config/testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            (
                "node/config/team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
            (
                "devnet-config.toml",
                include_str!("../../devnet-config.toml"),
            ),
            (
                "testnet-config.toml",
                include_str!("../../testnet-config.toml"),
            ),
        ] {
            assert!(
                !text.contains("storage_root_hardening_height"),
                "{name} must not schedule the storage root hardening fork"
            );
        }
        let base = include_str!("../config/devnet.toml");
        let with = base.replacen("[chain]", "[chain]\nstorage_root_hardening_height = 0", 1);
        let cfg: NodeConfig = toml::from_str(&with).expect("key parses");
        assert_eq!(cfg.chain.storage_root_hardening_height, Some(0));
    }

    /// CV-14: the MPT state root height is published in start_node before any
    /// state is hydrated or rooted, from one publication path, and no shipped
    /// profile schedules it (it is an r1007 genesis rule: the r1007 genesis
    /// entry, or `mpt_state_root_height = 0` on a new devnet, sets it).
    #[test]
    fn mpt_state_root_is_published_first_and_unset_in_every_shipped_profile() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_execution::mpt_state_root::init_for_genesis(")
            .expect("start_node must publish the MPT state root height");
        for marker in [
            "GhostDag::new(",
            "Executor::with_storage_and_chain_id(",
            "ConsensusManifest::for_node(",
            "boot_state::hydrate_state_db(",
        ] {
            let at = body
                .find(marker)
                .unwrap_or_else(|| panic!("{marker} in start_node"));
            assert!(init < at, "MPT state root height published before {marker}");
        }
        assert!(
            !main.contains("set_mpt_state_root_height("),
            "one publication path"
        );
        assert_eq!(NodeConfig::default().chain.mpt_state_root_height, None);
        assert_eq!(NodeConfig::devnet().chain.mpt_state_root_height, None);
        for (name, text) in [
            (
                "node/config/devnet.toml",
                include_str!("../config/devnet.toml"),
            ),
            (
                "node/config/mainnet.toml",
                include_str!("../config/mainnet.toml"),
            ),
            (
                "node/config/testnet.toml",
                include_str!("../config/testnet.toml"),
            ),
            (
                "node/config/testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            (
                "node/config/team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
            (
                "devnet-config.toml",
                include_str!("../../devnet-config.toml"),
            ),
            (
                "testnet-config.toml",
                include_str!("../../testnet-config.toml"),
            ),
        ] {
            assert!(
                !text.contains("mpt_state_root_height"),
                "{name} must not schedule the MPT state root"
            );
        }
        let base = include_str!("../config/devnet.toml");
        let with = base.replacen("[chain]", "[chain]\nmpt_state_root_height = 0", 1);
        let cfg: NodeConfig = toml::from_str(&with).expect("key parses");
        assert_eq!(cfg.chain.mpt_state_root_height, Some(0));
    }

    /// r1007 genesis rule (CV-14, lead decision 2026-11-09): activation 0 roots
    /// block 0 itself under the MPT rule, so the rule must be published before
    /// a genesis is BUILT, not only before start_node hydrates. Every function
    /// in main.rs that builds a genesis publishes it first (through
    /// `publish_mpt_rule_for_genesis_build`, which resolves it for the genesis
    /// the build is meant to produce).
    #[test]
    fn every_genesis_build_publishes_the_mpt_rule_first() {
        let main = include_str!("main.rs");
        let mut builds = 0;
        for needle in [
            "initialize_genesis_state(",
            "initialize_genesis_state_with_profile(",
        ] {
            for (at, _) in main.match_indices(needle) {
                // Skip the `use` line and the helper's own definition.
                let line_start = main[..at].rfind('\n').map_or(0, |i| i + 1);
                let line = &main[line_start..at];
                if line.trim_start().starts_with("use ") || line.contains("fn ") {
                    continue;
                }
                let fn_start = main[..at].rfind("fn ").expect("inside a function");
                let before = &main[fn_start..at];
                assert!(
                    before.contains("publish_mpt_rule_for_genesis_build(")
                        || before.contains("citrate_execution::mpt_state_root::init_for_genesis("),
                    "the genesis build at byte {at} of main.rs does not publish the MPT \
                         state root rule first"
                );
                builds += 1;
            }
        }
        // init_chain, ensure_genesis_block (node_main and run_devnet both build
        // through it since chain#490) and the canonical-recovery scratch build.
        assert!(builds >= 3, "found {builds} genesis builds in main.rs");
    }

    /// The canonical VRF encoding height is published in start_node before
    /// the DAG store (which captures it through its selector) is built, from
    /// one publication path. Release profiles leave it to the release pin;
    /// the dev profiles schedule it from genesis.
    #[test]
    fn vrf_encoding_is_published_first_and_only_dev_profiles_set_it() {
        let main = include_str!("main.rs");
        let start = main.find("async fn start_node(").expect("start_node");
        let body = &main[start..];
        let init = body
            .find("citrate_consensus::vrf_encoding::init_for_genesis(")
            .expect("start_node must publish the canonical VRF encoding height");
        for ctor in ["DagStore::", "ConsensusManifest::for_node("] {
            let at = body
                .find(ctor)
                .unwrap_or_else(|| panic!("{ctor} in start_node"));
            assert!(
                init < at,
                "VRF encoding height must be published before {ctor}"
            );
        }
        assert!(
            !main.contains("set_vrf_canonical_encoding_height("),
            "one publication path"
        );
        assert_eq!(
            NodeConfig::default().chain.vrf_canonical_encoding_height,
            None
        );
        assert_eq!(
            NodeConfig::devnet().chain.vrf_canonical_encoding_height,
            Some(0)
        );
        for (name, text) in [
            (
                "node/config/mainnet.toml",
                include_str!("../config/mainnet.toml"),
            ),
            (
                "node/config/testnet.toml",
                include_str!("../config/testnet.toml"),
            ),
            (
                "node/config/testnet-beta.toml",
                include_str!("../config/testnet-beta.toml"),
            ),
            (
                "node/config/team-testnet.toml",
                include_str!("../config/team-testnet.toml"),
            ),
            (
                "testnet-config.toml",
                include_str!("../../testnet-config.toml"),
            ),
        ] {
            assert!(
                !text.contains("vrf_canonical_encoding_height"),
                "{name} must not set the canonical VRF encoding height"
            );
        }
        for (name, text) in [
            (
                "node/config/devnet.toml",
                include_str!("../config/devnet.toml"),
            ),
            (
                "devnet-config.toml",
                include_str!("../../devnet-config.toml"),
            ),
        ] {
            let cfg: NodeConfig = toml::from_str(text).expect("dev profile parses");
            assert_eq!(
                cfg.chain.vrf_canonical_encoding_height,
                Some(0),
                "{name} schedules canonical VRF encoding from genesis"
            );
        }
    }

    /// The new key parses, and a TOML without it keeps the fork unset.
    #[test]
    fn agent_fork_key_parses() {
        let base = include_str!("../config/devnet.toml");
        let cfg: NodeConfig = toml::from_str(base).expect("devnet profile parses");
        assert_eq!(cfg.chain.agent_precompiles_height, None);
        let with = base.replacen("[chain]", "[chain]\nagent_precompiles_height = 12", 1);
        let cfg: NodeConfig = toml::from_str(&with).expect("key parses");
        assert_eq!(cfg.chain.agent_precompiles_height, Some(12));
    }
}

/// PBA-R2 release-prep finding: a node configured ONLY through the
/// `CITRATE_PBA_HARDENING_HEIGHT` env override must activate every gated rule
/// (consensus-layer and execution-layer) at the same height as a node
/// configured through `[chain].pba_hardening_height`, or it forks at H.
#[cfg(test)]
mod pba_activation_env_tests {
    use super::*;
    use citrate_consensus::hardening::{
        init_pba_hardening_height, resolve_pba_hardening_height, set_pba_hardening_height,
        PbaHardening, PBA_HARDENING_ENV,
    };
    use citrate_consensus::types::{BlockBuilder, Hash, PublicKey, Signature, Transaction};
    use citrate_execution::revm_adapter::{
        execute_contract_call_with_context, BlockContext, ValueSemantics,
    };
    use citrate_execution::types::{
        AccessPolicy, Address, ModelId, ModelMetadata, ModelState, UsageStats,
    };
    use citrate_execution::{Executor, StateDB};
    use primitive_types::U256;
    use std::sync::Arc;

    /// Far above every height other node unit tests use, so publishing it
    /// process-wide cannot change their behaviour.
    const H: u64 = 5_000_000;

    /// Serialises the two tests that mutate `CITRATE_PBA_HARDENING_HEIGHT`.
    static ENV_LOCK: std::sync::Mutex<()> = std::sync::Mutex::new(());

    fn staticcall_ok(target: [u8; 20], block_number: u64) -> bool {
        let state = Arc::new(StateDB::new());
        let caller = Address([0x11; 20]);
        let fwd = Address([0x22; 20]);
        state
            .accounts
            .set_balance(caller, U256::from(10u64).pow(U256::from(18u64)));
        let mut code = vec![0x36, 0x5f, 0x5f, 0x37, 0x60, 0x20, 0x5f, 0x36, 0x5f, 0x73];
        code.extend_from_slice(&target);
        code.extend_from_slice(&[0x5a, 0xfa, 0x60, 0x20, 0x52, 0x60, 0x40, 0x5f, 0xf3]);
        state.set_code(fwd, code);
        let (out, _, _) = execute_contract_call_with_context(
            state,
            caller,
            fwd,
            vec![0xAB; 4],
            U256::zero(),
            5_000_000,
            U256::from(1_000_000_000u64),
            40204,
            block_number,
            1_000_000,
            BlockContext::default(),
            None,
            None,
            None,
            ValueSemantics::RevmAuthoritative,
        )
        .expect("forwarder executes");
        out[63] == 1
    }

    async fn inference_status(height: u64) -> bool {
        let state = Arc::new(StateDB::new());
        let sender = PublicKey::new([0x5A; 32]);
        let from = citrate_execution::address_utils::normalize_address(&sender);
        state
            .accounts
            .set_balance(from, U256::from(10u64).pow(U256::from(21u64)));
        let mid = ModelId(Hash::new([0x4D; 32]));
        state
            .register_model(
                mid,
                ModelState {
                    owner: Address([0xAA; 20]),
                    model_hash: Hash::new([1; 32]),
                    version: 1,
                    metadata: ModelMetadata::default(),
                    access_policy: AccessPolicy::Public,
                    usage_stats: UsageStats::default(),
                },
            )
            .expect("model");
        let exec = Executor::new(state);
        let mut data = vec![0x02, 0, 0, 0];
        data.extend_from_slice(mid.0.as_bytes());
        let tx = Transaction {
            hash: Hash::new([0x19; 32]),
            from: sender,
            to: Some(PublicKey::new([0x77; 32])),
            gas_limit: 2_000_000,
            gas_price: 1_000_000_000,
            data,
            signature: Signature::new([1; 64]),
            chain_id: Some(40204),
            ..Default::default()
        };
        let blk = BlockBuilder::new()
            .hash(Hash::new([7; 32]))
            .parent(Hash::default())
            .height(height)
            .timestamp(1_000_000)
            .build_unhashed();
        exec.execute_transaction(&blk, &tx)
            .await
            .expect("executes")
            .status
    }

    #[tokio::test]
    async fn env_override_activates_every_gated_path() {
        // Config says "unset"; only the env override schedules H.
        let cfg = NodeConfig::default();
        assert_eq!(cfg.chain.pba_hardening_height, None);
        let resolved = {
            let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
            std::env::set_var(PBA_HARDENING_ENV, H.to_string());
            // Exactly what start_node does: resolve (env over TOML) and publish.
            let r = init_pba_hardening_height(cfg.chain.pba_hardening_height);
            std::env::remove_var(PBA_HARDENING_ENV);
            r
        };
        assert_eq!(resolved, Ok(Some(H)), "env override must be honoured");

        // Consensus-layer view (CHAIN-CONS rules) and execution-layer view
        // read the SAME store.
        assert!(PbaHardening::from_process().active_at(H));
        assert!(!PbaHardening::from_process().active_at(H - 1));
        assert!(citrate_execution::activation::pba_hardening_active(H));
        assert!(!citrate_execution::activation::pba_hardening_active(H - 1));

        // PBA-L1a-022 (REVM bridge flag, shared by -013 and -025): reserved
        // precompile call fails from H, legacy below.
        let mut reserved = [0u8; 20];
        reserved[18] = 0x01;
        reserved[19] = 0x04;
        assert!(staticcall_ok(reserved, H - 1), "legacy below H");
        assert!(!staticcall_ok(reserved, H), "hardened from H");

        // PBA-L1a-019 (executor): in-consensus inference reverts from H.
        assert!(inference_status(H - 1).await, "legacy below H");
        assert!(!inference_status(H).await, "hardened from H");

        set_pba_hardening_height(None);
    }

    #[test]
    fn env_override_off_and_garbage() {
        let mut cfg = NodeConfig::default();
        cfg.chain.pba_hardening_height = Some(10);
        let _g = ENV_LOCK.lock().unwrap_or_else(|e| e.into_inner());
        std::env::set_var(PBA_HARDENING_ENV, "off");
        let off = resolve_pba_hardening_height(cfg.chain.pba_hardening_height);
        std::env::set_var(PBA_HARDENING_ENV, "soon");
        let bad = resolve_pba_hardening_height(cfg.chain.pba_hardening_height);
        std::env::remove_var(PBA_HARDENING_ENV);
        assert_eq!(off, Ok(None));
        assert!(bad.is_err(), "unparseable override must abort start-up");
        assert_eq!(
            resolve_pba_hardening_height(cfg.chain.pba_hardening_height),
            Ok(Some(10))
        );
    }

    /// The network cut's soak node template (scripts/genesis/tok1b/network_cut.py) is a
    /// complete config: it parses, names the compiled TOK1B genesis and profile on 40204, and
    /// carries no rehearsal section.
    #[test]
    fn the_tok1b_network_cut_template_parses_and_names_the_compiled_genesis() {
        let cfg: NodeConfig =
            toml::from_str(include_str!("../config/tok1b.toml")).expect("tok1b.toml parses");
        assert_eq!(cfg.chain.chain_id, citrate_consensus::tok1b_cut::CHAIN_ID);
        assert_eq!(cfg.chain.genesis_profile.as_deref(), Some("tok1b"));
        assert_eq!(
            cfg.chain.genesis_hash.as_deref(),
            Some(format!("0x{}", hex::encode(citrate_consensus::tok1b_cut::GENESIS)).as_str())
        );
        assert!(cfg.chain.tok1b_rehearsal.is_none());
        assert!(!cfg.mining.enabled);
        assert!(!cfg.network.bootstrap_nodes.is_empty());
        // The compiled TOK1B chain parameters: the template's [checkpoint] repeats them (the node
        // refuses a section that differs) and its slot is the compiled slot.
        let p = citrate_consensus::genesis_params::chain_params_for_genesis(
            citrate_consensus::tok1b_cut::CHAIN_ID,
            &citrate_consensus::tok1b_cut::GENESIS,
        )
        .expect("the TOK1B genesis compiles its chain parameters");
        crate::genesis::check_checkpoint_params(Some(&p), &cfg.checkpoint)
            .expect("the template repeats the compiled checkpoint values");
        assert_eq!(cfg.chain.block_time, p.slot_duration_secs);
        assert_eq!(cfg.mining.target_block_time, p.slot_duration_secs);
    }
}
