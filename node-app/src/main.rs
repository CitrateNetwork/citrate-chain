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
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::Arc;
use tracing::{error, info, warn};

use axum::{response::IntoResponse, routing::get, Router};
use citrate_api::{ApiService, RpcConfig};
use citrate_execution::executor::DEFAULT_CHAIN_ID;
use citrate_execution::precompiles::inference::InferenceMode;
use citrate_execution::{Executor, StateDB};
use citrate_network::peer::{PeerManager, PeerManagerConfig};
use citrate_sequencer::fee_exempt_guard;
use citrate_sequencer::mempool::{Mempool, MempoolConfig};
use citrate_storage::pruning::PruningConfig;
use citrate_storage::StorageManager;
use prometheus::{gather, Encoder, TextEncoder};

/// REM-N-03 / WP-H1.2: resolve the inference determinism mode from
/// command-line arguments. The opt-out flag
/// `--allow-nondeterministic-inference` is gated behind the `dev-mode`
/// cargo feature: release / production builds do not even compile
/// the flag, so an operator cannot disable the C-01 gate by accident.
fn resolve_inference_mode(args: &[String]) -> InferenceMode {
    let production_default = Executor::production_inference_mode();
    #[cfg(feature = "dev-mode")]
    {
        if args
            .iter()
            .any(|a| a == "--allow-nondeterministic-inference")
        {
            warn!(
                "REM-N-03: --allow-nondeterministic-inference is set; \
                 the 0x0101 / 0x0102 inference precompiles will run \
                 non-deterministic FP code. This is a devnet-only \
                 opt-out and MUST NOT be used on mainnet validators."
            );
            return InferenceMode::AllowNonDeterministic;
        }
    }
    #[cfg(not(feature = "dev-mode"))]
    {
        if args
            .iter()
            .any(|a| a == "--allow-nondeterministic-inference")
        {
            warn!(
                "REM-N-03: --allow-nondeterministic-inference is only \
                 available in builds compiled with the `dev-mode` \
                 feature; ignoring on this production build."
            );
        }
    }
    production_default
}

fn resolve_data_dir(
    override_dir: Option<PathBuf>,
    home_dir: Option<PathBuf>,
    is_windows: bool,
) -> PathBuf {
    override_dir.unwrap_or_else(|| {
        if is_windows {
            home_dir
                .unwrap_or_else(|| PathBuf::from("."))
                .join(".citrate")
                .join("node-app")
        } else {
            PathBuf::from("/data")
        }
    })
}
fn data_dir() -> PathBuf {
    resolve_data_dir(
        std::env::var_os("CITRATE_DATA_DIR").map(PathBuf::from),
        dirs::home_dir(),
        cfg!(windows),
    )
}

fn rpc_addr() -> SocketAddr {
    std::env::var("CITRATE_RPC_ADDR")
        .ok()
        .and_then(|s| s.parse().ok())
        // WP-X.1: Default to loopback (was 0.0.0.0 — exposed to all interfaces)
        .unwrap_or_else(|| SocketAddr::from(([127, 0, 0, 1], 8545)))
}

fn metrics_addr() -> SocketAddr {
    std::env::var("CITRATE_METRICS_ADDR")
        .ok()
        .and_then(|s| s.parse().ok())
        .unwrap_or_else(|| SocketAddr::from(([0, 0, 0, 0], 9100)))
}

async fn metrics_handler() -> impl IntoResponse {
    let encoder = TextEncoder::new();
    let metric_families = gather();
    let mut buf = Vec::new();
    if let Err(e) = encoder.encode(&metric_families, &mut buf) {
        return (
            axum::http::StatusCode::INTERNAL_SERVER_ERROR,
            format!("encode error: {}", e),
        );
    }
    (
        axum::http::StatusCode::OK,
        String::from_utf8(buf).unwrap_or_default(),
    )
}

#[tokio::main(flavor = "multi_thread")]
async fn main() -> Result<()> {
    // Logging
    tracing_subscriber::fmt()
        .with_env_filter(std::env::var("RUST_LOG").unwrap_or_else(|_| "info,citrate=info".into()))
        .with_target(false)
        .init();

    // Storage
    let data_dir = data_dir();
    std::fs::create_dir_all(&data_dir)?;
    let pruning = PruningConfig::default();
    let storage = Arc::new(StorageManager::new(&data_dir, pruning)?);

    // Executor — REM-N-03 / WP-H1.2: production default is
    // `InferenceMode::Strict`. Devnet may opt in to non-deterministic
    // inference via `--allow-nondeterministic-inference`, but only
    // when the binary was built with `--features dev-mode`.
    let cli_args: Vec<String> = std::env::args().collect();
    let inference_mode = resolve_inference_mode(&cli_args);
    let chain_id = std::env::var("CITRATE_CHAIN_ID")
        .ok()
        .and_then(|s| s.parse::<u64>().ok())
        .unwrap_or(DEFAULT_CHAIN_ID);
    // PBA-R2: honour the fleet activation height (CITRATE_PBA_HARDENING_HEIGHT)
    // so eth_call / eth_estimateGas apply the same rules as the node.
    let pba = citrate_execution::activation::init_pba_hardening_for_chain(chain_id, None, false)
        .map_err(|e| anyhow::anyhow!("{}", e))?;
    info!("PBA hardening activation: {}", pba.describe());
    // HUP-S7.2: the agent precompile fork height, through the node's resolver
    // (release pin for 40204; CITRATE_AGENT_PRECOMPILES_HEIGHT on dev chains),
    // so eth_call sees the same precompile set as the node at every height.
    let (agent_fork_height, agent_fork_source) =
        citrate_execution::agent_fork::init_for_chain(chain_id, None)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
    match agent_fork_height {
        Some(h) => info!(
            "Agent precompile fork active from height {} (source: {})",
            h, agent_fork_source
        ),
        None => info!(
            "Agent precompile fork not scheduled (source: {})",
            agent_fork_source
        ),
    }
    // The rules are keyed by the chain's block 0 (citrate_consensus::hardening::
    // genesis_rule_pin), read from this data directory like the node does.
    let genesis: Option<[u8; 32]> = storage
        .blocks
        .get_block_by_height(0)
        .ok()
        .flatten()
        .map(|h| *h.as_bytes());
    // N1-4: this RPC server does not rebuild a TOK1B REHEARSAL block 0 (the node does), so a
    // rehearsal data directory is refused rather than served under other rules.
    if data_dir.join("TOK1B_REHEARSAL_GENESIS").exists() {
        anyhow::bail!(
            "{} holds a TOK1B rehearsal genesis; serve it through the rehearsal node's own RPC",
            data_dir.display()
        );
    }
    // TOK1B consensus hardening (strict 0x0120, and the 0x0123 ML-DSA-65 precompile),
    // published from the same genesis table as the node so eth_call and gas
    // estimation see the same precompile set as block execution.
    let tok1b = citrate_consensus::tok1b_hardening::init_for_genesis(chain_id, genesis.as_ref());
    info!(
        "TOK1B hardening (strict ed25519, 0x0123 ML-DSA-65): {}",
        tok1b
    );
    // Supply hardening fork height, same resolver as the node, so eth_call
    // applies the same fee accounting as block execution.
    let (supply_height, supply_source) =
        citrate_execution::supply_hardening::init_for_genesis(chain_id, genesis.as_ref(), None)
            .map_err(|e| anyhow::anyhow!("{}", e))?;
    match supply_height {
        Some(h) => info!(
            "Supply hardening fork active from height {} (source: {})",
            h, supply_source
        ),
        None => info!(
            "Supply hardening fork not scheduled (source: {})",
            supply_source
        ),
    }
    let state_db = Arc::new(StateDB::new());
    let executor = Arc::new(Executor::with_chain_id_and_inference_mode(
        state_db,
        chain_id,
        inference_mode,
    ));

    // TOK1B bootstrap-only EOA rule: the genesis system table (PQ account
    // factory, EntryPoint), published like the node does, before the mempool
    // captures the policy. Without it this binary's pool would admit what every
    // importer refuses and refuse the fee-exempt class (min_gas_price).
    match citrate_consensus::tok1b_eoa::init_for_genesis(chain_id, genesis.as_ref()) {
        Some(_) => info!("TOK1B bootstrap-only EOA rule: system table published"),
        None if citrate_consensus::tok1b_hardening::active() => {
            warn!("TOK1B genesis has no system table: the bootstrap-only EOA rule admits no transaction")
        }
        None => {}
    }

    // TOK1B wrapped re-proof (owner decision 2026-12-20): the same applied-tip policy as the
    // node, so this binary's pool admits a large wrapped reprove exactly when the node's does.
    citrate_consensus::tx_size::set_policy_tip_reader({
        let storage = storage.clone();
        Arc::new(move || storage.blocks.get_latest_height().ok())
    });

    // Mempool (default config).
    // TOK1B zero-fee class (ADR 5.3): the same outer-call simulator as the node, so this
    // pool drops a call that reverts against the latest state instead of refusing the whole
    // class (the guard fails closed without one). Never called off TOK1B.
    let mempool = Arc::new(
        Mempool::new(MempoolConfig::default()).with_fee_exempt_simulator(
            fee_exempt_guard::executor_simulator(
                executor.clone(),
                {
                    let storage = storage.clone();
                    Arc::new(move || storage.blocks.get_latest_height().unwrap_or(0))
                },
                std::time::Duration::from_secs(2),
            ),
        ),
    );

    // Network (placeholder manager)
    let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig::default()));

    // RPC config
    let rpc_cfg = RpcConfig {
        listen_addr: rpc_addr(),
        ..Default::default()
    };
    info!(
        "Starting Citrate RPC on {} (data_dir={:?})",
        rpc_cfg.listen_addr, data_dir
    );

    // Start metrics server
    let maddr = metrics_addr();
    tokio::spawn(async move {
        let app = Router::new().route("/metrics", get(metrics_handler));
        let listener = match tokio::net::TcpListener::bind(&maddr).await {
            Ok(l) => l,
            Err(e) => {
                tracing::error!("Failed to bind metrics server to {}: {}", maddr, e);
                return;
            }
        };
        info!("Metrics server listening on {}", maddr);
        if let Err(e) = axum::serve(listener, app).await {
            tracing::error!("metrics server error: {}", e);
        }
    });

    // API service (WebSocket and REST addresses)
    // WP-X.1: Default to loopback (was 0.0.0.0)
    let ws_addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 8546));
    let rest_addr: SocketAddr = SocketAddr::from(([127, 0, 0, 1], 3000));
    let api = ApiService::new(
        rpc_cfg,
        ws_addr,
        rest_addr,
        storage,
        mempool,
        peer_manager,
        executor,
        1,
    );

    // Start
    if let Err(e) = api.start().await {
        error!("API service exited with error: {e}");
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    /// HUP-S7.2: this RPC binary executes eth_call / eth_estimateGas with the
    /// same execution crate as the node, so it must publish the agent
    /// precompile fork height through the same resolver, before the executor
    /// exists. Without it, once a release pins the fork for 40204, this binary
    /// would keep answering with the pre-fork precompile set.
    #[test]
    fn agent_fork_height_is_published_before_the_executor() {
        let main = include_str!("main.rs");
        let body = &main[..main.find("#[cfg(test)]").unwrap_or(main.len())];
        let init = body
            .find("citrate_execution::agent_fork::init_for_chain(chain_id, None)")
            .unwrap_or(usize::MAX);
        let pba = body
            .find("init_pba_hardening_for_chain(")
            .unwrap_or(usize::MAX);
        let exec = body
            .find("Executor::with_chain_id_and_inference_mode(")
            .unwrap_or(usize::MAX);
        assert!(
            init != usize::MAX,
            "node-app must publish the agent fork height"
        );
        assert!(
            pba < exec && init < exec,
            "both heights published before the executor"
        );
        assert!(
            !body.contains("set_agent_precompiles_height("),
            "one publication path"
        );
        let supply = body
            .find("citrate_execution::supply_hardening::init_for_genesis(chain_id, genesis.as_ref(), None)")
            .unwrap_or(usize::MAX);
        assert!(
            supply < exec,
            "supply hardening height published before the executor"
        );
        assert!(!body.contains("set_supply_hardening_height("));
    }

    /// TOK1B zero-fee class: the RPC binary's mempool runs the same outer-call simulator as
    /// the node (else, once the TOK1B flag is published, it refuses every zero-fee
    /// transaction: the guard fails closed without a simulator).
    #[test]
    fn tok1b_mempool_wires_the_fee_exempt_simulator() {
        let src = include_str!("main.rs");
        let body = &src[..src.find("#[cfg(test)]").expect("tests")];
        let exec = body
            .find("Executor::with_chain_id_and_inference_mode(")
            .expect("node-app builds an executor");
        let pool = body
            .find("Mempool::new(")
            .expect("node-app builds a mempool");
        let set = body
            .find(".with_fee_exempt_simulator(")
            .expect("node-app sets a simulator on its pool");
        let shared = body
            .find("fee_exempt_guard::executor_simulator(")
            .expect("node-app wires the shared simulator");
        assert!(exec < pool, "the executor exists when the pool is built");
        assert!(
            pool < set && set < shared,
            "the shared simulator is set on that pool"
        );
    }

    /// TOK1B: the RPC binary's mempool applies the same bootstrap-only EOA
    /// rule as the node, so the TOK1B flag and the genesis system table are
    /// published before the mempool is built (it captures the policy then).
    #[test]
    fn tok1b_eoa_table_is_published_before_the_mempool() {
        let src = include_str!("main.rs");
        let body = &src[..src.find("#[cfg(test)]").expect("tests")];
        let flag = body
            .find(
                "citrate_consensus::tok1b_hardening::init_for_genesis(chain_id, genesis.as_ref())",
            )
            .expect("node-app publishes the TOK1B flag");
        let table = body
            .find("citrate_consensus::tok1b_eoa::init_for_genesis(chain_id, genesis.as_ref())")
            .expect("node-app publishes the EOA system table");
        let pool = body
            .find("Mempool::new(")
            .expect("node-app builds a mempool");
        assert!(flag < table, "the flag gates the table's policy");
        assert!(table < pool, "published before the mempool captures it");
    }

    #[test]
    fn override_takes_precedence_on_windows() {
        let override_dir = PathBuf::from("custom-data");
        let home_dir = PathBuf::from("windows-home");

        assert_eq!(
            resolve_data_dir(Some(override_dir.clone()), Some(home_dir), true),
            override_dir,
            "CITRATE_DATA_DIR should override the Windows home-directory default"
        );
    }

    #[test]
    fn override_takes_precedence_on_non_windows() {
        let override_dir = PathBuf::from("custom-data");

        assert_eq!(
            resolve_data_dir(Some(override_dir.clone()), None, false),
            override_dir,
            "CITRATE_DATA_DIR should override the non-Windows /data default"
        );
    }

    #[test]
    fn windows_default_uses_home_directory() {
        let home_dir = PathBuf::from("windows-home");

        assert_eq!(
            resolve_data_dir(None, Some(home_dir.clone()), true),
            home_dir.join(".citrate").join("node-app"),
            "Windows should isolate node-app data under the user's .citrate directory"
        );
    }

    #[test]
    fn windows_default_falls_back_to_current_directory_without_home() {
        assert_eq!(
            resolve_data_dir(None, None, true),
            PathBuf::from(".").join(".citrate").join("node-app"),
            "Windows should use ./.citrate/node-app when no home directory is available"
        );
    }

    #[test]
    fn non_windows_default_remains_data() {
        assert_eq!(
            resolve_data_dir(None, Some(PathBuf::from("ignored-home")), false),
            PathBuf::from("/data"),
            "non-Windows platforms should preserve the /data default"
        );
    }
}
