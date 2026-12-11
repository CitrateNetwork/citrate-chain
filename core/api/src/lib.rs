// citrate/core/api/src/lib.rs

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

pub mod ai_rpc;
pub mod canonical_logs;
pub mod economics_rpc;
pub mod eth_rpc;
pub mod eth_subscriptions;
pub mod eth_tx_decoder;
pub mod explorer_rpc;
pub mod filter;
pub mod finality_status;
pub mod finalized_tag;
pub mod historical_state;
pub mod inference_auth;
pub mod methods;
pub mod metrics;
pub mod metrics_server;
pub mod node_rpc;
pub mod openai_api;
pub mod rate_limit;
pub mod rpc_client;
pub mod rpc_limits;
pub mod rpc_runtime;
pub mod server;
pub mod state_override;
pub mod state_tag;
pub mod trace_rpc;
pub mod types;
pub mod websocket;

pub use eth_subscriptions::EthSubscriptionServer;
pub use filter::FilterRegistry;
pub use finalized_tag::{FinalizedAnchor, FinalizedTagSource, VerifiedFinalized};
pub use jsonrpc_http_server::CloseHandle as RpcCloseHandle;
pub use node_rpc::NodeIdentity;
pub use openai_api::OpenAiRestServer;
pub use server::{RpcConfig, RpcServer};
pub use types::{ApiError, BlockId, BlockTag};
pub use websocket::WebSocketServer;

use anyhow::Result;
use citrate_execution::executor::Executor;
use citrate_network::peer::PeerManager;
use citrate_sequencer::mempool::Mempool;
use citrate_storage::StorageManager;
use std::sync::Arc;

/// Full API service combining RPC, WebSocket, and REST API
pub struct ApiService {
    rpc_server: RpcServer,
    ws_server: WebSocketServer,
    rest_server: OpenAiRestServer,
    rest_addr: std::net::SocketAddr,
}

impl ApiService {
    /// Create a new API service
    #[allow(clippy::too_many_arguments)]
    pub fn new(
        rpc_config: RpcConfig,
        ws_addr: std::net::SocketAddr,
        rest_addr: std::net::SocketAddr,
        storage: Arc<StorageManager>,
        mempool: Arc<Mempool>,
        peer_manager: Arc<PeerManager>,
        executor: Arc<Executor>,
        chain_id: u64,
    ) -> Self {
        // WP-X.1: Pass CORS config to REST server
        let cors_origins = rpc_config.cors_origins.clone();

        let rpc_server = RpcServer::new(
            rpc_config,
            storage.clone(),
            mempool.clone(),
            peer_manager,
            executor.clone(),
            chain_id,
        );

        let ws_server = WebSocketServer::new(ws_addr);
        // C-02 FIX: Thread rest_api_key from environment — fail closed on mutating routes when absent
        let rest_api_key = std::env::var("CITRATE_REST_API_KEY")
            .ok()
            .filter(|k| !k.is_empty());
        let rest_server =
            OpenAiRestServer::with_config(storage, mempool, executor, cors_origins, rest_api_key);

        Self {
            rpc_server,
            ws_server,
            rest_server,
            rest_addr,
        }
    }

    /// Start RPC, WebSocket, and REST API servers
    pub async fn start(self) -> Result<()> {
        // Start RPC server on a dedicated OS thread
        let (close_handle, join_handle) = self.rpc_server.spawn()?;

        // Start WebSocket server
        let ws_server = self.ws_server;
        tokio::spawn(async move {
            if let Err(e) = ws_server.start().await {
                tracing::error!("WebSocket server error: {}", e);
            }
        });

        // Start REST API server
        let rest_server = self.rest_server;
        let rest_addr = self.rest_addr;
        tokio::spawn(async move {
            if let Err(e) = rest_server.start(rest_addr).await {
                tracing::error!("REST API server error: {}", e);
            }
        });

        // Wait for shutdown signal
        tokio::signal::ctrl_c().await?;

        // Signal server to close and join its OS thread without blocking this async task.
        close_handle.close();
        tokio::task::spawn_blocking(move || {
            let _ = join_handle.join();
        })
        .await
        .ok();

        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use citrate_network::peer::PeerManagerConfig;
    use citrate_sequencer::mempool::MempoolConfig;
    use citrate_storage::pruning::PruningConfig;
    use tempfile::TempDir;

    #[tokio::test]
    async fn test_api_service_creation() {
        let temp_dir = TempDir::new().unwrap();

        // Create dependencies
        let storage =
            Arc::new(StorageManager::new(temp_dir.path(), PruningConfig::default()).unwrap());
        let mempool = Arc::new(Mempool::new(MempoolConfig::default()));
        let peer_manager = Arc::new(PeerManager::new(PeerManagerConfig::default()));
        let state_db = Arc::new(citrate_execution::StateDB::new());
        let executor = Arc::new(Executor::new(state_db));

        // Create API service
        let rpc_config = RpcConfig::default();
        let ws_addr = "127.0.0.1:8546".parse().unwrap();
        let rest_addr = "127.0.0.1:3000".parse().unwrap();

        let _service = ApiService::new(
            rpc_config,
            ws_addr,
            rest_addr,
            storage,
            mempool,
            peer_manager,
            executor,
            1,
        );
    }
}
