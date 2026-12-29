// citrate/core/api/src/metrics_server.rs

use axum::{body::Body, http::StatusCode, response::Response, routing::get, Router};
use once_cell::sync::Lazy;
use prometheus::{
    register_counter_vec, register_gauge, register_gauge_vec, register_histogram_vec, Encoder,
    TextEncoder,
};
use std::net::SocketAddr;
use tracing::info;

// RPC Metrics
pub static RPC_REQUEST_DURATION: Lazy<prometheus::HistogramVec> = Lazy::new(|| {
    crate::metrics::must(
        register_histogram_vec!(
            "citrate_rpc_request_duration_seconds",
            "RPC request duration in seconds",
            &["method"]
        ),
        "Failed to register RPC request duration metric",
    )
});

pub static RPC_REQUEST_COUNT: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            // Distinct from metrics::RPC_REQUESTS ("citrate_rpc_requests_total", label
            // `method`): two collectors with one name panic on the second registration.
            "citrate_rpc_requests_by_status_total",
            "Total number of RPC requests by method and status",
            &["method", "status"]
        ),
        "Failed to register RPC request count metric",
    )
});

// Mempool Metrics
pub static MEMPOOL_SIZE: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_mempool_size", "Current mempool size", &["class"]),
        "Failed to register mempool size metric",
    )
});

pub static MEMPOOL_BYTES: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_mempool_bytes",
            "Current mempool size in bytes",
            &["class"]
        ),
        "Failed to register mempool bytes metric",
    )
});

// Storage Metrics
pub static STORAGE_READ_DURATION: Lazy<prometheus::HistogramVec> = Lazy::new(|| {
    crate::metrics::must(
        register_histogram_vec!(
            "citrate_storage_read_duration_seconds",
            "Storage read duration in seconds",
            &["cf"]
        ),
        "Failed to register storage read duration metric",
    )
});

pub static STORAGE_WRITE_DURATION: Lazy<prometheus::HistogramVec> = Lazy::new(|| {
    crate::metrics::must(
        register_histogram_vec!(
            "citrate_storage_write_duration_seconds",
            "Storage write duration in seconds",
            &["cf"]
        ),
        "Failed to register storage write duration metric",
    )
});

// Cache Metrics
pub static CACHE_HIT_RATE: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_cache_hit_rate", "Cache hit rate", &["cache_type"]),
        "Failed to register cache hit rate metric",
    )
});

pub static CACHE_SIZE: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_cache_size", "Current cache size", &["cache_type"]),
        "Failed to register cache size metric",
    )
});

// DAG Metrics
pub static DAG_HEIGHT: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_dag_height", "Current DAG height", &[]),
        "Failed to register DAG height metric",
    )
});

pub static DAG_TIPS_COUNT: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_dag_tips_count", "Number of current tips", &[]),
        "Failed to register DAG tips count metric",
    )
});

pub static DAG_BLUE_SCORE: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!("citrate_dag_blue_score", "Current blue score", &[]),
        "Failed to register DAG blue score metric",
    )
});

// Execution Metrics
pub static EXECUTION_TIME: Lazy<prometheus::HistogramVec> = Lazy::new(|| {
    crate::metrics::must(
        register_histogram_vec!(
            "citrate_execution_time_seconds",
            "Transaction execution time",
            &["tx_type"]
        ),
        "Failed to register execution time metric",
    )
});

pub static PARALLEL_EXECUTION_GROUPS: Lazy<prometheus::HistogramVec> = Lazy::new(|| {
    crate::metrics::must(
        register_histogram_vec!(
            "citrate_parallel_execution_groups",
            "Number of parallel execution groups",
            &[]
        ),
        "Failed to register parallel execution groups metric",
    )
});

// Network Metrics
pub static PEER_COUNT: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_peer_count",
            "Number of connected peers",
            &["state"]
        ),
        "Failed to register peer count metric",
    )
});

pub static NETWORK_BYTES_RECEIVED: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            "citrate_network_bytes_received_total",
            "Total bytes received",
            &["protocol"]
        ),
        "Failed to register network bytes received metric",
    )
});

pub static NETWORK_BYTES_SENT: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            "citrate_network_bytes_sent_total",
            "Total bytes sent",
            &["protocol"]
        ),
        "Failed to register network bytes sent metric",
    )
});

// Producer F2 catch-up gate (VERIFY-255-F2-M1: read-only ops status the fleet monitor
// scrapes off the loopback-bound metrics server). `state` is producing|refusing|latched,
// plus split_guard (see `update_producer_split_guard`) and cannot_reconcile (see
// `update_producer_cannot_reconcile`).
pub static PRODUCER_CATCHUP_STATE: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_producer_catchup_state",
            "Producer F2 catch-up gate state (1 = active in that state, 0 = not)",
            &["state"]
        ),
        "Failed to register producer catchup state metric",
    )
});

/// Slots the producer skipped because ECVRF proving failed. A non-zero rate means the
/// node holds a key it cannot prove with: it produces nothing until that is fixed.
pub static PRODUCER_VRF_PROVE_FAILURES: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            "citrate_producer_vrf_prove_failures_total",
            "Block production slots skipped because ECVRF proving failed",
            &[]
        ),
        "Failed to register producer VRF prove failure metric",
    )
});

/// Count one slot skipped because ECVRF proving failed.
pub fn record_producer_vrf_prove_failure() {
    PRODUCER_VRF_PROVE_FAILURES.with_label_values(&[]).inc();
}

/// Total slots skipped because ECVRF proving failed (read side of the counter).
pub fn producer_vrf_prove_failures() -> f64 {
    PRODUCER_VRF_PROVE_FAILURES.with_label_values(&[]).get()
}

/// Slots the producer skipped because its candidate block failed a rule a peer
/// applies on admission. Non-zero means producer and peer rules have drifted apart.
pub static PRODUCER_PRESEAL_REJECTS: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            "citrate_producer_preseal_rejects_total",
            "Block production slots skipped because the candidate failed a peer admission rule",
            &[]
        ),
        "Failed to register producer pre-seal reject metric",
    )
});

/// Count one slot skipped by the pre-seal peer check.
pub fn record_producer_preseal_reject() {
    PRODUCER_PRESEAL_REJECTS.with_label_values(&[]).inc();
}

/// Total slots skipped by the pre-seal peer check (read side of the counter).
pub fn producer_preseal_rejects() -> f64 {
    PRODUCER_PRESEAL_REJECTS.with_label_values(&[]).get()
}

pub static PRODUCER_CATCHUP_HEIGHTS: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_producer_catchup_heights",
            "Producer F2 catch-up gate heights (attested_ahead watermark, applied_tip, gap)",
            &["kind"]
        ),
        "Failed to register producer catchup heights metric",
    )
});

/// Metrics server configuration
pub struct MetricsServer {
    addr: SocketAddr,
}

impl MetricsServer {
    pub fn new(addr: SocketAddr) -> Self {
        Self { addr }
    }

    /// Start the metrics server
    pub async fn start(self) -> anyhow::Result<()> {
        let app = Router::new()
            .route("/metrics", get(metrics_handler))
            .route("/health", get(health_handler));

        info!("Starting metrics server on {}", self.addr);

        let listener = tokio::net::TcpListener::bind(self.addr).await?;
        axum::serve(listener, app).await?;

        Ok(())
    }
}

/// Handler for /metrics endpoint
async fn metrics_handler() -> Response<Body> {
    let encoder = TextEncoder::new();
    let metric_families = prometheus::gather();

    let mut buffer = Vec::new();
    match encoder.encode(&metric_families, &mut buffer) {
        Ok(_) => Response::builder()
            .status(StatusCode::OK)
            .header("Content-Type", encoder.format_type())
            .body(Body::from(buffer))
            .unwrap_or_else(|e| Response::new(Body::from(format!("response builder error: {e}")))),
        Err(e) => Response::builder()
            .status(StatusCode::INTERNAL_SERVER_ERROR)
            .body(Body::from(format!("Error encoding metrics: {}", e)))
            .unwrap_or_else(|e| Response::new(Body::from(format!("response builder error: {e}")))),
    }
}

/// Handler for /health endpoint
async fn health_handler() -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .body(Body::from("{\"status\":\"healthy\"}"))
        .unwrap_or_else(|e| Response::new(Body::from(format!("response builder error: {e}"))))
}

/// Update mempool metrics
pub fn update_mempool_metrics(standard: usize, model: usize, inference: usize) {
    MEMPOOL_SIZE
        .with_label_values(&["standard"])
        .set(standard as f64);
    MEMPOOL_SIZE.with_label_values(&["model"]).set(model as f64);
    MEMPOOL_SIZE
        .with_label_values(&["inference"])
        .set(inference as f64);
}

/// Update cache metrics
pub fn update_cache_metrics(cache_type: &str, hit_rate: f64, size: usize) {
    CACHE_HIT_RATE
        .with_label_values(&[cache_type])
        .set(hit_rate);
    CACHE_SIZE.with_label_values(&[cache_type]).set(size as f64);
}

/// Update DAG metrics
pub fn update_dag_metrics(height: u64, tips: usize, blue_score: u64) {
    DAG_HEIGHT.with_label_values(&[]).set(height as f64);
    DAG_TIPS_COUNT.with_label_values(&[]).set(tips as f64);
    DAG_BLUE_SCORE.with_label_values(&[]).set(blue_score as f64);
}

/// VERIFY-255-F2-M1: publish the producer F2 catch-up gate status (read-only) to the
/// loopback-bound metrics surface the fleet monitor scrapes. `refusing`/`alert_latched`
/// are mutually reported so a dashboard can show producing vs refusing(gap=N) vs latched.
pub fn update_producer_catchup_status(
    refusing: bool,
    alert_latched: bool,
    gap: u64,
    attested_ahead: u64,
    applied_tip: u64,
) {
    let producing = !refusing && !alert_latched;
    PRODUCER_CATCHUP_STATE
        .with_label_values(&["producing"])
        .set(producing as u8 as f64);
    PRODUCER_CATCHUP_STATE
        .with_label_values(&["refusing"])
        .set((refusing && !alert_latched) as u8 as f64);
    PRODUCER_CATCHUP_STATE
        .with_label_values(&["alert_latched"])
        .set(alert_latched as u8 as f64);
    PRODUCER_CATCHUP_HEIGHTS
        .with_label_values(&["gap"])
        .set(gap as f64);
    PRODUCER_CATCHUP_HEIGHTS
        .with_label_values(&["attested_ahead"])
        .set(attested_ahead as f64);
    PRODUCER_CATCHUP_HEIGHTS
        .with_label_values(&["applied_tip"])
        .set(applied_tip as f64);
}

/// Publish the producer split guard (`citrate_producer_catchup_state{state="split_guard"}`):
/// 1 while a majority of producers keep extending a branch this node cannot admit and
/// the producer holds off sealing rather than fork itself off. Page on it.
pub fn update_producer_split_guard(active: bool) {
    PRODUCER_CATCHUP_STATE
        .with_label_values(&["split_guard"])
        .set(active as u8 as f64);
}

/// CV-5: publish `citrate_producer_catchup_state{state="cannot_reconcile"}`: 1 while
/// the producer holds off sealing because more than a third of the producers extend a
/// branch it cannot admit and fork choice ranks that branch above its own tip. The
/// node has stopped producing and asked for a resync. Page on it.
pub fn update_producer_cannot_reconcile(active: bool) {
    PRODUCER_CATCHUP_STATE
        .with_label_values(&["cannot_reconcile"])
        .set(active as u8 as f64);
}

/// Record RPC request
pub fn record_rpc_request(method: &str, duration: f64, success: bool) {
    RPC_REQUEST_DURATION
        .with_label_values(&[method])
        .observe(duration);
    let status = if success { "success" } else { "error" };
    RPC_REQUEST_COUNT.with_label_values(&[method, status]).inc();
}

/// Record execution time
pub fn record_execution_time(tx_type: &str, duration: f64) {
    EXECUTION_TIME
        .with_label_values(&[tx_type])
        .observe(duration);
}

/// Record parallel execution groups
pub fn record_parallel_groups(count: usize) {
    PARALLEL_EXECUTION_GROUPS
        .with_label_values(&[])
        .observe(count as f64);
}

// r1007 CV-4b (sortition: design and measure only). Slot statistics over the
// last completed window of slots, published by the node's slot-stats task
// (`node/src/slot_stats.rs`; sources: the DAG store's slot index and the
// applied tip). S1 decides the sortition threshold from these.
pub static SLOT_STATS: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_slot_stats",
            "Per-window slot statistics: blocks_per_slot, blocks_per_slot_max, empty_slot_rate, \
             merge_rate, merge_parents_mean, reorg_rate, reorg_depth_max, window_slots",
            &["stat"]
        ),
        "Failed to register slot stats metric",
    )
});

/// Selected-chain reorgs seen by the slot-stats task (applied tip moved off
/// its own chain), labelled by depth bucket.
pub static SELECTED_CHAIN_REORGS: Lazy<prometheus::CounterVec> = Lazy::new(|| {
    crate::metrics::must(
        register_counter_vec!(
            "citrate_selected_chain_reorgs_total",
            "Selected-chain reorgs of the applied tip, by depth bucket (1, 2, 3, 4-10, >10)",
            &["depth"]
        ),
        "Failed to register selected-chain reorg metric",
    )
});

/// Equivocations recorded by the DAG store (G10 evidence), a gauge of the
/// durable count.
pub static EQUIVOCATIONS_RECORDED: Lazy<prometheus::GaugeVec> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge_vec!(
            "citrate_equivocations_recorded",
            "Equivocation evidence records held by the DAG store (same proposer, same slot)",
            &[]
        ),
        "Failed to register equivocation metric",
    )
});

/// Publish one slot-stats window. `stat` names are the label values of
/// `citrate_slot_stats`.
pub fn update_slot_stats(stats: &[(&str, f64)]) {
    for (stat, value) in stats {
        SLOT_STATS.with_label_values(&[stat]).set(*value);
    }
}

/// Read side of `citrate_slot_stats{stat}`.
pub fn slot_stat(stat: &str) -> f64 {
    SLOT_STATS.with_label_values(&[stat]).get()
}

/// Count one selected-chain reorg of `depth` blocks.
pub fn record_selected_chain_reorg(depth: u64) {
    let bucket = match depth {
        0 | 1 => "1",
        2 => "2",
        3 => "3",
        4..=10 => "4-10",
        _ => ">10",
    };
    SELECTED_CHAIN_REORGS.with_label_values(&[bucket]).inc();
}

/// Read side of `citrate_selected_chain_reorgs_total{depth}`.
pub fn selected_chain_reorgs(bucket: &str) -> f64 {
    SELECTED_CHAIN_REORGS.with_label_values(&[bucket]).get()
}

/// Publish the number of equivocation evidence records.
pub fn update_equivocations_recorded(count: usize) {
    EQUIVOCATIONS_RECORDED
        .with_label_values(&[])
        .set(count as f64);
}

/// Read side of `citrate_equivocations_recorded`.
pub fn equivocations_recorded() -> f64 {
    EQUIVOCATIONS_RECORDED.with_label_values(&[]).get()
}

/// Process resident set size in bytes on the scraped `/metrics` exporter
/// (issue #656 / B20 producer memory policy). Matches the standard Prometheus
/// series name read by `ProducerMemoryHigh`, `ProducerMemoryNearCap`,
/// `ProducerMemoryAtCap`, and `ProducerMemoryMetricMissing` in
/// `node/monitoring/alerts/citrate-alerts.yml`.
pub static PROCESS_RESIDENT_MEMORY_BYTES: Lazy<prometheus::Gauge> = Lazy::new(|| {
    crate::metrics::must(
        register_gauge!(
            "process_resident_memory_bytes",
            "Process resident set size in bytes"
        ),
        "Failed to register process_resident_memory_bytes metric",
    )
});

/// Publish the sampled process RSS in bytes onto the scraped Prometheus registry.
pub fn update_process_resident_memory_bytes(bytes: u64) {
    PROCESS_RESIDENT_MEMORY_BYTES.set(bytes as f64);
}

/// Read side of `process_resident_memory_bytes`.
pub fn process_resident_memory_bytes() -> f64 {
    PROCESS_RESIDENT_MEMORY_BYTES.get()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn metrics_endpoint_serves_process_resident_memory_bytes() {
        let sample: u64 = 1_234_567_890;
        update_process_resident_memory_bytes(sample);
        assert_eq!(process_resident_memory_bytes(), sample as f64);

        let resp = metrics_handler().await;
        assert_eq!(resp.status(), StatusCode::OK);
        let bytes = axum::body::to_bytes(resp.into_body(), usize::MAX)
            .await
            .expect("body bytes");
        let text = String::from_utf8(bytes.to_vec()).expect("utf8 prometheus text");
        assert!(
            text.lines()
                .any(|l| l.starts_with("process_resident_memory_bytes ")),
            "expected process_resident_memory_bytes series in /metrics output:\n{text}"
        );
    }
}
