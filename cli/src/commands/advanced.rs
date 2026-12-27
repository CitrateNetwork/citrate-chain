//citrate/cli/src/commands/advanced.rs

use super::{network, rpc};
use crate::config::Config;
use anyhow::{Context, Result};
use clap::Subcommand;
use colored::Colorize;
use serde_json::{json, Value};
use std::fs;
use std::time::Duration;
use tokio::time::interval;

#[derive(Subcommand)]
pub enum AdvancedCommands {
    /// Monitor network health and status
    Monitor {
        /// Update interval in seconds
        #[arg(short, long, default_value = "5")]
        interval: u64,

        /// Number of updates to display (0 = infinite)
        #[arg(long, default_value = "0")]
        count: usize,

        /// Include DAG metrics
        #[arg(long)]
        dag: bool,

        /// Include transaction pool status
        #[arg(long)]
        mempool: bool,
    },

    /// Retired. The node cannot process the old benchmark transactions.
    #[command(hide = true)]
    Benchmark {
        /// Number of transactions to send
        #[arg(short, long, default_value = "100")]
        txs: usize,

        /// Concurrency level
        #[arg(long, default_value = "10")]
        concurrency: usize,

        /// Transaction size in bytes
        #[arg(long, default_value = "256")]
        size: usize,
    },

    /// Analyze network topology
    Topology {
        /// Show peer connections
        #[arg(long)]
        peers: bool,

        /// Export graph format (dot, json)
        #[arg(long)]
        export: Option<String>,
    },

    /// Retired. The node cannot process the old stress test transactions.
    #[command(hide = true)]
    StressTest {
        /// Duration in seconds
        #[arg(short, long, default_value = "60")]
        duration: u64,

        /// Transactions per second target
        #[arg(short, long, default_value = "100")]
        tps: u64,

        /// Number of parallel workers
        #[arg(short, long, default_value = "4")]
        workers: usize,
    },

    /// Debug transaction pipeline
    TxDebug {
        /// Transaction hash to trace
        tx_hash: String,

        /// Show detailed execution trace
        #[arg(long)]
        trace: bool,
    },

    /// Retired. Use model info for per-model usage totals.
    #[command(hide = true)]
    ModelStats {
        /// Model ID to analyze
        model_id: Option<String>,

        /// Time range (24h, 7d, 30d)
        #[arg(long, default_value = "24h")]
        range: String,

        /// Export to CSV
        #[arg(long)]
        csv: Option<String>,
    },
}

pub async fn execute(cmd: AdvancedCommands, config: &Config) -> Result<()> {
    match cmd {
        AdvancedCommands::Monitor {
            interval,
            count,
            dag,
            mempool,
        } => {
            monitor_network(config, interval, count, dag, mempool).await?;
        }
        AdvancedCommands::Benchmark { .. } | AdvancedCommands::StressTest { .. } => {
            anyhow::bail!("Retired unsigned load command. Use advanced monitor for read-only metrics or the repository's tests/load suite on an authorized test network.");
        }
        AdvancedCommands::Topology { peers, export } => {
            analyze_topology(config, peers, export).await?;
        }
        AdvancedCommands::TxDebug { tx_hash, trace } => {
            debug_transaction(config, &tx_hash, trace).await?;
        }
        AdvancedCommands::ModelStats { .. } => {
            anyhow::bail!("Model time-range analytics are unavailable. Use model info <id> for cumulative usage_stats.");
        }
    }
    Ok(())
}

async fn monitor_network(
    config: &Config,
    interval_secs: u64,
    count: usize,
    show_dag: bool,
    show_mempool: bool,
) -> Result<()> {
    println!("{}", "🔍 Network Monitor".cyan().bold());
    println!("Press Ctrl+C to stop");
    println!();

    anyhow::ensure!(interval_secs > 0, "monitor interval must be positive");
    let mut ticker = interval(Duration::from_secs(interval_secs));
    let mut iterations = 0usize;
    let client = rpc::client()?;
    while count == 0 || iterations < count {
        ticker.tick().await;
        println!("Network metrics at {}", chrono::Utc::now().to_rfc3339());
        for (method, label) in [
            ("eth_blockNumber", "Block height"),
            ("net_peerCount", "Connected peers"),
            ("eth_gasPrice", "Gas price in wei"),
        ] {
            let value = rpc::call(&client, config, method, json!([])).await?;
            println!("{label}: {}", rpc::hex_u64(&value, method)?);
        }
        // Source: node_rpc::dag_stats_json and economics_rpc::citrate_getMempoolStats.
        if show_dag {
            let stats = rpc::call(&client, config, "citrate_getDagStats", json!([])).await?;
            println!("Max blue score: {}", metric(&stats, "maxBlueScore")?);
            println!("Tips: {}", metric(&stats, "tipsCount")?);
        }
        if show_mempool {
            let stats = rpc::call(&client, config, "citrate_getMempoolStats", json!([])).await?;
            println!(
                "Pending transactions: {}",
                metric(&stats, "pendingTransactions")?
            );
            println!(
                "Queued for execution: {}",
                metric(&stats, "queuedForExecution")?
            );
        }
        iterations = iterations.saturating_add(1);
    }
    Ok(())
}

fn metric(stats: &Value, key: &str) -> Result<String> {
    match stats.get(key) {
        Some(Value::Null) => Ok("not tracked".into()),
        Some(v) if v.is_u64() => Ok(v.to_string()),
        _ => anyhow::bail!("missing or invalid field {key}"),
    }
}

async fn analyze_topology(
    config: &Config,
    show_peers: bool,
    export_format: Option<String>,
) -> Result<()> {
    // The node reports local links and directions, never peer-to-peer adjacency.
    let client = rpc::client()?;
    let peers_data = network::peers(&client, config).await?;
    let network_info = rpc::call(&client, config, "citrate_nodeIdentity", json!([])).await?;
    let chain_id = network_info
        .get("chainId")
        .context("missing node identity chainId")?;
    println!("Chain ID: {}", rpc::hex_u64(chain_id, "chainId")?);
    println!("Known peers: {}", peers_data.len());
    let mut connections = Vec::new();
    for peer in &peers_data {
        if show_peers {
            println!("{}", serde_json::to_string(peer)?);
        }
        if peer.get("state").and_then(Value::as_str) != Some("connected") {
            continue;
        }
        let id = peer
            .get("id")
            .and_then(Value::as_str)
            .context("net_peerInfo missing peer id")?;
        let (from, to) = match peer.get("direction").and_then(Value::as_str) {
            Some("inbound") => (id, "local"),
            Some("outbound") => ("local", id),
            _ => anyhow::bail!("net_peerInfo missing peer direction"),
        };
        connections.push(json!({"from":from,"to":to}));
    }
    println!("Connected peers: {}", connections.len());

    if let Some(format) = export_format {
        match format.as_str() {
            "json" => {
                println!("Exporting topology to JSON...");
                let topology_data = json!({
                    "timestamp": chrono::Utc::now().to_rfc3339(),
                    "peers": peers_data,
                    "connections": connections,
                    "network_info": network_info,
                    "total_peers": peers_data.len(),
                    "total_connections": connections.len()
                });

                let filename = format!(
                    "topology_{}.json",
                    chrono::Utc::now().format("%Y%m%d_%H%M%S")
                );
                fs::write(&filename, serde_json::to_string_pretty(&topology_data)?)?;
                println!("✅ Topology exported to {}", filename.green());
            }
            "dot" => {
                println!("Exporting topology to DOT format...");
                let mut dot_content = String::from("digraph network_topology {\n");
                dot_content.push_str("  rankdir=LR;\n");
                dot_content
                    .push_str("  node [shape=circle, style=filled, fillcolor=lightblue];\n\n");

                dot_content.push_str("  local [label=\"This node\"];\n");
                for peer in &peers_data {
                    let id = peer
                        .get("id")
                        .and_then(Value::as_str)
                        .context("net_peerInfo missing peer id")?;
                    let addr = peer
                        .get("addr")
                        .and_then(Value::as_str)
                        .context("net_peerInfo missing addr")?;
                    dot_content.push_str(&format!(
                        "  {} [label={}];\n",
                        json!(id),
                        json!(format!("{id}\\n{addr}"))
                    ));
                }
                for link in &connections {
                    dot_content.push_str(&format!("  {} -> {};\n", link["from"], link["to"]));
                }

                dot_content.push_str("}\n");

                let filename = format!(
                    "topology_{}.dot",
                    chrono::Utc::now().format("%Y%m%d_%H%M%S")
                );
                fs::write(&filename, dot_content)?;
                println!("✅ Topology exported to {}", filename.green());
                println!(
                    "💡 Use 'dot -Tpng {} -o topology.png' to generate visualization",
                    filename
                );
            }
            _ => {
                anyhow::bail!("Unsupported export format: {}", format);
            }
        }
    }

    Ok(())
}

async fn debug_transaction(config: &Config, tx_hash: &str, show_trace: bool) -> Result<()> {
    println!("{}", "🔧 Transaction Debug".cyan().bold());
    println!("Hash: {}", tx_hash.cyan());
    println!();

    let client = reqwest::Client::new();

    // Get transaction details
    let response = client
        .post(&config.rpc_endpoint)
        .json(&json!({
            "jsonrpc": "2.0",
            "method": "eth_getTransactionByHash",
            "params": [tx_hash],
            "id": 1
        }))
        .send()
        .await
        .context("Failed to connect to RPC endpoint")?;

    let result: serde_json::Value = response.json().await?;

    if let Some(tx) = result.get("result").filter(|v| v.is_object()) {
        println!("{}", "Transaction Details:".bold());
        println!("  From: {}", tx["from"].as_str().unwrap_or("N/A"));
        println!("  To: {}", tx["to"].as_str().unwrap_or("N/A"));
        println!("  Value: {} wei", tx["value"].as_str().unwrap_or("0"));
        println!("  Gas: {}", tx["gas"].as_str().unwrap_or("N/A"));
        println!(
            "  Gas Price: {} wei",
            tx["gasPrice"].as_str().unwrap_or("N/A")
        );
        println!("  Nonce: {}", tx["nonce"].as_str().unwrap_or("N/A"));

        if show_trace {
            println!();
            println!("{}", "Execution Trace:".bold());

            // Get transaction receipt for execution details
            let receipt_response = client
                .post(&config.rpc_endpoint)
                .json(&json!({
                    "jsonrpc": "2.0",
                    "method": "eth_getTransactionReceipt",
                    "params": [tx_hash],
                    "id": 2
                }))
                .send()
                .await;

            if let Ok(receipt_response) = receipt_response {
                if let Ok(receipt_result) = receipt_response.json::<serde_json::Value>().await {
                    if let Some(receipt) = receipt_result.get("result").filter(|v| v.is_object()) {
                        println!(
                            "  Status: {}",
                            if receipt["status"].as_str().unwrap_or("0x0") == "0x1" {
                                "Success".green()
                            } else {
                                "Failed".red()
                            }
                        );
                        println!(
                            "  Gas Used: {}",
                            receipt["gasUsed"].as_str().unwrap_or("N/A")
                        );
                        println!(
                            "  Block Number: {}",
                            receipt["blockNumber"].as_str().unwrap_or("N/A")
                        );

                        // Show logs if any
                        if let Some(logs) = receipt["logs"].as_array() {
                            if !logs.is_empty() {
                                println!("  Logs:");
                                for (i, log) in logs.iter().take(5).enumerate() {
                                    println!(
                                        "    Log {}: {}",
                                        i.saturating_add(1),
                                        log["topics"]
                                            .as_array()
                                            .and_then(|topics| topics.first())
                                            .and_then(|topic| topic.as_str())
                                            .unwrap_or("Unknown topic")
                                    );
                                }
                                if logs.len() > 5 {
                                    println!(
                                        "    ... and {} more logs",
                                        logs.len().saturating_sub(5)
                                    );
                                }
                            }
                        }

                        // Try to get detailed trace if supported
                        let trace_response = client
                            .post(&config.rpc_endpoint)
                            .json(&json!({
                                "jsonrpc": "2.0",
                                "method": "debug_traceTransaction",
                                "params": [tx_hash, {"tracer": "callTracer"}],
                                "id": 3
                            }))
                            .send()
                            .await;

                        if let Ok(trace_response) = trace_response {
                            if let Ok(trace_result) =
                                trace_response.json::<serde_json::Value>().await
                            {
                                if let Some(trace) =
                                    trace_result.get("result").filter(|v| v.is_object())
                                {
                                    println!(
                                        "  Call Type: {}",
                                        trace["type"].as_str().unwrap_or("UNKNOWN")
                                    );
                                    if let Some(calls) = trace["calls"].as_array() {
                                        println!("  Subcalls: {}", calls.len());
                                    }
                                }
                            }
                        } else {
                            println!(
                                "  {} Detailed tracing not available on this node",
                                "ℹ️".blue()
                            );
                        }
                    }
                }
            } else {
                println!("  {} Could not fetch transaction receipt", "⚠️".yellow());
            }
        }
    } else {
        println!("{}", "Transaction not found".red());
    }

    Ok(())
}
