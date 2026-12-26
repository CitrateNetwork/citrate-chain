//! Run the actual CLI against a loopback transcript from the node's JSON-RPC schema.
//! Use a fresh home, no inherited environment and no private signing material.
use serde_json::{json, Value};
use std::io::{BufRead, BufReader, Read, Write};
use std::net::TcpListener;
use std::process::Command;
use std::time::Duration;

const OWNER: &str = "0x1111111111111111111111111111111111111111";

fn book() -> Value {
    serde_json::from_str(include_str!("../../contracts/addresses/40204.json")).expect("root book")
}

fn invoke(args: &[&str], responses: Vec<Value>) -> (bool, String, Vec<Value>) {
    let temp = tempfile::tempdir().expect("temp home");
    let listener = TcpListener::bind("127.0.0.1:0").expect("loopback");
    listener.set_nonblocking(true).expect("nonblocking");
    let endpoint = format!("http://{}", listener.local_addr().expect("addr"));
    let mut child = Command::new(env!("CARGO_BIN_EXE_citrate-cli"))
        .current_dir(temp.path())
        .env_clear()
        .env("HOME", temp.path())
        .args(["--config", "absent.json", "--rpc", &endpoint])
        .args(args)
        .stdin(std::process::Stdio::null())
        .stdout(std::process::Stdio::piped())
        .stderr(std::process::Stdio::piped())
        .spawn()
        .expect("run CLI");
    let mut replies = responses.into_iter();
    let mut requests = Vec::new();
    let start = std::time::Instant::now();
    while child.try_wait().expect("poll").is_none() {
        if start.elapsed() > Duration::from_secs(10) {
            let _ = child.kill();
            panic!("CLI timed out for {args:?}");
        }
        let (mut stream, _) = match listener.accept() {
            Ok(pair) => pair,
            Err(e) if e.kind() == std::io::ErrorKind::WouldBlock => {
                std::thread::sleep(Duration::from_millis(2));
                continue;
            }
            Err(e) => panic!("accept: {e}"),
        };
        // Darwin inherits the nonblocking mode of the listening socket.
        stream.set_nonblocking(false).expect("blocking HTTP stream");
        stream
            .set_read_timeout(Some(Duration::from_secs(2)))
            .expect("timeout");
        let mut input = BufReader::new(&stream);
        let mut len = 0;
        loop {
            let mut header = String::new();
            assert!(input.read_line(&mut header).expect("header") > 0);
            if header == "\r\n" {
                break;
            }
            if let Some(size) = header.to_lowercase().strip_prefix("content-length:") {
                len = size.trim().parse().expect("size");
            }
        }
        let mut payload = vec![0; len];
        input.read_exact(&mut payload).expect("request");
        let request: Value = serde_json::from_slice(&payload).expect("request JSON");
        let body = json!({"jsonrpc":"2.0","id":request["id"],"result":replies.next()}).to_string();
        requests.push(request);
        write!(stream,"HTTP/1.1 200 OK\r\nContent-Length: {}\r\nConnection: close\r\nContent-Type: application/json\r\n\r\n{}",body.len(),body).expect("reply");
    }
    let output = child.wait_with_output().expect("output");
    let text = format!(
        "{}{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    (output.status.success(), text, requests)
}

fn tok1b() -> Vec<Value> {
    vec![json!("0x9d0c"), json!({"hash":book()["genesisHash"]})]
}

#[test]
fn tok1b_refuses_before_any_key_lookup_even_with_foreign_flag() {
    for args in [
        vec!["account", "send", "--to", OWNER, "--amount", "1"],
        vec!["contract", "deploy", "absent.bin"],
        vec![
            "contract",
            "call",
            OWNER,
            "deposit()",
            "--allow-foreign-chain",
        ],
        vec!["governance", "set-admin", OWNER],
    ] {
        let (ok, text, calls) = invoke(&args, tok1b());
        assert!(!ok && text.contains("PQAccount"), "{args:?}: {text}");
        assert_eq!(calls.len(), 2);
        assert_eq!(calls[0]["method"], "eth_chainId");
        assert_eq!(calls[1]["params"], json!(["0x0", false]));
    }
}

#[test]
fn wrong_genesis_stops_preview_before_input_read() {
    let (ok, text, calls) = invoke(
        &[
            "model",
            "inference",
            "--model-id",
            &format!("0x{}", "22".repeat(32)),
            "--input",
            "absent.json",
        ],
        vec![
            json!("0x9d0c"),
            json!({"hash":format!("0x{}","44".repeat(32))}),
        ],
    );
    assert!(!ok && text.contains("genesis"), "{text}");
    assert_eq!(calls.len(), 2);
}

#[test]
fn model_queries_use_positional_filters_and_real_summary_fields() {
    for (args, expected) in [
        (vec!["model", "list", "--limit", "3"], json!([null, 3])),
        (vec!["model", "list", "--owner", OWNER], json!([OWNER, 10])),
    ] {
        let id = format!("0x{}", "33".repeat(32));
        let (ok, text, calls) = invoke(
            &args,
            vec![
                json!({"models":[{"id":id,"model_id":id,"owner":OWNER,"name":"Example","version":"v1"}]}),
            ],
        );
        assert!(ok, "{text}");
        assert_eq!(calls[0]["params"], expected);
        assert!(
            text.contains("Example") && !text.contains("Unknown") && !text.contains("N/A"),
            "{text}"
        );
    }
}

#[test]
fn invalid_filters_never_become_unfiltered_queries() {
    for flag in ["--model-type", "--owner"] {
        let (ok, _, calls) = invoke(&["model", "list", flag, "invalid"], vec![]);
        assert!(!ok && calls.is_empty());
    }
}

#[test]
fn doctor_checks_chain_identity_and_all_four_account_targets() {
    let mut replies = tok1b();
    replies.push(json!({"chainId":"0x9d0c","genesisHash":book()["genesisHash"],"gitSha":"bcffc3854fae","syncState":{"state":"synced"}}));
    replies.extend(vec![json!("0x6001"); 4]);
    let (ok, text, calls) = invoke(&["network", "doctor"], replies);
    assert!(ok, "{text}");
    let report: Value = serde_json::from_str(&text).expect("doctor JSON");
    assert_eq!(report["genesisHash"], book()["genesisHash"]);
    assert_eq!(report["directTransactions"], false);
    assert_eq!(calls[2]["method"], "citrate_nodeIdentity");
    for name in ["PQAccountFactory", "PQAccount", "EntryPoint", "Paymaster"] {
        assert!(calls.iter().any(|c| c["method"] == "eth_getCode"
            && c["params"] == json!([book()["contracts"][name], "latest"])));
    }
}

#[test]
fn doctor_rejects_inconsistent_identity_or_missing_deployment() {
    for id in ["0x1", "0x9d0c"] {
        let mut replies = tok1b();
        replies.push(json!({"chainId":id,"genesisHash":book()["genesisHash"],"syncState":{"state":"synced"}}));
        replies.push(json!("0x"));
        let (ok, _, calls) = invoke(&["network", "doctor"], replies);
        assert!(!ok);
        assert_eq!(calls.len(), if id == "0x1" { 3 } else { 4 });
    }
}

#[test]
fn advanced_monitor_uses_current_metrics_and_preserves_unknowns() {
    let (ok, text, calls) = invoke(
        &["advanced", "monitor", "--count", "1", "--dag", "--mempool"],
        vec![
            json!("0x2"),
            json!("0x1"),
            json!("0x0"),
            json!({"maxBlueScore":47,"tipsCount":1}),
            json!({"pendingTransactions":null,"queuedForExecution":null}),
        ],
    );
    assert!(ok, "{text}");
    assert_eq!(calls[3]["method"], "citrate_getDagStats");
    assert_eq!(calls[4]["method"], "citrate_getMempoolStats");
    assert!(
        text.contains("47") && text.contains("not tracked"),
        "{text}"
    );
}

#[test]
fn retired_commands_stop_before_requests_and_file_access() {
    for args in [
        vec!["model", "deploy", "absent.bin"],
        vec!["model", "update", "id", "absent.json"],
        vec!["model", "verify", "absent.proof"],
        vec!["wizard", "model-deploy"],
        vec!["advanced", "model-stats"],
        vec!["advanced", "benchmark"],
        vec!["advanced", "stress-test"],
    ] {
        let (ok, text, calls) = invoke(&args, vec![]);
        assert!(!ok && calls.is_empty(), "{args:?}: {text}");
        assert!(
            !text.contains("No such file") && !text.contains("Usage:"),
            "{text}"
        );
    }
}

#[test]
fn topology_counts_only_connected_peers_and_reads_identity() {
    let (ok, text, calls) = invoke(
        &["advanced", "topology", "--peers", "--export", "json"],
        vec![
            json!([{"id":"X","addr":"127.0.0.1:1","state":"connected","direction":"outbound"},{"id":"Y","addr":"127.0.0.1:2","state":"handshaking","direction":"inbound"}]),
            json!({"chainId":"0x9d0c"}),
        ],
    );
    assert!(
        ok && text.contains("Connected peers: 1") && text.contains("Known peers: 2"),
        "{text}"
    );
    assert_eq!(calls[0]["method"], "net_peerInfo");
    assert_eq!(calls[1]["method"], "citrate_nodeIdentity");
}

#[test]
fn development_network_requires_explicit_opt_in() {
    for allow in [false, true] {
        let mut args = vec!["account", "send", "--to", OWNER, "--amount", "1"];
        if allow {
            args.push("--allow-foreign-chain");
        }
        let (ok, text, calls) = invoke(
            &args,
            vec![
                json!("0x7a69"),
                json!({"hash":format!("0x{}","55".repeat(32))}),
            ],
        );
        assert!(!ok && calls.len() == 2, "{text}");
        assert_eq!(text.contains("No signing key"), allow, "{text}");
    }
}

#[test]
fn model_info_unwraps_detail_and_handles_missing_models() {
    let id = format!("0x{}", "33".repeat(32));
    let detail = json!({"model_id":id,"usage_stats":{"total_inferences":19}});
    let args = ["model", "info", &id];
    let (ok, text, calls) = invoke(&args, vec![json!({"model":detail})]);
    assert!(ok, "{text}");
    assert_eq!(calls[0]["params"], json!([id]));
    assert_eq!(
        serde_json::from_str::<Value>(&text).expect("detail"),
        detail
    );
    let (ok, text, _) = invoke(&args, vec![Value::Null]);
    assert!(!ok && text.contains("Model not found"), "{text}");
}

#[test]
fn doctor_reports_unsynced_node_and_returns_failure() {
    let mut replies = tok1b();
    replies.push(json!({"chainId":"0x9d0c","genesisHash":book()["genesisHash"],"syncState":{"state":"syncing"}}));
    replies.extend(vec![json!("0x60"); 4]);
    let (ok, text, _) = invoke(&["network", "doctor"], replies);
    assert!(!ok && text.contains("node sync state is syncing"), "{text}");
}
