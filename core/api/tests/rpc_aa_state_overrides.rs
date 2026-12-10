// RPC-AA (soak blocker, 2026-12-09): `eth_call` / `eth_estimateGas` state
// overrides and EIP-3607 in simulations.
//
// A stock ERC-4337 v0.7 bundler (eth-infinitism, the citrate-bundler image)
// could not estimate or validate any UserOperation against a Citrate node:
//   1. the node silently ignored the third `eth_call` parameter (geth state
//      overrides); the bundler runs simulateValidation / simulateHandleOp as an
//      `eth_call` to the EntryPoint with `EntryPointSimulations` code overridden;
//   2. the node applied EIP-3607 (sender has code) to `eth_call` /
//      `eth_estimateGas`, so a simulation `from` the EntryPoint (the bundler's
//      callGasLimit estimate) failed with `RejectCallerWithCode`. geth skips
//      that check for calls.
//
// These tests drive the real JSON-RPC handlers over a real RocksDB-backed state
// store. Overrides must reach only the simulation: never the node's state, its
// store, or its shared code map.
use citrate_api::eth_rpc::register_eth_methods;
use citrate_api::FilterRegistry;
use citrate_consensus::types::{BlockBuilder, Hash};
use citrate_execution::executor::Executor;
use citrate_execution::types::Address;
use citrate_sequencer::mempool::{Mempool, MempoolConfig};
use citrate_storage::pruning::PruningConfig;
use citrate_storage::StorageManager;
use primitive_types::U256;
use serde_json::{json, Value};
use std::sync::Arc;

/// A contract with this code returns 42.
const RETURN_42: &str = "602a60005260206000f3";
/// A contract with this code returns `CALLER`.
const RETURN_CALLER: [u8; 9] = [0x33, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3];
/// A contract with this code returns `SLOAD(0)`.
const RETURN_SLOT0: [u8; 10] = [0x60, 0x00, 0x54, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00];

const CONTRACT: Address = Address([0x55; 20]);
const CONTRACT_HEX: &str = "0x5555555555555555555555555555555555555555";
const EOA_HEX: &str = "0x6666666666666666666666666666666666666666";
const EMPTY_HEX: &str = "0x00000000000000000000000000000000000000aa";

struct Node {
    io: Arc<jsonrpc_core::IoHandler>,
    executor: Arc<Executor>,
    storage: Arc<StorageManager>,
    _tmp: tempfile::TempDir,
}

fn return_slot0() -> Vec<u8> {
    let mut c = RETURN_SLOT0.to_vec();
    c.push(0xf3);
    c
}

fn word(n: u64) -> [u8; 32] {
    let mut w = [0u8; 32];
    w[24..].copy_from_slice(&n.to_be_bytes());
    w
}

fn node(contract_code: Vec<u8>) -> Node {
    std::env::set_var("CITRATE_ALLOW_ANONYMOUS_RATE_LIMIT", "1");
    let tmp = tempfile::TempDir::new().unwrap();
    let storage = Arc::new(StorageManager::new(tmp.path(), PruningConfig::default()).unwrap());
    let g = BlockBuilder::new()
        .hash(Hash::new([0xEE; 32]))
        .parent(Hash::default())
        .height(0)
        .build_unhashed();
    storage.blocks.put_block(&g).unwrap();
    let executor = Arc::new(Executor::with_storage(
        Arc::new(citrate_execution::StateDB::new()),
        Some(storage.state.clone()),
    ));
    executor.set_code(&CONTRACT, contract_code);
    executor.set_balance(
        &Address([0x66; 20]),
        U256::from(10u64).pow(U256::from(24u64)),
    );
    let mut io = jsonrpc_core::IoHandler::new();
    register_eth_methods(
        &mut io,
        storage.clone(),
        Arc::new(Mempool::new(MempoolConfig::default())),
        executor.clone(),
        40204,
        Arc::new(FilterRegistry::new()),
        None,
    );
    Node {
        io: Arc::new(io),
        executor,
        storage,
        _tmp: tmp,
    }
}

async fn rpc(n: &Node, method: &str, params: Value) -> Value {
    let io = n.io.clone();
    let req = json!({"jsonrpc":"2.0","id":1,"method":method,"params":params}).to_string();
    tokio::task::spawn_blocking(move || {
        serde_json::from_str::<Value>(&io.handle_request_sync(&req).unwrap()).unwrap()
    })
    .await
    .unwrap()
}

fn result_word(v: &Value) -> U256 {
    let s = v["result"]
        .as_str()
        .unwrap_or_else(|| panic!("expected a result, got {v}"));
    U256::from_str_radix(s.trim_start_matches("0x"), 16).unwrap()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_applies_a_code_override() {
    let n = node(vec![0x00]);
    let call = json!({"from": EOA_HEX, "to": EMPTY_HEX, "data": "0x01"});
    let without = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(without["result"], "0x", "no code at the target: {without}");

    let over = json!({ EMPTY_HEX: { "code": format!("0x{RETURN_42}") } });
    let with = rpc(&n, "eth_call", json!([call, "latest", over])).await;
    assert_eq!(result_word(&with), U256::from(42u64), "{with}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_code_override_is_never_persisted() {
    let n = node(vec![0x00]);
    let call = json!({"from": EOA_HEX, "to": EMPTY_HEX, "data": "0x01"});
    let over = json!({ EMPTY_HEX: { "code": format!("0x{RETURN_42}") } });
    let with = rpc(&n, "eth_call", json!([call, "latest", over])).await;
    assert_eq!(result_word(&with), U256::from(42u64), "{with}");

    // The next call without the override sees no code again ...
    let after = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(after["result"], "0x", "{after}");
    // ... the node's account, its store and its code map are untouched.
    let mut t = [0u8; 20];
    t[19] = 0xaa;
    let target = Address(t);
    assert_eq!(n.executor.get_code_hash(&target), Hash::default());
    let code_hash = {
        use sha3::{Digest, Keccak256};
        Hash::new(Keccak256::digest(hex::decode(RETURN_42).unwrap()).into())
    };
    assert!(n.executor.state_db().get_code(&code_hash).is_none());
    assert!(n.storage.state.get_code(&code_hash).unwrap().is_none());
    assert!(n.storage.state.get_account(&target).unwrap().is_none());
    let code = rpc(&n, "eth_getCode", json!([EMPTY_HEX, "latest"])).await;
    assert_eq!(code["result"], "0x", "{code}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_applies_a_balance_override() {
    // PUSH20 <0xaa..> BALANCE PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN
    let mut code = vec![0x73];
    code.extend_from_slice(&hex::decode(EMPTY_HEX.trim_start_matches("0x")).unwrap());
    code.extend_from_slice(&[0x31, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3]);
    let n = node(code);
    let call = json!({"from": EOA_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let over = json!({ EMPTY_HEX: { "balance": "0x1234" } });
    let with = rpc(&n, "eth_call", json!([call, "latest", over])).await;
    assert_eq!(result_word(&with), U256::from(0x1234u64), "{with}");
    let without = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(result_word(&without), U256::zero(), "{without}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_applies_a_nonce_override() {
    // PUSH1 0 PUSH1 0 PUSH1 0 CREATE PUSH1 0 MSTORE PUSH1 32 PUSH1 0 RETURN:
    // returns the address CREATE derives from this contract's nonce.
    let code = vec![
        0x60, 0x00, 0x60, 0x00, 0x60, 0x00, 0xf0, 0x60, 0x00, 0x52, 0x60, 0x20, 0x60, 0x00, 0xf3,
    ];
    let n = node(code);
    let call = json!({"from": EOA_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let over = json!({ CONTRACT_HEX: { "nonce": "0x5" } });
    let with = rpc(&n, "eth_call", json!([call, "latest", over])).await;
    let expected = {
        use sha3::{Digest, Keccak256};
        let mut rlp = vec![0xd6, 0x94];
        rlp.extend_from_slice(&CONTRACT.0);
        rlp.push(0x05);
        let h = Keccak256::digest(&rlp);
        U256::from_big_endian(&h[12..])
    };
    assert_eq!(result_word(&with), expected, "{with}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_diff_changes_only_the_listed_slots() {
    let n = node(return_slot0());
    // Slot 0 = 7, in the STORE only (not resident): the cold-read path.
    n.storage
        .state
        .put_storage(&CONTRACT, &word(0), &word(7))
        .unwrap();
    let call = json!({"from": EOA_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let base = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(result_word(&base), U256::from(7u64), "{base}");

    let other = json!({ CONTRACT_HEX: { "stateDiff": { "0x01": "0x09" } } });
    let v = rpc(&n, "eth_call", json!([call, "latest", other])).await;
    assert_eq!(result_word(&v), U256::from(7u64), "{v}");

    let same = json!({ CONTRACT_HEX: { "stateDiff": { "0x00": "0x09" } } });
    let v = rpc(&n, "eth_call", json!([call, "latest", same])).await;
    assert_eq!(result_word(&v), U256::from(9u64), "{v}");

    let after = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(result_word(&after), U256::from(7u64), "{after}");
    assert_eq!(
        n.storage.state.get_storage(&CONTRACT, &word(0)).unwrap(),
        Some(word(7).to_vec())
    );
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn state_replaces_the_whole_storage() {
    let n = node(return_slot0());
    n.storage
        .state
        .put_storage(&CONTRACT, &word(0), &word(7))
        .unwrap();
    // And a resident slot 0 on a second contract (the warm path).
    let warm = Address([0x77; 20]);
    n.executor.set_code(&warm, return_slot0());
    n.executor
        .state_db()
        .set_storage(warm, word(0).to_vec(), word(8).to_vec());

    let call = json!({"from": EOA_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let over = json!({ CONTRACT_HEX: { "state": { "0x01": "0x01" } } });
    let v = rpc(&n, "eth_call", json!([call, "latest", over])).await;
    assert_eq!(
        result_word(&v),
        U256::zero(),
        "store slot must be hidden: {v}"
    );

    let warm_hex = "0x7777777777777777777777777777777777777777";
    let call_w = json!({"from": EOA_HEX, "to": warm_hex, "data": "0x01"});
    let base = rpc(&n, "eth_call", json!([call_w, "latest"])).await;
    assert_eq!(result_word(&base), U256::from(8u64), "{base}");
    let over_w = json!({ warm_hex: { "state": {} } });
    let v = rpc(&n, "eth_call", json!([call_w, "latest", over_w])).await;
    assert_eq!(
        result_word(&v),
        U256::zero(),
        "resident slot must be hidden: {v}"
    );

    // Nothing changed on the node.
    let after = rpc(&n, "eth_call", json!([call, "latest"])).await;
    assert_eq!(result_word(&after), U256::from(7u64), "{after}");
    let after_w = rpc(&n, "eth_call", json!([call_w, "latest"])).await;
    assert_eq!(result_word(&after_w), U256::from(8u64), "{after_w}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_from_a_contract_is_simulated_like_geth() {
    // EIP-3607 is a transaction-validity rule; geth skips it for eth_call.
    let n = node(RETURN_CALLER.to_vec());
    let call = json!({"from": CONTRACT_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let v = rpc(&n, "eth_call", json!([call, "latest"])).await;
    let caller = U256::from_big_endian(&CONTRACT.0);
    assert_eq!(result_word(&v), caller, "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_estimate_gas_from_a_contract_is_simulated_like_geth() {
    let n = node(RETURN_CALLER.to_vec());
    let call = json!({"from": CONTRACT_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    let v = rpc(&n, "eth_estimateGas", json!([call, "latest"])).await;
    assert!(v["result"].is_string(), "{v}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_estimate_gas_applies_overrides() {
    // The target has no code on chain; with a reverting code override the
    // estimate must fail, which proves the override ran.
    let n = node(vec![0x00]);
    let call = json!({"from": EOA_HEX, "to": EMPTY_HEX, "data": "0x01"});
    let ok = rpc(&n, "eth_estimateGas", json!([call, "latest"])).await;
    assert!(ok["result"].is_string(), "{ok}");
    let over = json!({ EMPTY_HEX: { "code": "0x60006000fd" } });
    let rev = rpc(&n, "eth_estimateGas", json!([call, "latest", over])).await;
    assert!(rev["error"].is_object(), "override not applied: {rev}");
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn overrides_are_bounded_and_strict() {
    let n = node(vec![0x00]);
    let call = json!({"from": EOA_HEX, "to": EMPTY_HEX, "data": "0x"});
    let mut many = serde_json::Map::new();
    for i in 0..65u32 {
        many.insert(format!("0x{:040x}", i + 1), json!({ "balance": "0x1" }));
    }
    let big_code = format!("0x{}", "00".repeat(4 * 24_576 + 1));
    let mut slots = serde_json::Map::new();
    for i in 0..4097u32 {
        slots.insert(format!("0x{i:x}"), json!("0x1"));
    }
    for (name, over) in [
        ("too many accounts", Value::Object(many)),
        ("code too large", json!({ EMPTY_HEX: { "code": big_code } })),
        (
            "too many slots",
            json!({ EMPTY_HEX: { "stateDiff": Value::Object(slots) } }),
        ),
        (
            "state and stateDiff",
            json!({ EMPTY_HEX: { "state": {}, "stateDiff": {} } }),
        ),
        (
            "unknown field",
            json!({ EMPTY_HEX: { "movePrecompileToAddress": EOA_HEX } }),
        ),
        ("bad address", json!({ "0x1234": { "balance": "0x1" } })),
    ] {
        let v = rpc(&n, "eth_call", json!([call, "latest", over.clone()])).await;
        assert!(v["error"].is_object(), "eth_call accepted {name}: {v}");
        let v = rpc(&n, "eth_estimateGas", json!([call, "latest", over])).await;
        assert!(
            v["error"].is_object(),
            "eth_estimateGas accepted {name}: {v}"
        );
    }
}

// Found by the real-bundler e2e (2026-12-09, host 2): the bundler decodes every
// simulation failure from the JSON-RPC error's `data` (geth puts the revert
// bytes there), and reads UserOp hashes through a deployless `eth_call` (no
// `to`: the constructor reverts with the result). Without `data` the bundler
// crashes ("Cannot read properties of undefined (reading 'slice')") instead of
// reporting the AA error; without a `to`-less call it logs every bundle as a
// failed handleOps.

/// PUSH4 <word> PUSH1 0 MSTORE PUSH1 4 PUSH1 28 REVERT: reverts with 4 bytes.
fn revert_with(word: [u8; 4]) -> Vec<u8> {
    let mut c = vec![0x63];
    c.extend_from_slice(&word);
    c.extend_from_slice(&[0x60, 0x00, 0x52, 0x60, 0x04, 0x60, 0x1c, 0xfd]);
    c
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_revert_carries_its_data_like_geth() {
    let n = node(revert_with([0xde, 0xad, 0xbe, 0xef]));
    let call = json!({"from": EOA_HEX, "to": CONTRACT_HEX, "data": "0x01"});
    for method in ["eth_call", "eth_estimateGas"] {
        let v = rpc(&n, method, json!([call, "latest"])).await;
        assert_eq!(v["error"]["data"], "0xdeadbeef", "{method}: {v}");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn eth_call_without_to_simulates_a_creation() {
    let n = node(vec![0x00]);
    let init = format!("0x{}", hex::encode(revert_with([0xca, 0xfe, 0xba, 0xbe])));
    let v = rpc(
        &n,
        "eth_call",
        json!([{"from": EOA_HEX, "data": init}, "latest"]),
    )
    .await;
    assert_eq!(v["error"]["data"], "0xcafebabe", "{v}");
    // Neither a `to` nor data: nothing to run.
    let v = rpc(&n, "eth_call", json!([{"from": EOA_HEX}, "latest"])).await;
    assert!(v["error"].is_object(), "{v}");
}
